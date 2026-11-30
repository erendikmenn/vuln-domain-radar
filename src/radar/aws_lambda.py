"""AWS Lambda entry point.

State lives in a single SQLite file in S3: it is downloaded to /tmp at the
start of an invocation and uploaded at the end. The function runs with a
reserved concurrency of 1, so only one invocation ever writes the file.

Event shape (all keys optional)::

    {"steps": ["ct", "tiled", "nrd", "enrich", "classify", "watch", "alert", "correlate"],
     "nrd_date": "2026-11-26", "max_logs": 10, "max_entries": 5000}

The hourly schedule sends ``{"scheduled": true}``: every hour runs the
default steps, and the run at ``RADAR_DAILY_HOUR`` (UTC) also ingests
yesterday's newly registered domains and checks NVD for matches. A single
hourly schedule (with retries off) means two invocations never overlap.
"""

from __future__ import annotations

import logging
import os
import time
from datetime import UTC, date, datetime, timedelta

import boto3
from botocore.exceptions import ClientError

from radar import pipeline
from radar.store import Store

log = logging.getLogger("radar")
log.setLevel(logging.INFO)

DB_PATH = "/tmp/radar.db"
# Seconds kept free at the end of an invocation for closing SQLite and the
# S3 upload: a hard Lambda timeout skips ``finally`` and loses the whole run.
SAFETY_MARGIN = 75.0
DEFAULT_STEPS = ["ct", "tiled", "enrich", "classify", "alert"]


def scheduled_steps(now: datetime, daily_hour: int) -> list[str]:
    if now.hour == daily_hour:
        return ["ct", "tiled", "nrd", "enrich", "classify", "watch", "alert", "correlate"]
    return list(DEFAULT_STEPS)


def _load_secrets() -> None:
    """Copy secrets from SSM Parameter Store into the environment, once."""
    name = os.environ.get("RADAR_OPENROUTER_PARAM")
    if name and not os.environ.get("OPENROUTER_API_KEY"):
        ssm = boto3.client("ssm")
        value = ssm.get_parameter(Name=name, WithDecryption=True)["Parameter"]["Value"]
        os.environ["OPENROUTER_API_KEY"] = value


def _download(s3, bucket: str, key: str) -> None:
    try:
        s3.download_file(bucket, key, DB_PATH)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("404", "NoSuchKey"):
            raise
        log.info("no state in s3://%s/%s yet, starting fresh", bucket, key)
        if os.path.exists(DB_PATH):
            os.remove(DB_PATH)


def handler(event: dict | None, context: object = None) -> dict:
    event = event or {}
    if event.get("scheduled"):
        steps = scheduled_steps(datetime.now(UTC), int(os.environ.get("RADAR_DAILY_HOUR", "6")))
    else:
        steps = event.get("steps") or DEFAULT_STEPS
    bucket = os.environ["RADAR_BUCKET"]
    key = os.environ.get("RADAR_STATE_KEY", "state/radar.db")
    min_score = float(os.environ.get("RADAR_ALERT_MIN_SCORE", "0.7"))

    _load_secrets()
    s3 = boto3.client("s3")
    _download(s3, bucket, key)
    store = Store(DB_PATH)
    remaining_ms = getattr(context, "get_remaining_time_in_millis", None)
    deadline = (
        time.monotonic() + remaining_ms() / 1000 - SAFETY_MARGIN if remaining_ms else None
    )

    def time_left(step: str) -> bool:
        if deadline is not None and time.monotonic() > deadline:
            result.setdefault("skipped", []).append(step)
            log.warning("skipping %s: out of time", step)
            return False
        return True

    result: dict = {"steps": steps}
    try:
        if "ct" in steps and time_left("ct"):
            result["ct"] = pipeline.ingest_ct(
                store, event.get("max_logs"), int(event.get("max_entries", 5000))
            )
        if "tiled" in steps and time_left("tiled"):
            result["tiled"] = pipeline.ingest_tiled_ct(
                store,
                budget=float(os.environ.get("RADAR_TILED_BUDGET", pipeline.TILED_BUDGET)),
                deadline=deadline,
            )
        if "nrd" in steps and time_left("nrd"):
            day = (
                date.fromisoformat(event["nrd_date"])
                if event.get("nrd_date")
                else (datetime.now(UTC) - timedelta(days=1)).date()
            )
            result["nrd"] = pipeline.ingest_nrd(store, day)
        if "enrich" in steps and time_left("enrich"):
            result["enriched"] = pipeline.enrich_pending(
                store, limit=int(os.environ.get("RADAR_ENRICH_LIMIT", "150"))
            )
        if "classify" in steps and time_left("classify"):
            result["classified"] = pipeline.classify_pending(
                store, limit=int(os.environ.get("RADAR_CLASSIFY_LIMIT", "100"))
            )
        if "watch" in steps and time_left("watch"):
            result["watch_events"] = pipeline.recheck_watchlist(store)
        if "alert" in steps:  # cheap; always flush pending alerts
            result["alerts"] = pipeline.send_alerts(store, min_score)
        if "correlate" in steps and time_left("correlate"):
            result["cve_matched"] = pipeline.correlate(store)
    finally:
        # Persist whatever progress was made, even if a step failed.
        store.close()
        s3.upload_file(DB_PATH, bucket, key)
    log.info("result %s", result)
    return result
