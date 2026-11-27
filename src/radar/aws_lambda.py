"""AWS Lambda entry point.

State lives in a single SQLite file in S3: it is downloaded to /tmp at the
start of an invocation and uploaded at the end. The function runs with a
reserved concurrency of 1, so only one invocation ever writes the file.

Event shape (all keys optional)::

    {"steps": ["ct", "nrd", "enrich", "classify", "alert", "correlate"],
     "nrd_date": "2026-11-26", "max_logs": 10, "max_entries": 5000}

The hourly schedule sends ``{"scheduled": true}``: every hour runs the
default steps, and the run at ``RADAR_DAILY_HOUR`` (UTC) also ingests
yesterday's newly registered domains and checks NVD for matches. A single
hourly schedule (with retries off) means two invocations never overlap.
"""

from __future__ import annotations

import logging
import os
from datetime import UTC, date, datetime, timedelta

import boto3
from botocore.exceptions import ClientError

from radar import pipeline
from radar.store import Store

log = logging.getLogger("radar")
log.setLevel(logging.INFO)

DB_PATH = "/tmp/radar.db"
DEFAULT_STEPS = ["ct", "enrich", "classify", "alert"]


def scheduled_steps(now: datetime, daily_hour: int) -> list[str]:
    if now.hour == daily_hour:
        return ["ct", "nrd", "enrich", "classify", "alert", "correlate"]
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
    result: dict = {"steps": steps}
    try:
        if "ct" in steps:
            result["ct"] = pipeline.ingest_ct(
                store, event.get("max_logs"), int(event.get("max_entries", 5000))
            )
        if "nrd" in steps:
            day = (
                date.fromisoformat(event["nrd_date"])
                if event.get("nrd_date")
                else (datetime.now(UTC) - timedelta(days=1)).date()
            )
            result["nrd"] = pipeline.ingest_nrd(store, day)
        if "enrich" in steps:
            result["enriched"] = pipeline.enrich_pending(
                store, limit=int(os.environ.get("RADAR_ENRICH_LIMIT", "150"))
            )
        if "classify" in steps:
            result["classified"] = pipeline.classify_pending(
                store, limit=int(os.environ.get("RADAR_CLASSIFY_LIMIT", "100"))
            )
        if "alert" in steps:
            result["alerts"] = pipeline.send_alerts(store, min_score)
        if "correlate" in steps:
            result["cve_matched"] = pipeline.correlate(store)
    finally:
        # Persist whatever progress was made, even if a step failed.
        store.close()
        s3.upload_file(DB_PATH, bucket, key)
    log.info("result %s", result)
    return result
