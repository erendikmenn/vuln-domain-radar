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
    name = os.environ.get("RADAR_OPENAI_PARAM")
    if name and not os.environ.get("OPENAI_API_KEY"):
        ssm = boto3.client("ssm")
        value = ssm.get_parameter(Name=name, WithDecryption=True)["Parameter"]["Value"]
        os.environ["OPENAI_API_KEY"] = value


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
    if event.get("check_model") is True:
        # One fixed input, without touching the shared state or sending an alert.
        from radar import classify
        _load_secrets()
        with classify.make_client() as client:
            verdict = classify.classify(
                {"domain": "example.invalid", "label": "example", "source": "self-test"}, client
            )
        return {"model": classify.default_model(), "stage": verdict.data.get("disclosure_stage"),
                "refused": verdict.refused}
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

    result: dict = {"steps": steps}

    def run(step: str, result_key: str, fn, gated: bool = True) -> None:
        """Run one step; an error is recorded and the next step still runs."""
        if step not in steps:
            return
        if gated and deadline is not None and time.monotonic() > deadline:
            result.setdefault("skipped", []).append(step)
            log.warning("skipping %s: out of time", step)
            return
        try:
            result[result_key] = fn()
        except Exception as exc:
            log.exception("step %s failed", step)
            result.setdefault("errors", []).append(f"{step}: {type(exc).__name__}: {exc}")

    def nrd_day() -> date:
        if event.get("nrd_date"):
            return date.fromisoformat(event["nrd_date"])
        return (datetime.now(UTC) - timedelta(days=1)).date()

    try:
        # Tiled logs first: they carry most certificates.
        run("tiled", "tiled", lambda: pipeline.ingest_tiled_ct(
            store,
            budget=float(os.environ.get("RADAR_TILED_BUDGET", pipeline.TILED_BUDGET)),
            deadline=deadline,
        ))
        run("ct", "ct", lambda: pipeline.ingest_ct(
            store, event.get("max_logs"), int(event.get("max_entries", 5000)), deadline=deadline
        ))
        run("nrd", "nrd", lambda: pipeline.ingest_nrd(store, nrd_day()))
        run("enrich", "enriched", lambda: pipeline.enrich_pending(
            store, limit=int(os.environ.get("RADAR_ENRICH_LIMIT", "150")), deadline=deadline
        ))
        run("classify", "classified", lambda: pipeline.classify_pending(
            store, limit=int(os.environ.get("RADAR_CLASSIFY_LIMIT", "100")), deadline=deadline
        ))
        run("watch", "watch_events", lambda: pipeline.recheck_watchlist(
            store, min_score=min_score, deadline=deadline
        ))
        # Cheap; always flush pending alerts.
        run("alert", "alerts", lambda: pipeline.send_alerts(store, min_score), gated=False)
        run("correlate", "cve_matched", lambda: pipeline.correlate(store, deadline=deadline))
    finally:
        # Persist whatever progress was made, even if a step failed.
        store.close()
        s3.upload_file(DB_PATH, bucket, key)
    log.info("result %s", result)
    return result
