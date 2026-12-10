from datetime import UTC, datetime

from radar import aws_lambda, pipeline
from radar.sources import DomainEvent
from radar.store import Store


class FakeS3:
    """In-memory stand-in for the two S3 calls the handler makes."""

    def __init__(self):
        self.objects: dict[str, bytes] = {}

    def download_file(self, bucket, key, path):
        from botocore.exceptions import ClientError

        if key not in self.objects:
            raise ClientError({"Error": {"Code": "404"}}, "HeadObject")
        with open(path, "wb") as f:
            f.write(self.objects[key])

    def upload_file(self, path, bucket, key):
        with open(path, "rb") as f:
            self.objects[key] = f.read()


def test_handler_persists_state_between_runs(tmp_path, monkeypatch):
    s3 = FakeS3()
    monkeypatch.setattr(aws_lambda, "DB_PATH", str(tmp_path / "radar.db"))
    monkeypatch.setattr(aws_lambda.boto3, "client", lambda name: s3)
    monkeypatch.setenv("RADAR_BUCKET", "b")
    monkeypatch.delenv("RADAR_OPENAI_PARAM", raising=False)

    def fake_nrd(store, day):
        ev = DomainEvent("foo2shell.com", "smet", datetime(2026, 11, 26, tzinfo=UTC))
        return pipeline.ingest(store, [ev])

    monkeypatch.setattr(pipeline, "ingest_nrd", fake_nrd)

    first = aws_lambda.handler({"steps": ["nrd"], "nrd_date": "2026-11-26"})
    assert first["nrd"] == (1, 1)
    assert "state/radar.db" in s3.objects

    # Fresh /tmp, as on a cold start: state must come back from "S3".
    (tmp_path / "radar.db").unlink()
    second = aws_lambda.handler({"steps": ["nrd"], "nrd_date": "2026-11-26"})
    assert second["nrd"] == (1, 0)

    (tmp_path / "radar.db").write_bytes(s3.objects["state/radar.db"])
    assert Store(tmp_path / "radar.db").get("foo2shell") is not None


def test_scheduled_steps_add_daily_work_once_a_day():
    assert aws_lambda.scheduled_steps(datetime(2026, 11, 27, 6, 0, tzinfo=UTC), 6) == [
        "ct", "tiled", "nrd", "enrich", "classify", "watch", "alert", "correlate",
    ]
    assert "nrd" not in aws_lambda.scheduled_steps(datetime(2026, 11, 27, 7, 0, tzinfo=UTC), 6)


def test_handler_skips_steps_when_lambda_time_runs_out(tmp_path, monkeypatch):
    s3 = FakeS3()
    monkeypatch.setattr(aws_lambda, "DB_PATH", str(tmp_path / "radar.db"))
    monkeypatch.setattr(aws_lambda.boto3, "client", lambda name: s3)
    monkeypatch.setenv("RADAR_BUCKET", "b")
    monkeypatch.delenv("RADAR_OPENAI_PARAM", raising=False)
    monkeypatch.setattr(pipeline, "ingest_ct", lambda *a, **k: (_ for _ in ()).throw(AssertionError("ran")))

    class Ctx:
        def get_remaining_time_in_millis(self):
            return 30_000  # less than the safety margin

    result = aws_lambda.handler({"steps": ["ct", "alert"]}, Ctx())
    assert result["skipped"] == ["ct"]
    assert result["alerts"] == 0
    assert "state/radar.db" in s3.objects


def test_failing_step_does_not_stop_the_others(tmp_path, monkeypatch):
    s3 = FakeS3()
    monkeypatch.setattr(aws_lambda, "DB_PATH", str(tmp_path / "radar.db"))
    monkeypatch.setattr(aws_lambda.boto3, "client", lambda name: s3)
    monkeypatch.setenv("RADAR_BUCKET", "b")
    monkeypatch.delenv("RADAR_OPENAI_PARAM", raising=False)

    def boom(*a, **k):
        raise RuntimeError("gstatic 503")

    monkeypatch.setattr(pipeline, "ingest_tiled_ct", boom)
    monkeypatch.setattr(pipeline, "ingest_ct", lambda *a, **k: (5, 0))
    result = aws_lambda.handler({"steps": ["tiled", "ct", "alert"]})
    assert result["errors"] == ["tiled: RuntimeError: gstatic 503"]
    assert result["ct"] == (5, 0) and result["alerts"] == 0
    assert "state/radar.db" in s3.objects


def test_model_check_does_not_open_state_or_notify(monkeypatch):
    from contextlib import nullcontext
    from radar import classify
    monkeypatch.delenv("RADAR_BUCKET", raising=False)
    monkeypatch.delenv("RADAR_OPENAI_PARAM", raising=False)
    monkeypatch.delenv("RADAR_MODEL", raising=False)
    monkeypatch.setattr(classify, "make_client", lambda: nullcontext(object()))
    def verdict(candidate, client):
        assert candidate["domain"] == "example.invalid"
        return classify.Verdict({"disclosure_stage": "not_applicable"}, 0)
    monkeypatch.setattr(classify, "classify", verdict)
    assert aws_lambda.handler({"check_model": True}) == {
        "model": classify.DEFAULT_MODEL, "stage": "not_applicable", "refused": False,
    }
