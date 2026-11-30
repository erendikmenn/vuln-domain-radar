from datetime import UTC, datetime
from types import SimpleNamespace

from radar import pipeline
from radar.classify import Verdict
from radar.sources import DomainEvent
from radar.store import Store


def ev(domain):
    return DomainEvent(domain=domain, source="ct", seen_at=datetime(2026, 11, 1, tzinfo=UTC))


def test_ingest_keeps_only_new_candidates(tmp_path):
    store = Store(tmp_path / "p.db")
    seen, added = pipeline.ingest(
        store, [ev("example.com"), ev("foo2shell.com"), ev("www.foo2shell.com"), ev("barbleed.io")]
    )
    assert (seen, added) == (4, 2)
    assert {c["label"] for c in store.all()} == {"foo2shell", "barbleed"}


def test_classify_then_alert(tmp_path, monkeypatch, capsys):
    store = Store(tmp_path / "p.db")
    pipeline.ingest(store, [ev("foo2shell.com"), ev("barbleed.io")])

    def fake_classify(cand, client):
        high = cand["label"] == "foo2shell"
        return Verdict(data={"likely_disclosure": high}, score=0.9 if high else 0.2)

    monkeypatch.setattr("radar.classify.classify", fake_classify)
    assert pipeline.classify_pending(store, client=SimpleNamespace()) == 2
    assert pipeline.send_alerts(store, min_score=0.7) == 1
    assert "foo2shell.com" in capsys.readouterr().out
    assert pipeline.send_alerts(store, min_score=0.7) == 0


def test_classify_failure_leaves_candidate_for_next_run(tmp_path, monkeypatch):
    store = Store(tmp_path / "p.db")
    pipeline.ingest(store, [ev("foo2shell.com"), ev("barbleed.io")])

    def flaky(cand, client):
        if cand["label"] == "barbleed":
            raise RuntimeError("upstream 529")
        return Verdict(data={"likely_disclosure": True}, score=0.9)

    monkeypatch.setattr("radar.classify.classify", flaky)
    assert pipeline.classify_pending(store, client=SimpleNamespace()) == 1
    assert [c["label"] for c in store.unclassified()] == ["barbleed"]


def test_correlate_fills_cvss_once_nvd_scores_it(tmp_path, monkeypatch):
    store = Store(tmp_path / "p.db")
    pipeline.ingest(store, [ev("foo2shell.com")])
    store.set_verdict("foo2shell", {}, 0.9)
    store.set_cve("foo2shell", "CVE-2026-1", None, "2026-11-19T00:00:00.000")
    record = {"id": "CVE-2026-1", "published": "2026-11-19T00:00:00.000",
              "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8}}]}}
    monkeypatch.setattr("radar.cve.lookup", lambda client, cve_id: record)
    pipeline.correlate(store, delay=0)
    assert store.get("foo2shell")["cvss"] == 9.8


def test_ingest_tiled_ct_saves_progress_per_log_and_survives_errors(tmp_path, monkeypatch):
    from radar.sources import tiled_ct

    store = Store(tmp_path / "p.db")
    good = tiled_ct.TiledLog("Good", "https://good.example/")
    bad = tiled_ct.TiledLog("Bad", "https://bad.example/")
    store.set_ct_last_index(bad.url, 41)
    monkeypatch.setattr(tiled_ct, "usable_tiled_logs", lambda client, ops: [good, bad])

    def fake_poll(client, lg, last_index, **kw):
        if lg is bad:
            yield 99, [ev("bad2shell.com")]
            raise tiled_ct.RateLimited("bad")
        assert last_index is None
        yield 255, [ev("www.good2shell.com"), ev("example2.com")]
        yield 511, []

    monkeypatch.setattr(tiled_ct, "poll_tiled_log", fake_poll)
    seen, added = pipeline.ingest_tiled_ct(store, operators=["x"])
    assert (seen, added) == (3, 2)
    assert store.ct_last_index(good.url) == 511
    assert store.ct_last_index(bad.url) == 99
    assert {c["label"] for c in store.all()} == {"good2shell", "bad2shell"}


def test_user_agent_includes_contact(monkeypatch):
    monkeypatch.setenv("RADAR_CONTACT_EMAIL", "ops@example.org")
    assert pipeline.user_agent().endswith("; ops@example.org)")
    monkeypatch.delenv("RADAR_CONTACT_EMAIL")
    assert "@" not in pipeline.user_agent()
