from datetime import UTC, datetime
from types import SimpleNamespace

from radar import pipeline
from radar.classify import Verdict
from radar.sources import DomainEvent
from radar.store import Store


def ev(domain, source="ct", seen=datetime(2026, 11, 1, tzinfo=UTC)):
    return DomainEvent(domain=domain, source=source, seen_at=seen, extra={"log": "Test Log"})


def test_ingest_keeps_only_new_candidates(tmp_path):
    store = Store(tmp_path / "p.db")
    seen, added = pipeline.ingest(
        store, [ev("example.com"), ev("foo2shell.com"), ev("www.foo2shell.com"), ev("redisbleed.io")]
    )
    assert (seen, added) == (4, 2)
    assert {c["label"] for c in store.all()} == {"foo2shell", "redisbleed"}


def test_classify_then_alert(tmp_path, monkeypatch, capsys):
    store = Store(tmp_path / "p.db")
    pipeline.ingest(store, [ev("foo2shell.com"), ev("redisbleed.io")])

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
    pipeline.ingest(store, [ev("foo2shell.com"), ev("redisbleed.io")])

    def flaky(cand, client):
        if cand["label"] == "redisbleed":
            raise RuntimeError("upstream 529")
        return Verdict(data={"likely_disclosure": True}, score=0.9)

    monkeypatch.setattr("radar.classify.classify", flaky)
    assert pipeline.classify_pending(store, client=SimpleNamespace()) == 1
    assert [c["label"] for c in store.unclassified()] == ["redisbleed"]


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


def test_ingest_uses_ct_gate_only_for_ct_names(tmp_path):
    store = Store(tmp_path / "p.db")
    pipeline.ingest(store, [ev("treescape.com"), ev("gasleak.org", source="smet")])
    assert {c["label"] for c in store.all()} == {"gasleak"}


def test_ct_sighting_of_watched_label_raises_first_cert_once(tmp_path):
    store = Store(tmp_path / "p.db")
    recent = datetime.now(UTC)
    pipeline.ingest(store, [ev("acmebleed.com", source="smet", seen=recent)])
    store.set_verdict("acmebleed", {"disclosure_stage": "upcoming"}, 0.8)

    pipeline.ingest(store, [ev("www.acmebleed.com", seen=recent), ev("acmebleed.com", seen=recent)])
    pipeline.ingest(store, [ev("mail.acmebleed.com", seen=recent)])

    events = store.pending_watch_events()
    assert [(e["label"], e["kind"], e["detail"]["name"], e["detail"]["log"]) for e in events] == [
        ("acmebleed", "first_cert", "www.acmebleed.com", "Test Log")
    ]
    assert store.get("acmebleed")["first_cert_at"] is not None


def test_cert_for_unwatched_label_is_recorded_without_event(tmp_path):
    store = Store(tmp_path / "p.db")
    pipeline.ingest(store, [ev("acmebleed.com", source="smet")])
    pipeline.ingest(store, [ev("acmebleed.com")])
    assert store.get("acmebleed")["first_cert_at"] is not None
    assert store.pending_watch_events() == []


def _watched(store, label, enrichment, score=0.8, alerted=True):
    pipeline.ingest(store, [ev(f"{label}.com", source="smet", seen=datetime.now(UTC))])
    store.set_enrichment(label, enrichment)
    store.set_verdict(label, {"disclosure_stage": "upcoming", "product": "Acme"}, score)
    if alerted:
        store.mark_alerted(label)


LIVE = {"resolves": True, "http_status": 200, "title": "AcmeBleed (CVE-2026-11111)",
        "text_snippet": "advisory " * 60, "words": 300, "text_hash": "b", "cve_ids": ["CVE-2026-11111"]}
PARKED = {"resolves": True, "http_status": 200, "title": "acmebleed.com",
          "text_snippet": "This domain is for sale", "words": 5, "text_hash": "a", "cve_ids": []}


def test_recheck_raises_site_live_and_cve_once(tmp_path, monkeypatch, capsys):
    store = Store(tmp_path / "p.db")
    _watched(store, "acmebleed", PARKED)
    monkeypatch.setattr(pipeline, "_enrich_one", lambda domain, client: dict(LIVE))
    monkeypatch.setattr(
        "radar.classify.classify",
        lambda cand, client: Verdict(data={"disclosure_stage": "upcoming", "product": "Acme"}, score=0.93),
    )
    assert pipeline.recheck_watchlist(store, client=SimpleNamespace()) == 2
    assert pipeline.send_alerts(store) == 2
    out = capsys.readouterr().out
    assert "artık içerik sunuyor (önce: parked)" in out and "skor 0.80 → 0.93" in out
    assert "CVE-2026-11111" in out
    assert pipeline.recheck_watchlist(store, client=SimpleNamespace()) == 0  # same page next day


def test_recheck_drops_event_when_classifier_says_irrelevant(tmp_path, monkeypatch):
    store = Store(tmp_path / "p.db")
    _watched(store, "acmebleed", PARKED)
    monkeypatch.setattr(pipeline, "_enrich_one", lambda domain, client: dict(LIVE))
    monkeypatch.setattr(
        "radar.classify.classify",
        lambda cand, client: Verdict(data={"disclosure_stage": "not_applicable"}, score=0.1),
    )
    assert pipeline.recheck_watchlist(store, client=SimpleNamespace()) == 0
    assert store.pending_watch_events() == []


def test_recheck_ignores_cve_already_in_title(tmp_path, monkeypatch):
    store = Store(tmp_path / "p.db")
    old = {k: v for k, v in LIVE.items() if k not in ("words", "text_hash", "cve_ids")}
    _watched(store, "nfs2shell", old)
    monkeypatch.setattr(pipeline, "_enrich_one", lambda domain, client: dict(LIVE))
    monkeypatch.setattr("radar.classify.classify", lambda *a: (_ for _ in ()).throw(AssertionError))
    assert pipeline.recheck_watchlist(store, client=SimpleNamespace()) == 0


def test_recheck_merges_into_first_alert_when_never_alerted(tmp_path, monkeypatch):
    store = Store(tmp_path / "p.db")
    _watched(store, "acmebleed", PARKED, score=0.6, alerted=False)
    monkeypatch.setattr(pipeline, "_enrich_one", lambda domain, client: dict(LIVE))
    monkeypatch.setattr("radar.classify.classify",
                        lambda cand, client: Verdict(data={"disclosure_stage": "upcoming"}, score=0.9))
    assert pipeline.recheck_watchlist(store, client=SimpleNamespace()) == 2
    assert pipeline.send_alerts(store) == 1  # one regular alert, watch events folded in


def test_classify_stops_waiting_at_deadline(tmp_path, monkeypatch):
    import threading

    store = Store(tmp_path / "p.db")
    pipeline.ingest(store, [ev("foo2shell.com"), ev("redisbleed.io")])
    release = threading.Event()

    def slow(cand, client):
        if cand["label"] == "redisbleed":
            release.wait(5)
        return Verdict(data={}, score=0.9)

    monkeypatch.setattr("radar.classify.classify", slow)
    import time as _t

    done = pipeline.classify_pending(store, client=SimpleNamespace(), deadline=_t.monotonic() + 0.5)
    release.set()
    assert done == 1
    assert [c["label"] for c in store.unclassified()] == ["redisbleed"]


def test_legacy_snapshot_only_sets_a_baseline(tmp_path, monkeypatch):
    store = Store(tmp_path / "p.db")
    _watched(store, "acmebleed", {"resolves": True, "http_status": 200, "title": "x", "text_snippet": "short"})
    monkeypatch.setattr(pipeline, "_enrich_one", lambda domain, client: dict(LIVE))
    monkeypatch.setattr("radar.classify.classify", lambda *a: (_ for _ in ()).throw(AssertionError))
    assert pipeline.recheck_watchlist(store, client=SimpleNamespace()) == 0
    assert store.get("acmebleed")["watch_state"]["class"] == "live"


def test_flaky_site_does_not_fire_site_live_again(tmp_path, monkeypatch):
    store = Store(tmp_path / "p.db")
    _watched(store, "acmebleed", PARKED)
    pages = iter([dict(LIVE, cve_ids=[], title="AcmeBleed"), {"resolves": True, "http_status": None},
                  dict(LIVE, cve_ids=[], title="AcmeBleed")])
    monkeypatch.setattr(pipeline, "_enrich_one", lambda domain, client: next(pages))
    monkeypatch.setattr("radar.classify.classify",
                        lambda cand, client: Verdict(data={"disclosure_stage": "upcoming"}, score=0.9))
    assert pipeline.recheck_watchlist(store, client=SimpleNamespace()) == 1   # live: event
    assert pipeline.recheck_watchlist(store, client=SimpleNamespace()) == 0   # timeout
    assert pipeline.recheck_watchlist(store, client=SimpleNamespace()) == 0   # back: no new event


def test_failed_reclassify_keeps_verdict_and_still_reports(tmp_path, monkeypatch):
    store = Store(tmp_path / "p.db")
    _watched(store, "acmebleed", PARKED)
    monkeypatch.setattr(pipeline, "_enrich_one", lambda domain, client: dict(LIVE))

    def broken(cand, client):
        raise RuntimeError("529 overloaded")

    monkeypatch.setattr("radar.classify.classify", broken)
    assert pipeline.recheck_watchlist(store, client=SimpleNamespace()) == 2
    assert store.get("acmebleed")["llm_score"] == 0.8


def test_refused_reclassify_does_not_drop_candidate(tmp_path, monkeypatch):
    store = Store(tmp_path / "p.db")
    _watched(store, "acmebleed", PARKED)
    monkeypatch.setattr(pipeline, "_enrich_one", lambda domain, client: dict(LIVE))
    monkeypatch.setattr("radar.classify.classify",
                        lambda cand, client: Verdict(data={"refused": True}, score=0.0, refused=True))
    assert pipeline.recheck_watchlist(store, client=SimpleNamespace()) == 2
    assert "acmebleed" in store.watched_labels()


def test_ct_sighting_before_domain_list_sets_first_cert(tmp_path, capsys):
    store = Store(tmp_path / "p.db")
    cert_time = datetime(2026, 11, 29, 9, 30, tzinfo=UTC)
    pipeline.ingest(store, [ev("www.zorbableed.com", seen=cert_time)])  # fails CT gate
    assert store.all() == []
    pipeline.ingest(store, [ev("zorbableed.com", source="smet", seen=datetime(2026, 11, 29, tzinfo=UTC))])
    assert store.get("zorbableed")["first_cert_at"] == cert_time.isoformat()
    store.set_verdict("zorbableed", {}, 0.9)
    pipeline.send_alerts(store)
    assert "İlk TLS sertifikası: 2026-11-29 09:30 UTC" in capsys.readouterr().out


def test_ct_seen_is_pruned(tmp_path):
    store = Store(tmp_path / "p.db")
    store.note_ct_seen("old", "old.com", datetime(2026, 11, 1, tzinfo=UTC), None)
    store.note_ct_seen("new", "new.com", datetime(2026, 11, 29, tzinfo=UTC), None)
    assert store.prune_ct_seen(7, now=datetime(2026, 11, 30, tzinfo=UTC)) == 1
    assert store.ct_seen_labels() == {"new"}
