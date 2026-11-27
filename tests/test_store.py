from datetime import UTC, datetime

from radar.store import Store


def make_store(tmp_path):
    return Store(tmp_path / "t.db")


def add(store, label="foo2shell", domain="foo2shell.com"):
    return store.add_candidate(
        label=label,
        domain=domain,
        product_hint="foo",
        source="ct",
        seen_at=datetime(2026, 11, 1, tzinfo=UTC),
        prefilter=0.8,
        reasons=["pattern:x2shell"],
    )


def test_candidate_dedup_by_label(tmp_path):
    store = make_store(tmp_path)
    assert add(store) is True
    assert add(store, domain="www.foo2shell.com") is False
    assert store.get("foo2shell")["domain"] == "foo2shell.com"


def test_verdict_and_alert_flow(tmp_path):
    store = make_store(tmp_path)
    add(store)
    assert [c["label"] for c in store.unclassified()] == ["foo2shell"]
    store.set_verdict("foo2shell", {"likely_disclosure": True}, 0.9)
    assert store.unclassified() == []
    assert [c["label"] for c in store.pending_alerts(0.7)] == ["foo2shell"]
    store.mark_alerted("foo2shell")
    assert store.pending_alerts(0.7) == []
    assert store.get("foo2shell")["verdict"] == {"likely_disclosure": True}


def test_ct_state_roundtrip(tmp_path):
    store = make_store(tmp_path)
    assert store.ct_last_index("https://log/") is None
    store.set_ct_last_index("https://log/", 5)
    store.set_ct_last_index("https://log/", 9)
    assert store.ct_last_index("https://log/") == 9
