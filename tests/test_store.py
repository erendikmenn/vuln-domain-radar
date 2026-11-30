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


def _add(store, label, source="smet", seen=datetime(2026, 11, 27, tzinfo=UTC)):
    store.add_candidate(label=label, domain=f"{label}.com", product_hint=None, source=source,
                        seen_at=seen, prefilter=0.8, reasons=[])


def test_old_database_is_migrated(tmp_path):
    import sqlite3

    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.executescript(
        "CREATE TABLE candidates (label TEXT PRIMARY KEY, domain TEXT NOT NULL, product_hint TEXT,"
        " source TEXT NOT NULL, first_seen TEXT NOT NULL, prefilter REAL NOT NULL, reasons TEXT NOT NULL,"
        " enrichment TEXT, verdict TEXT, llm_score REAL, alerted_at TEXT, cve_id TEXT, cvss REAL,"
        " cve_published TEXT);"
        "INSERT INTO candidates (label, domain, source, first_seen, prefilter, reasons)"
        " VALUES ('a2shell', 'a2shell.com', 'ct', '2026-11-27T00:00:00+00:00', 0.8, '[]'),"
        "        ('b2shell', 'b2shell.com', 'smet', '2026-11-27T00:00:00+00:00', 0.8, '[]');"
    )
    conn.commit()
    conn.close()
    store = Store(path)
    assert store.get("a2shell")["first_cert_at"] == "2026-11-27T00:00:00+00:00"
    assert store.get("b2shell")["first_cert_at"] is None
    Store(path).close()  # second open is a no-op


def test_watchlist_selection_and_first_cert(tmp_path):
    store = Store(tmp_path / "w.db")
    now = datetime(2026, 11, 30, tzinfo=UTC)
    for label, score, stage in [("hot2shell", 0.8, "upcoming"), ("old2shell", 0.9, "historical"),
                                ("meh2shell", 0.3, "upcoming"), ("none2shell", 0.6, None)]:
        _add(store, label)
        store.set_verdict(label, {"disclosure_stage": stage} if stage else {}, score)
    _add(store, "stale2shell", seen=datetime(2026, 8, 1, tzinfo=UTC))
    store.set_verdict("stale2shell", {"disclosure_stage": "upcoming"}, 0.9)

    assert store.watched_labels(now) == {"hot2shell", "none2shell"}
    assert [c["label"] for c in store.watched(now)] == ["hot2shell", "none2shell"]

    seen = datetime(2026, 11, 30, 5, tzinfo=UTC)
    assert store.note_cert("hot2shell", seen) is True
    assert store.note_cert("hot2shell", seen) is False
    assert store.labels_with_cert() == {"hot2shell"}

    _add(store, "fromct2shell", source="ct")
    assert store.get("fromct2shell")["first_cert_at"] is not None


def test_watch_events_are_deduplicated(tmp_path):
    store = Store(tmp_path / "e.db")
    _add(store, "hot2shell")
    store.set_verdict("hot2shell", {"product": "Hot"}, 0.8)
    assert store.add_watch_event("hot2shell", "first_cert", {"name": "www.hot2shell.com"})
    assert not store.add_watch_event("hot2shell", "first_cert", {"name": "x"})
    pending = store.pending_watch_events()
    assert [(p["label"], p["kind"], p["detail"]["name"], p["verdict"]["product"]) for p in pending] == [
        ("hot2shell", "first_cert", "www.hot2shell.com", "Hot")
    ]
    store.mark_watch_alerted("hot2shell", "first_cert")
    assert store.pending_watch_events() == []
