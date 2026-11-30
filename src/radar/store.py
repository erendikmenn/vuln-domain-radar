"""SQLite storage for candidates and CT polling state."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS candidates (
    label          TEXT PRIMARY KEY,
    domain         TEXT NOT NULL,
    product_hint   TEXT,
    source         TEXT NOT NULL,
    first_seen     TEXT NOT NULL,
    prefilter      REAL NOT NULL,
    reasons        TEXT NOT NULL,
    enrichment     TEXT,
    verdict        TEXT,
    llm_score      REAL,
    alerted_at     TEXT,
    cve_id         TEXT,
    cvss           REAL,
    cve_published  TEXT
);
CREATE TABLE IF NOT EXISTS ct_state (
    log_url    TEXT PRIMARY KEY,
    last_index INTEGER NOT NULL
);
-- Names seen in CT that pass the broad filter but not the CT gate. If the
-- label later arrives from a domain list, its certificate date is known.
CREATE TABLE IF NOT EXISTS ct_seen (
    label   TEXT PRIMARY KEY,
    domain  TEXT NOT NULL,
    seen_at TEXT NOT NULL,
    log     TEXT
);
CREATE TABLE IF NOT EXISTS watch_events (
    label       TEXT NOT NULL,
    kind        TEXT NOT NULL,   -- first_cert | site_live | cve_on_page
    detected_at TEXT NOT NULL,
    detail      TEXT NOT NULL,   -- JSON
    alerted_at  TEXT,
    PRIMARY KEY (label, kind)
);
"""

# Columns added after the first release; added to older databases on open.
MIGRATIONS = {
    "first_cert_at": "TEXT",      # first TLS certificate seen in CT for the label
    "watch_state": "TEXT",        # JSON: last front-page snapshot of a watched site
    "watch_checked_at": "TEXT",
}

WATCH_DAYS = 60
WATCH_MIN_SCORE = 0.5
UNWATCHED_STAGES = ("historical", "not_applicable")


def _now() -> str:
    return datetime.now(UTC).isoformat()


class Store:
    def __init__(self, path: str | Path = "radar.db"):
        self.conn = sqlite3.connect(str(path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self._migrate()

    def _migrate(self) -> None:
        have = {r["name"] for r in self.conn.execute("PRAGMA table_info(candidates)")}
        for column, kind in MIGRATIONS.items():
            if column not in have:
                self.conn.execute(f"ALTER TABLE candidates ADD COLUMN {column} {kind}")
                if column == "first_cert_at":
                    # Candidates found in CT already had a certificate then.
                    self.conn.execute(
                        "UPDATE candidates SET first_cert_at = first_seen WHERE source = 'ct'"
                    )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # --- candidates -------------------------------------------------------

    def add_candidate(
        self,
        *,
        label: str,
        domain: str,
        product_hint: str | None,
        source: str,
        seen_at: datetime,
        prefilter: float,
        reasons: list[str],
    ) -> bool:
        """Insert a new candidate keyed by brand label. Returns False if already known."""
        cur = self.conn.execute(
            "INSERT OR IGNORE INTO candidates "
            "(label, domain, product_hint, source, first_seen, prefilter, reasons) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (label, domain, product_hint, source, seen_at.isoformat(), prefilter, json.dumps(reasons)),
        )
        self.conn.commit()
        if cur.rowcount == 1:
            if source == "ct":
                cert_at = seen_at.isoformat()
            else:
                row = self.conn.execute("SELECT seen_at FROM ct_seen WHERE label = ?", (label,)).fetchone()
                cert_at = row["seen_at"] if row else None
            if cert_at:
                self.conn.execute(
                    "UPDATE candidates SET first_cert_at = ? WHERE label = ?", (cert_at, label)
                )
                self.conn.commit()
        return cur.rowcount == 1

    def note_ct_seen(self, label: str, domain: str, seen_at: datetime, log: str | None) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO ct_seen (label, domain, seen_at, log) VALUES (?, ?, ?, ?)",
            (label, domain, seen_at.isoformat(), log),
        )
        self.conn.commit()

    def ct_seen_labels(self) -> set[str]:
        return {r["label"] for r in self.conn.execute("SELECT label FROM ct_seen")}

    def prune_ct_seen(self, days: int = 7, now: datetime | None = None) -> int:
        cutoff = ((now or datetime.now(UTC)) - timedelta(days=days)).isoformat()
        cur = self.conn.execute("DELETE FROM ct_seen WHERE seen_at < ?", (cutoff,))
        self.conn.commit()
        return cur.rowcount

    def set_enrichment(self, label: str, enrichment: dict) -> None:
        self.conn.execute(
            "UPDATE candidates SET enrichment = ? WHERE label = ?", (json.dumps(enrichment), label)
        )
        self.conn.commit()

    def set_verdict(self, label: str, verdict: dict, score: float) -> None:
        self.conn.execute(
            "UPDATE candidates SET verdict = ?, llm_score = ? WHERE label = ?",
            (json.dumps(verdict), score, label),
        )
        self.conn.commit()

    def mark_alerted(self, label: str) -> None:
        self.conn.execute("UPDATE candidates SET alerted_at = ? WHERE label = ?", (_now(), label))
        self.conn.commit()

    def set_cve(self, label: str, cve_id: str, cvss: float | None, published: str | None) -> None:
        self.conn.execute(
            "UPDATE candidates SET cve_id = ?, cvss = ?, cve_published = ? WHERE label = ?",
            (cve_id, cvss, published, label),
        )
        self.conn.commit()

    def get(self, label: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM candidates WHERE label = ?", (label,)).fetchone()
        return _row(row) if row else None

    def unclassified(self, limit: int = 100) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM candidates WHERE verdict IS NULL "
            "ORDER BY prefilter DESC, first_seen LIMIT ?", (limit,)
        ).fetchall()
        return [_row(r) for r in rows]

    def pending_alerts(self, min_score: float) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM candidates WHERE alerted_at IS NULL AND llm_score >= ? "
            "ORDER BY llm_score DESC",
            (min_score,),
        ).fetchall()
        return [_row(r) for r in rows]

    def without_cve(self, min_score: float) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM candidates WHERE cve_id IS NULL AND llm_score >= ?", (min_score,)
        ).fetchall()
        return [_row(r) for r in rows]

    def missing_cvss(self) -> list[dict]:
        """Matched CVEs that NVD had not scored yet when we found them."""
        rows = self.conn.execute(
            "SELECT * FROM candidates WHERE cve_id IS NOT NULL AND cvss IS NULL"
        ).fetchall()
        return [_row(r) for r in rows]

    def all(self, min_score: float = 0.0) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM candidates WHERE COALESCE(llm_score, prefilter) >= ? "
            "ORDER BY first_seen DESC",
            (min_score,),
        ).fetchall()
        return [_row(r) for r in rows]

    # --- watchlist ----------------------------------------------------------

    _WATCHED = (
        "llm_score >= ? AND first_seen >= ? "
        "AND COALESCE(json_extract(verdict, '$.disclosure_stage'), '') NOT IN (?, ?)"
    )

    def _watch_args(self, now: datetime | None) -> tuple:
        since = (now or datetime.now(UTC)) - timedelta(days=WATCH_DAYS)
        return (WATCH_MIN_SCORE, since.isoformat(), *UNWATCHED_STAGES)

    def watched(self, now: datetime | None = None) -> list[dict]:
        """Flagged, still-relevant candidates whose sites we keep checking."""
        rows = self.conn.execute(
            f"SELECT * FROM candidates WHERE {self._WATCHED} ORDER BY llm_score DESC",
            self._watch_args(now),
        ).fetchall()
        return [_row(r) for r in rows]

    def watched_labels(self, now: datetime | None = None) -> set[str]:
        return {
            r["label"]
            for r in self.conn.execute(
                f"SELECT label FROM candidates WHERE {self._WATCHED}", self._watch_args(now)
            )
        }

    def all_labels(self) -> set[str]:
        return {r["label"] for r in self.conn.execute("SELECT label FROM candidates")}

    def labels_with_cert(self) -> set[str]:
        return {
            r["label"]
            for r in self.conn.execute("SELECT label FROM candidates WHERE first_cert_at IS NOT NULL")
        }

    def note_cert(self, label: str, seen_at: datetime) -> bool:
        """Record the first certificate for a known label. True if it is the first."""
        cur = self.conn.execute(
            "UPDATE candidates SET first_cert_at = ? WHERE label = ? AND first_cert_at IS NULL",
            (seen_at.isoformat(), label),
        )
        self.conn.commit()
        return cur.rowcount == 1

    def set_watch_state(self, label: str, state: dict) -> None:
        self.conn.execute(
            "UPDATE candidates SET watch_state = ?, watch_checked_at = ? WHERE label = ?",
            (json.dumps(state), _now(), label),
        )
        self.conn.commit()

    def add_watch_event(self, label: str, kind: str, detail: dict) -> bool:
        """Record a watch event once per (label, kind). True if it is new."""
        cur = self.conn.execute(
            "INSERT OR IGNORE INTO watch_events (label, kind, detected_at, detail) VALUES (?, ?, ?, ?)",
            (label, kind, _now(), json.dumps(detail)),
        )
        self.conn.commit()
        return cur.rowcount == 1

    def pending_watch_events(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT e.label, e.kind, e.detected_at, e.detail, c.domain, c.llm_score, c.first_seen, "
            "c.source, c.verdict, c.cve_id, c.cvss "
            "FROM watch_events e JOIN candidates c USING (label) "
            "WHERE e.alerted_at IS NULL ORDER BY e.detected_at"
        ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            item["detail"] = json.loads(item["detail"])
            item["verdict"] = json.loads(item["verdict"]) if item["verdict"] else {}
            out.append(item)
        return out

    def mark_watch_alerted(self, label: str, kind: str) -> None:
        self.conn.execute(
            "UPDATE watch_events SET alerted_at = ? WHERE label = ? AND kind = ?", (_now(), label, kind)
        )
        self.conn.commit()

    # --- CT state ---------------------------------------------------------

    def ct_last_index(self, log_url: str) -> int | None:
        row = self.conn.execute(
            "SELECT last_index FROM ct_state WHERE log_url = ?", (log_url,)
        ).fetchone()
        return row["last_index"] if row else None

    def set_ct_last_index(self, log_url: str, index: int) -> None:
        self.conn.execute(
            "INSERT INTO ct_state (log_url, last_index) VALUES (?, ?) "
            "ON CONFLICT(log_url) DO UPDATE SET last_index = excluded.last_index",
            (log_url, index),
        )
        self.conn.commit()


def _row(row: sqlite3.Row) -> dict:
    data = dict(row)
    for key in ("reasons", "enrichment", "verdict", "watch_state"):
        if data.get(key):
            data[key] = json.loads(data[key])
    return data
