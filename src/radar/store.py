"""SQLite storage for candidates and CT polling state."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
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
"""


def _now() -> str:
    return datetime.now(UTC).isoformat()


class Store:
    def __init__(self, path: str | Path = "radar.db"):
        self.conn = sqlite3.connect(str(path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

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
        return cur.rowcount == 1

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
            "SELECT * FROM candidates WHERE verdict IS NULL ORDER BY first_seen LIMIT ?", (limit,)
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
    for key in ("reasons", "enrichment", "verdict"):
        if data.get(key):
            data[key] = json.loads(data[key])
    return data
