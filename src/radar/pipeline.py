"""Pipeline steps wiring sources, filter, enrichment, classifier and alerts."""

from __future__ import annotations

import logging
import time
from collections.abc import Iterable
from datetime import date

import httpx

from radar import cve, filters, notify
from radar.enrich import USER_AGENT, enrich
from radar.sources import DomainEvent
from radar.sources import ct, nrd, smet
from radar.store import Store

log = logging.getLogger("radar")


def http_client() -> httpx.Client:
    return httpx.Client(timeout=15.0, headers={"User-Agent": USER_AGENT})


def ingest(store: Store, events: Iterable[DomainEvent]) -> tuple[int, int]:
    """Pre-filter events and store new candidates. Returns (seen, added)."""
    seen = added = 0
    for event in events:
        seen += 1
        cand = filters.is_candidate(event.domain)
        if cand is None:
            continue
        if store.add_candidate(
            label=cand.label,
            domain=cand.domain,
            product_hint=cand.product_hint,
            source=event.source,
            seen_at=event.seen_at,
            prefilter=cand.score,
            reasons=cand.reasons,
        ):
            added += 1
            log.info("candidate %s (%s)", cand.domain, ",".join(cand.reasons))
    return seen, added


CT_LOG_BUDGET = 60.0  # seconds per log per run; slow logs resume next run


def ingest_ct(
    store: Store,
    max_logs: int | None = None,
    max_entries: int = 5000,
    log_budget: float | None = CT_LOG_BUDGET,
) -> tuple[int, int]:
    total_seen = total_added = 0
    with http_client() as client:
        logs = ct.usable_logs(client)[:max_logs] if max_logs else ct.usable_logs(client)
        for log_ in logs:
            last = store.ct_last_index(log_.url)
            newest = last

            def events():
                nonlocal newest
                for index, event in ct.poll_log(
                    client, log_, last, max_entries=max_entries, time_budget=log_budget
                ):
                    newest = index if newest is None else max(newest, index)
                    yield event

            try:
                seen, added = ingest(store, events())
            except httpx.HTTPError as exc:
                log.warning("skip CT log %s: %s", log_.description, exc)
                continue
            finally:
                if newest is not None and newest != last:
                    store.set_ct_last_index(log_.url, newest)
            total_seen += seen
            total_added += added
            log.info("%s: %d names, %d new candidates", log_.description, seen, added)
    return total_seen, total_added


NRD_FEEDS = {
    "smet": smet.iter_day,
    "whoisds": nrd.fetch_day,
}


def ingest_nrd(
    store: Store, day: date, feeds: Iterable[str] = ("smet", "whoisds")
) -> tuple[int, int]:
    """Ingest one day from each newly-registered-domain feed.

    The feeds overlap only partly (WhoisDS carries ccTLDs that smet.cz lacks
    and vice versa), so both are read; duplicates collapse on the brand label.
    """
    total_seen = total_added = 0
    with httpx.Client(timeout=120.0, follow_redirects=True) as client:
        for name in feeds:
            try:
                seen, added = ingest(store, NRD_FEEDS[name](client, day))
            except httpx.HTTPError as exc:
                log.warning("skip NRD feed %s: %s", name, exc)
                continue
            log.info("%s %s: %d names, %d new candidates", name, day, seen, added)
            total_seen += seen
            total_added += added
    return total_seen, total_added


def enrich_pending(store: Store, limit: int = 100) -> int:
    done = 0
    with httpx.Client(timeout=8.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as c:
        for cand in store.unclassified(limit):
            if cand.get("enrichment") is not None:
                continue
            try:
                result = enrich(cand["domain"], c).to_dict()
            except Exception as exc:  # one odd domain must not stop the run
                log.warning("enrich failed for %s: %s", cand["domain"], exc)
                result = {"resolves": False, "addresses": [], "error": f"{type(exc).__name__}: {exc}"}
            store.set_enrichment(cand["label"], result)
            done += 1
    return done


def classify_pending(store: Store, limit: int = 50, client=None) -> int:
    from radar.classify import classify, make_client

    client = client or make_client()
    done = 0
    for cand in store.unclassified(limit):
        verdict = classify(cand, client)
        store.set_verdict(cand["label"], verdict.data, verdict.score)
        done += 1
        if verdict.refused:
            log.warning("classifier refused %s (%s)", cand["domain"], verdict.data.get("category"))
    return done


def send_alerts(store: Store, min_score: float = 0.7) -> int:
    sent = 0
    for cand in store.pending_alerts(min_score):
        notify.send(cand)
        store.mark_alerted(cand["label"])
        sent += 1
    return sent


def correlate(store: Store, min_score: float = 0.5, delay: float = 6.0) -> int:
    """Match flagged candidates to CVEs. ``delay`` respects NVD's public rate limit."""
    found = 0
    with http_client() as client:
        for i, cand in enumerate(store.without_cve(min_score)):
            if i:
                time.sleep(delay)
            try:
                match = cve.match_candidate(client, cand)
            except httpx.HTTPError as exc:
                log.warning("NVD lookup failed for %s: %s", cand["label"], exc)
                continue
            if match:
                store.set_cve(cand["label"], match.cve_id, match.cvss, match.published)
                lead = cve.lead_time_days(cand["first_seen"], match.published)
                log.info("%s -> %s (CVSS %s, %.1f days early)", cand["domain"], match.cve_id, match.cvss, lead)
                found += 1
    return found
