"""Pipeline steps wiring sources, filter, enrichment, classifier and alerts."""

from __future__ import annotations

import logging
import os
import queue
import threading
import time
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import date

import httpx

from radar import cve, filters, notify
from radar.enrich import USER_AGENT, enrich
from radar.sources import DomainEvent
from radar.sources import ct, nrd, smet, tiled_ct
from radar.store import Store

log = logging.getLogger("radar")


def user_agent() -> str:
    """Our User-Agent, with a contact address when RADAR_CONTACT_EMAIL is set.

    Some CT operators (Geomys) rate-limit monitors that give no contact.
    """
    contact = os.environ.get("RADAR_CONTACT_EMAIL")
    return f"{USER_AGENT[:-1]}; {contact})" if contact else USER_AGENT


def http_client(timeout: float = 15.0, **kw) -> httpx.Client:
    return httpx.Client(timeout=timeout, headers={"User-Agent": user_agent()}, **kw)


@dataclass
class IngestCache:
    """Label sets loaded once per batch of events instead of per name."""

    known: set[str]
    watched: set[str]
    certified: set[str]
    ct_seen: set[str]

    @classmethod
    def load(cls, store: Store) -> IngestCache:
        return cls(
            store.all_labels(), store.watched_labels(), store.labels_with_cert(), store.ct_seen_labels()
        )


def _note_cert(store: Store, cache: IngestCache, label: str, event: DomainEvent) -> None:
    """First TLS certificate for a known label; a watch event if it is watched."""
    if label in cache.certified:
        return
    cache.certified.add(label)
    if store.note_cert(label, event.seen_at) and label in cache.watched:
        store.add_watch_event(label, "first_cert", {
            "name": event.domain,
            "log": (event.extra or {}).get("log"),
            "seen_at": event.seen_at.isoformat(),
        })
        log.info("watch: first certificate for %s (%s)", label, event.domain)


def ingest(
    store: Store, events: Iterable[DomainEvent], cache: IngestCache | None = None
) -> tuple[int, int]:
    """Pre-filter events and store new candidates. Returns (seen, added).

    Names of already known labels are not re-added; when they come from CT
    they record the label's first certificate, which for a watched label
    means its site is about to go live. New CT names pass the stricter
    vocabulary gate, other sources the broad filter.
    """
    cache = cache or IngestCache.load(store)
    seen = added = 0
    for event in events:
        seen += 1
        if not filters.PREFILTER.search(event.domain):
            continue
        is_ct = event.source == "ct"
        label = filters.brand_label(event.domain)
        if label in cache.known:
            if is_ct:
                _note_cert(store, cache, label, event)
            continue
        cand = (filters.is_candidate_ct if is_ct else filters.is_candidate)(event.domain)
        if cand is None:
            if is_ct and label not in cache.ct_seen and filters.is_candidate(event.domain):
                # Not worth a candidate from CT, but if a domain list brings
                # it tomorrow we will know when it got its certificate.
                cache.ct_seen.add(label)
                store.note_ct_seen(label, event.domain, event.seen_at, (event.extra or {}).get("log"))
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
        cache.known.add(cand.label)
        if is_ct:
            cache.certified.add(cand.label)
    return seen, added


CT_LOG_BUDGET = 60.0  # seconds per log per run; slow logs resume next run


def ingest_ct(
    store: Store,
    max_logs: int | None = None,
    max_entries: int = 5000,
    log_budget: float | None = CT_LOG_BUDGET,
    deadline: float | None = None,
) -> tuple[int, int]:
    total_seen = total_added = 0
    with http_client() as client:
        logs = ct.usable_logs(client)[:max_logs] if max_logs else ct.usable_logs(client)
        for log_ in logs:
            budget = log_budget
            if deadline is not None:
                left = deadline - time.monotonic()
                if left <= 5:
                    log.warning("CT: out of time, %s and later logs wait", log_.description)
                    break
                budget = min(budget or left, left)
            last = store.ct_last_index(log_.url)
            newest = last

            def events():
                nonlocal newest
                for index, event in ct.poll_log(
                    client, log_, last, max_entries=max_entries, time_budget=budget
                ):
                    newest = index if newest is None else max(newest, index)
                    yield event

            try:
                seen, added = ingest(store, events())
            except (httpx.HTTPError, ValueError) as exc:
                log.warning("skip CT log %s: %s", log_.description, exc)
                continue
            finally:
                if newest is not None and newest != last:
                    store.set_ct_last_index(log_.url, newest)
            total_seen += seen
            total_added += added
            log.info("%s: %d names, %d new candidates", log_.description, seen, added)
    return total_seen, total_added


TILED_BUDGET = 240.0  # seconds for all tiled logs together in one run


def tiled_operators() -> list[str]:
    raw = os.environ.get("RADAR_TILED_OPERATORS")
    return [o.strip() for o in raw.split(",") if o.strip()] if raw else list(tiled_ct.DEFAULT_OPERATORS)


def ingest_tiled_ct(
    store: Store,
    operators: Iterable[str] | None = None,
    budget: float = TILED_BUDGET,
    workers: int = 8,
    deadline: float | None = None,
) -> tuple[int, int]:
    """Read all tiled logs in parallel (one thread each) until ``budget`` runs out.

    Logs run side by side so a busy shard cannot starve the others. The
    threads only download and parse; every database write happens here, on
    the calling thread, and the read position is saved after each batch.
    """
    stop_at = time.monotonic() + budget
    if deadline is not None:
        stop_at = min(stop_at, deadline)
    total_seen = total_added = 0
    limits = httpx.Limits(max_connections=100, max_keepalive_connections=100)
    with http_client(timeout=20.0, limits=limits) as client:
        logs = tiled_ct.usable_tiled_logs(client, operators or tiled_operators())
        start = {lg.url: store.ct_last_index(lg.url) for lg in logs}
        results: queue.Queue = queue.Queue()

        def worker(lg: tiled_ct.TiledLog) -> None:
            try:
                for done, events in tiled_ct.poll_tiled_log(
                    client, lg, start[lg.url], deadline=stop_at, workers=workers
                ):
                    results.put((lg, done, events, None))
            except Exception as exc:  # reported and handled on the main thread
                results.put((lg, None, None, exc))
            finally:
                results.put((lg, None, None, StopIteration()))

        for lg in logs:
            threading.Thread(target=worker, args=(lg,), daemon=True).start()
        running = len(logs)
        per_log: dict[str, int] = {}
        store.prune_ct_seen()
        cache = IngestCache.load(store)
        while running:
            try:
                # A batch already in flight may finish after stop_at; give it
                # a little grace, then abandon stragglers. Worker threads never
                # touch the database, so leaving them is safe.
                lg, done, events, exc = results.get(timeout=max(1.0, stop_at + 30 - time.monotonic()))
            except queue.Empty:
                log.warning("tiled CT: %d log(s) still busy at the deadline, moving on", running)
                break
            if isinstance(exc, StopIteration):
                running -= 1
                continue
            if exc is not None:
                log.warning("skip tiled log %s: %s", lg.description, exc)
                continue
            seen, added = ingest(store, events, cache)
            store.set_ct_last_index(lg.url, done)
            prev = start[lg.url]
            per_log[lg.description] = done - (prev if prev is not None else done)
            total_seen += seen
            total_added += added
        for name, count in sorted(per_log.items()):
            log.info("%s: %d entries", name, count)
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


ALERT_MIN_SCORE = 0.7
WORKERS = 8  # parallel DNS/HTTP checks and classifier calls; DB writes stay on this thread


def _enrich_one(domain: str, client: httpx.Client) -> dict:
    try:
        return enrich(domain, client).to_dict()
    except Exception as exc:  # one odd domain must not stop the run
        log.warning("enrich failed for %s: %s", domain, exc)
        return {"resolves": False, "addresses": [], "error": f"{type(exc).__name__}: {exc}"}


def _drain(pool: ThreadPoolExecutor, futures: dict, deadline: float | None):
    """Yield (item, future) as futures complete; stop waiting at ``deadline``."""
    timeout = None if deadline is None else max(0.0, deadline - time.monotonic())
    try:
        for fut in as_completed(futures, timeout=timeout):
            yield futures[fut], fut
    except TimeoutError:
        log.warning("out of time, %d task(s) left for the next run", sum(not f.done() for f in futures))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def enrich_pending(
    store: Store, limit: int = 100, workers: int = WORKERS, deadline: float | None = None
) -> int:
    todo = [c for c in store.unclassified(limit) if c.get("enrichment") is None]
    done = 0
    with httpx.Client(timeout=8.0, follow_redirects=True, headers={"User-Agent": user_agent()}) as c:
        pool = ThreadPoolExecutor(max_workers=workers)
        futures = {pool.submit(_enrich_one, cand["domain"], c): cand for cand in todo}
        for cand, fut in _drain(pool, futures, deadline):
            store.set_enrichment(cand["label"], fut.result())
            done += 1
    return done


def classify_pending(
    store: Store, limit: int = 50, client=None, workers: int = WORKERS, deadline: float | None = None
) -> int:
    from radar import classify as classify_mod

    client = client or classify_mod.make_client()
    done = 0
    pool = ThreadPoolExecutor(max_workers=workers)
    futures = {pool.submit(classify_mod.classify, cand, client): cand for cand in store.unclassified(limit)}
    for cand, fut in _drain(pool, futures, deadline):
        try:
            verdict = fut.result()
        except Exception as exc:  # leave it unclassified; the next run retries
            log.warning("classify failed for %s: %s", cand["domain"], exc)
            continue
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
    for event in store.pending_watch_events():
        notify.send_text(
            notify.format_watch_alert(event), f"vuln-domain-radar: {event['domain']} uyanıyor"
        )
        store.mark_watch_alerted(event["label"], event["kind"])
        sent += 1
    return sent


def _watch_snapshot(e: dict, before: dict | None = None) -> dict:
    from radar.enrich import page_class

    cls = page_class(e)
    return {
        "class": cls,
        # A site that was live once and then times out is flaky, not new:
        # only the first time it goes live counts.
        "ever_live": cls == "live" or bool(before and before.get("ever_live")),
        "title": e.get("title"),
        "text_hash": e.get("text_hash"),
        # Older snapshots have no cve_ids; read ids from title/snippet too.
        "cve_ids": cve.page_cve_ids({"enrichment": e}),
    }


def _watch_events(before: dict, after: dict) -> list[tuple[str, dict]]:
    events = []
    if after["class"] == "live" and not before.get("ever_live"):
        events.append(("site_live", {"before": before["class"], "title": after["title"]}))
    if after["cve_ids"] and not before["cve_ids"]:
        events.append(("cve_on_page", {"cve_ids": after["cve_ids"]}))
    return events


def recheck_watchlist(
    store: Store,
    client=None,
    workers: int = WORKERS,
    min_score: float = ALERT_MIN_SCORE,
    deadline: float | None = None,
) -> int:
    """Re-check watched sites; return the number of new watch events.

    A site going live for the first time, or a CVE id appearing on it,
    raises one event per kind. The candidate is then re-classified on the
    new page; if the classifier now finds it irrelevant the event is dropped, and if
    the candidate never alerted but now scores high, the regular alert fires
    instead of a second message. A failed or refused re-classification
    keeps the old verdict and still reports the change. The first check of
    a candidate enriched before page fingerprints existed only records a
    baseline, since its old snapshot is not comparable.
    """
    from radar import classify as classify_mod

    watched = store.watched()
    with httpx.Client(timeout=8.0, follow_redirects=True, headers={"User-Agent": user_agent()}) as c:
        pool = ThreadPoolExecutor(max_workers=workers)
        futures = {pool.submit(_enrich_one, cand["domain"], c): cand for cand in watched}
        fresh = [(cand, fut.result()) for cand, fut in _drain(pool, futures, deadline)]

    new_events = 0
    for cand, enrichment in fresh:
        if deadline is not None and time.monotonic() > deadline:
            break
        old = cand.get("enrichment") or {}
        before = cand.get("watch_state")
        if before is None and "text_hash" not in old:
            store.set_watch_state(cand["label"], _watch_snapshot(enrichment))
            continue
        before = before or _watch_snapshot(old)
        after = _watch_snapshot(enrichment, before)
        events = _watch_events(before, after)
        if not events:
            store.set_watch_state(cand["label"], after)
            continue

        score = cand.get("llm_score") or 0.0
        try:
            client = client or classify_mod.make_client()
            verdict = classify_mod.classify({**cand, "enrichment": enrichment}, client)
        except Exception as exc:
            log.warning("watch: re-classify failed for %s: %s", cand["domain"], exc)
            verdict = None
        if verdict is not None and not verdict.refused:
            store.set_verdict(cand["label"], verdict.data, verdict.score)
            score = verdict.score
            stage = verdict.data.get("disclosure_stage")
            if score < 0.5 or stage in ("historical", "not_applicable"):
                log.info("watch: %s changed but no longer looks relevant", cand["domain"])
                store.set_enrichment(cand["label"], enrichment)
                store.set_watch_state(cand["label"], after)
                continue
        merged = cand.get("alerted_at") is None and score >= min_score
        for kind, detail in events:
            detail["score_before"] = cand.get("llm_score")
            if store.add_watch_event(cand["label"], kind, detail):
                new_events += 1
                log.info("watch: %s %s", kind, cand["domain"])
                if merged:  # the regular, richer alert covers it
                    store.mark_watch_alerted(cand["label"], kind)
        # Only now, so a crash above lets tomorrow's check see the change again.
        store.set_enrichment(cand["label"], enrichment)
        store.set_watch_state(cand["label"], after)
    return new_events


def correlate(
    store: Store, min_score: float = 0.5, delay: float = 6.0, deadline: float | None = None
) -> int:
    """Match flagged candidates to CVEs. ``delay`` respects NVD's public rate limit.

    Also re-checks earlier matches that NVD had not scored yet, so the CVSS
    fills in once NVD analyses the CVE.
    """
    found = 0
    calls = 0
    with http_client() as client:
        for cand in store.without_cve(min_score):
            if deadline is not None and time.monotonic() > deadline:
                return found
            if calls:
                time.sleep(delay)
            calls += 1
            try:
                match = cve.match_candidate(client, cand)
            except httpx.HTTPError as exc:
                log.warning("NVD lookup failed for %s: %s", cand["label"], exc)
                continue
            if match:
                store.set_cve(cand["label"], match.cve_id, match.cvss, match.published)
                lead = cve.lead_time_days(cand["first_seen"], match.published)
                log.info(
                    "%s -> %s via %s (CVSS %s, lead time %+.1f days)",
                    cand["domain"], match.cve_id, match.matched_by, match.cvss, lead,
                )
                found += 1
        for cand in store.missing_cvss():
            if deadline is not None and time.monotonic() > deadline:
                return found
            if calls:
                time.sleep(delay)
            calls += 1
            try:
                record = cve.lookup(client, cand["cve_id"])
            except httpx.HTTPError as exc:
                log.warning("NVD lookup failed for %s: %s", cand["cve_id"], exc)
                continue
            score = cve.base_score(record) if record else None
            if score is not None:
                store.set_cve(cand["label"], cand["cve_id"], score, record["published"])
                log.info("%s now scored CVSS %s", cand["cve_id"], score)
    return found
