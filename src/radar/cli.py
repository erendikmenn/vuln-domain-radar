"""Command line entry point: ``radar <command>``."""

from __future__ import annotations

import argparse
import json
import logging
from datetime import UTC, date, datetime, timedelta

from radar import filters, pipeline
from radar.store import Store


def _yesterday() -> date:
    return (datetime.now(UTC) - timedelta(days=1)).date()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="radar", description=__doc__)
    parser.add_argument("--db", default="radar.db", help="SQLite path (default: radar.db)")
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("check", help="score a single domain with the keyword filter")
    p.add_argument("domain")

    p = sub.add_parser("ingest-ct", help="read new entries from Certificate Transparency logs")
    p.add_argument("--max-logs", type=int, default=None)
    p.add_argument("--max-entries", type=int, default=5000, help="per log, per run")

    p = sub.add_parser("ingest-tiled", help="read new entries from tiled (static-ct-api) CT logs")
    p.add_argument("--operators", default=None, help="comma separated, default: Let's Encrypt")
    p.add_argument("--budget", type=float, default=240.0, help="seconds for all logs together")

    p = sub.add_parser("watch", help="re-check watched sites and record wake-up events")

    p = sub.add_parser("ingest-nrd", help="read a day of newly registered domains")
    p.add_argument("--date", type=date.fromisoformat, default=None, help="YYYY-MM-DD (default: yesterday)")
    p.add_argument("--feeds", default="smet,whoisds", help="comma separated: smet,whoisds")

    p = sub.add_parser("enrich", help="DNS + front page snapshot for new candidates")
    p.add_argument("--limit", type=int, default=100)

    p = sub.add_parser("classify", help="classify enriched candidates using the configured backend")
    p.add_argument("--limit", type=int, default=50)

    p = sub.add_parser("alert", help="send alerts for high-scoring candidates")
    p.add_argument("--min-score", type=float, default=0.7)

    p = sub.add_parser("correlate", help="match flagged candidates with published CVEs (NVD)")
    p.add_argument("--min-score", type=float, default=0.5)

    p = sub.add_parser("run", help="ingest-ct, ingest-tiled, enrich, classify, alert, correlate")
    p.add_argument("--max-logs", type=int, default=None)
    p.add_argument("--max-entries", type=int, default=5000)
    p.add_argument("--nrd", action="store_true", help="also ingest yesterday's NRD list")
    p.add_argument("--min-score", type=float, default=0.7)

    p = sub.add_parser("list", help="show stored candidates")
    p.add_argument("--min-score", type=float, default=0.0)
    p.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)

    if args.cmd == "check":
        cand = filters.score(args.domain)
        print(json.dumps(cand.__dict__, indent=2))
        return 0

    store = Store(args.db)
    try:
        if args.cmd == "ingest-ct":
            print("seen=%d added=%d" % pipeline.ingest_ct(store, args.max_logs, args.max_entries))
        elif args.cmd == "ingest-tiled":
            ops = args.operators.split(",") if args.operators else None
            print("seen=%d added=%d" % pipeline.ingest_tiled_ct(store, ops, args.budget))
        elif args.cmd == "watch":
            print(f"watch_events={pipeline.recheck_watchlist(store)}")
        elif args.cmd == "ingest-nrd":
            print("seen=%d added=%d" % pipeline.ingest_nrd(
                store, args.date or _yesterday(), args.feeds.split(",")
            ))
        elif args.cmd == "enrich":
            print(f"enriched={pipeline.enrich_pending(store, args.limit)}")
        elif args.cmd == "classify":
            print(f"classified={pipeline.classify_pending(store, args.limit)}")
        elif args.cmd == "alert":
            print(f"alerts={pipeline.send_alerts(store, args.min_score)}")
        elif args.cmd == "correlate":
            print(f"matched={pipeline.correlate(store, args.min_score)}")
        elif args.cmd == "run":
            seen, added = pipeline.ingest_ct(store, args.max_logs, args.max_entries)
            s1, a1 = pipeline.ingest_tiled_ct(store)
            seen, added = seen + s1, added + a1
            if args.nrd:
                s2, a2 = pipeline.ingest_nrd(store, _yesterday())
                seen, added = seen + s2, added + a2
            enriched = pipeline.enrich_pending(store)
            classified = pipeline.classify_pending(store)
            if args.nrd:
                pipeline.recheck_watchlist(store)
            alerts = pipeline.send_alerts(store, args.min_score)
            matched = pipeline.correlate(store)
            print(
                f"seen={seen} added={added} enriched={enriched} "
                f"classified={classified} alerts={alerts} cve_matched={matched}"
            )
        elif args.cmd == "list":
            rows = store.all(args.min_score)
            if args.json:
                print(json.dumps(rows, indent=2, default=str))
            else:
                for r in rows:
                    score = r["llm_score"] if r["llm_score"] is not None else r["prefilter"]
                    cve_part = f" {r['cve_id']} CVSS {r['cvss']}" if r["cve_id"] else ""
                    print(f"{score:.2f}  {r['first_seen'][:10]}  {r['domain']}{cve_part}")
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
