"""smet.cz newly registered domains feed.

Free, no key, updated several times a day, ~1,500 TLDs including some
country-code zones. Licensed CC BY 4.0: attribution to smet.cz
(https://smet.cz/nrd/) is required wherever the data is shown. Their terms ask
not to put smet.cz in User-Agent strings.

Each UTC day has a file that grows until the day closes and then never
changes, so closed days are fetched once and the open day can be polled with
conditional requests.
"""

from __future__ import annotations

import gzip
from collections.abc import Iterator
from datetime import UTC, date, datetime, time

import httpx

from radar.sources import DomainEvent

BASE_URL = "https://smet.cz/nrd/data"
ATTRIBUTION = "smet.cz (https://smet.cz/nrd/)"


def day_url(day: date) -> str:
    return f"{BASE_URL}/daily/{day.isoformat()}.txt.gz"


def parse(content: bytes) -> list[str]:
    text = gzip.decompress(content).decode("ascii", errors="replace")
    return [line.strip().lower() for line in text.splitlines() if line.strip()]


def fetch_day(
    client: httpx.Client, day: date, etag: str | None = None
) -> tuple[list[DomainEvent], str | None]:
    """Return (events, etag). Empty events with the same etag mean "unchanged"."""
    headers = {"If-None-Match": etag} if etag else {}
    resp = client.get(day_url(day), headers=headers)
    if resp.status_code == 304:
        return [], etag
    resp.raise_for_status()
    seen_at = datetime.combine(day, time(0, 0), tzinfo=UTC)
    events = [
        DomainEvent(domain=d, source="smet", seen_at=seen_at, extra={"feed": "smet.cz"})
        for d in parse(resp.content)
    ]
    return events, resp.headers.get("ETag")


def iter_day(client: httpx.Client, day: date) -> Iterator[DomainEvent]:
    events, _ = fetch_day(client, day)
    yield from events
