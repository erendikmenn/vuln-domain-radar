"""Newly registered domains (NRD) daily list.

Uses the free WhoisDS feed, which publishes yesterday's registrations as a zip
containing ``domain-names.txt``. Coverage is partial and it lags by about a
day, so it complements CT logs rather than replacing them.
"""

from __future__ import annotations

import base64
import io
import zipfile
from collections.abc import Iterator
from datetime import UTC, date, datetime, time

import httpx

from radar.sources import DomainEvent

WHOISDS_URL = "https://www.whoisds.com/whois-database/newly-registered-domains/{token}/nrd"


def feed_url(day: date) -> str:
    token = base64.b64encode(f"{day.isoformat()}.zip".encode()).decode()
    return WHOISDS_URL.format(token=token)


def parse_zip(content: bytes) -> list[str]:
    with zipfile.ZipFile(io.BytesIO(content)) as zf:
        name = next((n for n in zf.namelist() if n.endswith(".txt")), None)
        if name is None:
            return []
        text = zf.read(name).decode("utf-8", errors="replace")
    return [line.strip().lower() for line in text.splitlines() if line.strip()]


def fetch_day(client: httpx.Client, day: date) -> Iterator[DomainEvent]:
    resp = client.get(feed_url(day), follow_redirects=True)
    resp.raise_for_status()
    seen_at = datetime.combine(day, time(0, 0), tzinfo=UTC)
    for domain in parse_zip(resp.content):
        yield DomainEvent(domain=domain, source="nrd", seen_at=seen_at, extra={"feed": "whoisds"})
