"""Lightweight, passive enrichment for a candidate domain.

Only a DNS lookup and a single HTTP GET of the front page: no scanning, no
probing of paths. The goal is to give the classifier context such as "parked",
"coming soon" or "already has a write-up".
"""

from __future__ import annotations

import html
import re
import socket
from dataclasses import asdict, dataclass

import httpx

USER_AGENT = "vuln-domain-radar/0.1 (+passive front-page check)"
MAX_BYTES = 200_000
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
TAG_RE = re.compile(r"<(script|style)[^>]*>.*?</\1>|<[^>]+>", re.I | re.S)
WS_RE = re.compile(r"\s+")


@dataclass
class Enrichment:
    resolves: bool
    addresses: list[str]
    http_status: int | None = None
    final_url: str | None = None
    title: str | None = None
    text_snippet: str | None = None
    error: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def resolve(domain: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(domain, None)
    except (OSError, UnicodeError):
        # gaierror is the usual case; Lambda can also raise plain OSError
        # (e.g. EBUSY) for some names. Treat both as "does not resolve".
        return []
    return sorted({info[4][0] for info in infos})


def page_summary(body: str, snippet_chars: int = 600) -> tuple[str | None, str]:
    m = TITLE_RE.search(body)
    title = WS_RE.sub(" ", html.unescape(m.group(1))).strip() if m else None
    text = WS_RE.sub(" ", html.unescape(TAG_RE.sub(" ", body))).strip()
    return title, text[:snippet_chars]


def enrich(domain: str, client: httpx.Client | None = None) -> Enrichment:
    addresses = resolve(domain)
    result = Enrichment(resolves=bool(addresses), addresses=addresses)
    if not addresses:
        return result

    own_client = client is None
    client = client or httpx.Client(
        timeout=8.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}
    )
    try:
        for scheme in ("https", "http"):
            try:
                resp = client.get(f"{scheme}://{domain}/")
            except httpx.HTTPError as exc:
                result.error = f"{scheme}: {type(exc).__name__}"
                continue
            result.http_status = resp.status_code
            result.final_url = str(resp.url)
            result.title, result.text_snippet = page_summary(resp.text[:MAX_BYTES])
            result.error = None
            break
    finally:
        if own_client:
            client.close()
    return result
