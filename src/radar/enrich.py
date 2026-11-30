"""Lightweight, passive enrichment for a candidate domain.

Only a DNS lookup and a single HTTP GET of the front page: no scanning, no
probing of paths. The goal is to give the classifier context such as "parked",
"coming soon" or "already has a write-up".
"""

from __future__ import annotations

import hashlib
import html
import re
import socket
from dataclasses import asdict, dataclass, field

import httpx

USER_AGENT = "vuln-domain-radar/0.1 (+passive front-page check)"
MAX_BYTES = 200_000
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
TAG_RE = re.compile(r"<(script|style)[^>]*>.*?</\1>|<[^>]+>", re.I | re.S)
WS_RE = re.compile(r"\s+")
CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.I)
DIGITS_RE = re.compile(r"\d")
PARKED_RE = re.compile(
    r"domain (?:is )?for sale|buy this domain|this domain (?:is|may be|has been)|parked|"
    r"coming soon|under construction|godaddy|sedo|afternic|dan\.com|hugedomains|namecheap|"
    r"welcome to nginx|it works!|default (?:web )?page|index of /",
    re.I,
)
SUBSTANCE_RE = re.compile(
    r"cve-\d{4}-\d+|vulnerab|exploit|advisory|affected|patch|disclosure|mitigation|proof of concept",
    re.I,
)
MIN_LIVE_WORDS = 40


@dataclass
class Enrichment:
    resolves: bool
    addresses: list[str]
    http_status: int | None = None
    final_url: str | None = None
    title: str | None = None
    text_snippet: str | None = None
    error: str | None = None
    words: int = 0
    text_hash: str | None = None
    cve_ids: list[str] = field(default_factory=list)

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


def page_text(body: str) -> tuple[str | None, str]:
    m = TITLE_RE.search(body)
    title = WS_RE.sub(" ", html.unescape(m.group(1))).strip() if m else None
    text = WS_RE.sub(" ", html.unescape(TAG_RE.sub(" ", body))).strip()
    return title, text


def page_summary(body: str, snippet_chars: int = 600) -> tuple[str | None, str]:
    title, text = page_text(body)
    return title, text[:snippet_chars]


def text_fingerprint(text: str) -> str:
    """Hash that ignores case, whitespace and digits (dates, counters, nonces)."""
    norm = DIGITS_RE.sub("0", WS_RE.sub(" ", text.lower()))[:20_000]
    return hashlib.sha256(norm.encode()).hexdigest()[:16]


def page_class(e: dict) -> str:
    """'dead' (nothing served), 'parked' (placeholder) or 'live' (real content)."""
    status = e.get("http_status")
    if not e.get("resolves") or status is None or status >= 400:
        return "dead"
    text = " ".join(filter(None, [e.get("title"), e.get("text_snippet")]))
    words = e.get("words") or len(text.split())
    if words < MIN_LIVE_WORDS or (PARKED_RE.search(text) and not SUBSTANCE_RE.search(text)):
        return "parked"
    return "live"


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
            body = resp.text[:MAX_BYTES]
            result.title, text = page_text(body)
            result.text_snippet = text[:600]
            result.words = len(text.split())
            result.text_hash = text_fingerprint(text)
            ids = [f"CVE-{y}-{n}" for y, n in CVE_RE.findall(body)]
            result.cve_ids = list(dict.fromkeys(ids))[:20]
            result.error = None
            break
    finally:
        if own_client:
            client.close()
    return result
