"""Close the loop: match flagged candidates to published CVEs via the NVD API.

When a CVE appears whose description mentions the brand name, or whose
references link to the candidate domain, we record the CVE id, its CVSS base
score and publication date. Comparing that date with ``first_seen`` gives the
lead time the radar actually achieved.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_WINDOW_DAYS = 120  # NVD rejects publication ranges longer than this


@dataclass
class CVEMatch:
    cve_id: str
    cvss: float | None
    published: str
    matched_by: str


def base_score(cve: dict) -> float | None:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        primary = next((m for m in entries if m.get("type") == "Primary"), None)
        entry = primary or (entries[0] if entries else None)
        if entry:
            return entry["cvssData"].get("baseScore")
    return None


def _nvd_time(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def search(
    client: httpx.Client, keyword: str, since: datetime, until: datetime | None = None
) -> list[dict]:
    until = until or datetime.now(UTC)
    since = max(since, until - timedelta(days=MAX_WINDOW_DAYS))
    headers = {}
    if key := os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = key
    resp = client.get(
        NVD_URL,
        params={
            "keywordSearch": keyword,
            "pubStartDate": _nvd_time(since),
            "pubEndDate": _nvd_time(until),
        },
        headers=headers,
    )
    resp.raise_for_status()
    return [v["cve"] for v in resp.json().get("vulnerabilities", [])]


def match_candidate(client: httpx.Client, candidate: dict) -> CVEMatch | None:
    since = datetime.fromisoformat(candidate["first_seen"]) - timedelta(days=1)
    label = candidate["label"]
    domain = candidate["domain"]
    best: CVEMatch | None = None
    for cve in search(client, label, since):
        refs = [r.get("url", "") for r in cve.get("references", [])]
        if any(domain in url or f"{label}." in url for url in refs):
            how = "reference"
        elif any(label in d.get("value", "").lower() for d in cve.get("descriptions", [])):
            how = "description"
        else:
            continue
        match = CVEMatch(cve["id"], base_score(cve), cve["published"], how)
        if best is None or (match.cvss or 0) > (best.cvss or 0):
            best = match
    return best


def lead_time_days(first_seen: str, published: str) -> float:
    a = datetime.fromisoformat(first_seen)
    b = datetime.fromisoformat(published)
    if b.tzinfo is None:
        b = b.replace(tzinfo=UTC)
    return round((b - a).total_seconds() / 86400, 1)
