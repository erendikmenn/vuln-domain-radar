import httpx
import respx

from radar.cve import NVD_URL, base_score, lead_time_days, match_candidate

CAND = {
    "label": "foo2shell",
    "domain": "foo2shell.com",
    "first_seen": "2026-11-01T00:00:00+00:00",
}


def cve(cve_id, score, refs=(), desc="", version="cvssMetricV31"):
    return {
        "cve": {
            "id": cve_id,
            "published": "2026-11-18T10:00:00.000",
            "descriptions": [{"lang": "en", "value": desc}],
            "references": [{"url": u} for u in refs],
            "metrics": {version: [{"type": "Primary", "cvssData": {"baseScore": score}}]},
        }
    }


def test_base_score_prefers_newest_version():
    data = {
        "metrics": {
            "cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 7.5}}],
            "cvssMetricV40": [{"type": "Primary", "cvssData": {"baseScore": 9.3}}],
        }
    }
    assert base_score(data) == 9.3
    assert base_score({}) is None


@respx.mock
def test_match_by_reference_picks_highest_score():
    respx.get(NVD_URL).mock(
        return_value=httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    cve("CVE-2026-1", 8.1, refs=["https://foo2shell.com/"]),
                    cve("CVE-2026-2", 10.0, desc="The Foo2Shell issue in Foo"),
                    cve("CVE-2026-3", 9.9, desc="unrelated"),
                ]
            },
        )
    )
    with httpx.Client() as client:
        match = match_candidate(client, CAND)
    assert match.cve_id == "CVE-2026-2"
    assert match.cvss == 10.0
    assert match.matched_by == "description"


@respx.mock
def test_no_match_returns_none():
    respx.get(NVD_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": []}))
    with httpx.Client() as client:
        assert match_candidate(client, CAND) is None


def test_lead_time_days():
    assert lead_time_days(CAND["first_seen"], "2026-11-18T00:00:00.000") == 17.0
