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


def test_page_cve_ids_from_title_and_text():
    cand = {"enrichment": {"title": "NFS2ROOT (cve-2026-99362)", "text_snippet": "see CVE-2026-99362 and CVE-2025-1234"}}
    from radar.cve import page_cve_ids

    assert page_cve_ids(cand) == ["CVE-2026-99362", "CVE-2025-1234"]
    assert page_cve_ids({"enrichment": None}) == []


@respx.mock
def test_match_uses_cve_id_on_page_before_keyword_search():
    route = respx.get(NVD_URL, params={"cveId": "CVE-2026-99362"}).mock(
        return_value=httpx.Response(
            200, json={"vulnerabilities": [{"cve": {"id": "CVE-2026-99362", "published": "2026-11-19T00:00:00.000", "metrics": {}}}]}
        )
    )
    cand = dict(CAND, enrichment={"title": "NFS2ROOT (CVE-2026-99362)"})
    with httpx.Client() as client:
        match = match_candidate(client, cand)
    assert route.called
    assert (match.cve_id, match.cvss, match.matched_by) == ("CVE-2026-99362", None, "page")
