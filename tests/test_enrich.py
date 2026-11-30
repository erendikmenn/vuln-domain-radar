import httpx
import respx

from radar import enrich as enrich_mod
from radar.enrich import enrich, page_summary


def test_page_summary_strips_markup():
    body = "<html><head><title> Foo2Shell &amp; you </title><style>x{}</style></head>" \
        "<body><script>alert(1)</script><h1>Coming   soon</h1></body></html>"
    title, text = page_summary(body)
    assert title == "Foo2Shell & you"
    assert "alert" not in text
    assert "Coming soon" in text


def test_enrich_skips_http_when_not_resolving(monkeypatch):
    monkeypatch.setattr(enrich_mod, "resolve", lambda d: [])
    result = enrich("nope.invalid")
    assert result.resolves is False
    assert result.http_status is None


@respx.mock
def test_enrich_falls_back_to_http(monkeypatch):
    monkeypatch.setattr(enrich_mod, "resolve", lambda d: ["192.0.2.1"])
    respx.get("https://foo2shell.com/").mock(side_effect=httpx.ConnectError("boom"))
    respx.get("http://foo2shell.com/").mock(
        return_value=httpx.Response(200, text="<title>Foo2Shell</title>Details soon")
    )
    with httpx.Client() as client:
        result = enrich("foo2shell.com", client)
    assert result.http_status == 200
    assert result.title == "Foo2Shell"
    assert result.error is None


def test_resolve_treats_oserror_as_unresolved(monkeypatch):
    def boom(*a, **k):
        raise OSError(16, "Device or resource busy")

    monkeypatch.setattr(enrich_mod.socket, "getaddrinfo", boom)
    assert enrich_mod.resolve("weird.example") == []


def test_page_class():
    from radar.enrich import page_class

    assert page_class({"resolves": False}) == "dead"
    assert page_class({"resolves": True, "http_status": 503}) == "dead"
    assert page_class({"resolves": True, "http_status": 200, "title": "Coming soon"}) == "parked"
    long_parked = {"resolves": True, "http_status": 200, "words": 200,
                   "text_snippet": "This domain is for sale " * 20}
    assert page_class(long_parked) == "parked"
    assert page_class({**long_parked, "text_snippet": long_parked["text_snippet"] + " CVE-2026-1234"}) == "live"


def test_fingerprint_ignores_digits_and_case():
    from radar.enrich import text_fingerprint

    assert text_fingerprint("Updated 2026-11-30  Foo") == text_fingerprint("updated 2026-12-01 foo")
    assert text_fingerprint("a") != text_fingerprint("b")


@respx.mock
def test_enrich_collects_cve_ids_from_whole_body(monkeypatch):
    monkeypatch.setattr(enrich_mod, "resolve", lambda d: ["192.0.2.1"])
    body = "<title>X</title>" + "filler " * 200 + "see cve-2026-4242 and CVE-2026-4242"
    respx.get("https://x2shell.com/").mock(return_value=httpx.Response(200, text=body))
    with httpx.Client() as client:
        result = enrich("x2shell.com", client)
    assert result.cve_ids == ["CVE-2026-4242"]
    assert result.words > 200 and result.text_hash
