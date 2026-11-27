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
