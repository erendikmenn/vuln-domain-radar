import gzip
from datetime import date

import httpx
import respx

from radar.sources.smet import day_url, fetch_day

DAY = date(2026, 11, 26)


@respx.mock
def test_fetch_day_parses_gzip_and_returns_etag():
    body = gzip.compress(b"foo2shell.com\nexample.org\n\n")
    respx.get(day_url(DAY)).mock(
        return_value=httpx.Response(200, content=body, headers={"ETag": '"abc"'})
    )
    with httpx.Client() as client:
        events, etag = fetch_day(client, DAY)
    assert [e.domain for e in events] == ["foo2shell.com", "example.org"]
    assert events[0].source == "smet"
    assert etag == '"abc"'


@respx.mock
def test_fetch_day_handles_not_modified():
    route = respx.get(day_url(DAY)).mock(return_value=httpx.Response(304))
    with httpx.Client() as client:
        events, etag = fetch_day(client, DAY, etag='"abc"')
    assert events == []
    assert etag == '"abc"'
    assert route.calls[0].request.headers["If-None-Match"] == '"abc"'
