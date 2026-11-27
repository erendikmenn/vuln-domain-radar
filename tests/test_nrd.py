import base64
import io
import zipfile
from datetime import date

import httpx
import respx

from radar.sources.nrd import feed_url, fetch_day


def make_zip(lines: list[str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("domain-names.txt", "\n".join(lines) + "\n")
    return buf.getvalue()


def test_feed_url_encodes_date():
    url = feed_url(date(2026, 11, 26))
    token = url.split("/")[-2]
    assert base64.b64decode(token).decode() == "2026-11-26.zip"


@respx.mock
def test_fetch_day_yields_domains():
    day = date(2026, 11, 26)
    respx.get(feed_url(day)).mock(
        return_value=httpx.Response(200, content=make_zip(["Foo2Shell.com", "", "example.org"]))
    )
    with httpx.Client() as client:
        events = list(fetch_day(client, day))
    assert [e.domain for e in events] == ["foo2shell.com", "example.org"]
    assert all(e.source == "nrd" for e in events)
