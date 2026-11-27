import json

import httpx
import respx

from radar.notify import format_alert, send

CAND = {
    "domain": "foo2shell.com",
    "source": "ct",
    "first_seen": "2026-11-01T00:00:00+00:00",
    "prefilter": 0.8,
    "llm_score": 0.92,
    "product_hint": "foo",
    "verdict": {"product": "Foo Server", "vuln_class": "RCE", "severity_guess": "critical"},
}


def test_format_alert_includes_verdict():
    text = format_alert(CAND)
    assert "foo2shell.com" in text
    assert "Foo Server" in text
    assert "critical" in text


@respx.mock
def test_send_posts_to_slack(capsys):
    route = respx.post("https://hooks.slack.test/x").mock(return_value=httpx.Response(200))
    send(CAND, webhook_url="https://hooks.slack.test/x")
    assert "foo2shell.com" in json.loads(route.calls[0].request.content)["text"]
    assert "foo2shell.com" in capsys.readouterr().out
