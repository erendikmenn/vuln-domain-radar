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


def test_send_publishes_to_sns(monkeypatch, capsys):
    published = []

    class FakeSNS:
        def publish(self, **kwargs):
            published.append(kwargs)

    import boto3

    monkeypatch.setattr(boto3, "client", lambda name: FakeSNS())
    monkeypatch.setenv("RADAR_SNS_TOPIC_ARN", "arn:aws:sns:eu-central-1:1:t")
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    send(CAND)
    assert published[0]["TopicArn"].endswith(":t")
    assert "foo2shell.com" in published[0]["Message"]


def test_format_alert_attributes_feed_and_shows_cve():
    text = format_alert(dict(CAND, source="smet", cve_id="CVE-2026-1", cvss=None))
    assert "smet.cz (CC BY 4.0)" in text
    assert "CVE-2026-1 (CVSS henüz yok)" in text
    assert "smet.cz" not in format_alert(CAND)
