import json
from types import SimpleNamespace

from radar.classify import VERDICT_SCHEMA, build_prompt, classify

CAND = {
    "domain": "react2shell.com",
    "label": "react2shell",
    "product_hint": "react",
    "source": "ct",
    "reasons": ["pattern:x2shell"],
    "enrichment": {"resolves": True, "title": "Coming soon"},
}


class FakeMessages:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return self.response


def fake_client(response):
    messages = FakeMessages(response)
    return SimpleNamespace(responses=messages), messages


def text_response(data):
    return SimpleNamespace(
        status="completed", output=[], output_text=json.dumps(data),
    )


VERDICT = {
    "likely_disclosure": True,
    "confidence": 0.9,
    "product": "React Server Components",
    "vuln_class": "remote_code_execution",
    "severity_guess": "critical",
    "disclosure_stage": "upcoming",
    "rationale": "x2shell pattern around a widely deployed framework",
}


def test_classify_uses_schema_and_returns_score():
    client, messages = fake_client(text_response(VERDICT))
    verdict = classify(CAND, client, model="test-model")
    assert verdict.score == 0.9
    assert verdict.data["product"] == "React Server Components"
    call = messages.calls[0]
    assert call["model"] == "test-model"
    assert call["text"]["format"]["schema"] is VERDICT_SCHEMA


def test_negative_verdict_is_capped():
    client, _ = fake_client(text_response({**VERDICT, "likely_disclosure": False, "confidence": 0.95}))
    assert classify(CAND, client, model="m").score == 0.3


def test_refusal_is_recorded_not_raised():
    resp = SimpleNamespace(
        status="completed", output=[SimpleNamespace(type="message", content=[SimpleNamespace(type="refusal")])]
    )
    client, _ = fake_client(resp)
    verdict = classify(CAND, client, model="m")
    assert verdict.refused is True
    assert verdict.data == {"refused": True}


def test_prompt_wraps_candidate_as_data():
    from datetime import date

    prompt = build_prompt(CAND, today=date(2026, 11, 27))
    assert prompt.startswith("Today is 2026-11-27.")
    assert "<candidate>" in prompt
    assert "react2shell.com" in prompt


def test_openai_configuration(monkeypatch):
    from radar import classify as c
    monkeypatch.delenv("RADAR_MODEL", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "test")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://example.invalid")
    assert c.default_model() == "gpt-4o-mini"
    assert str(c.make_client().base_url) == "https://api.openai.com/v1/"
    monkeypatch.setenv("RADAR_MODEL", "other-model")
    assert c.default_model() == "other-model"


def test_incomplete_response_is_not_scored():
    import pytest
    client, _ = fake_client(SimpleNamespace(status="incomplete"))
    with pytest.raises(ValueError, match="incomplete"):
        classify(CAND, client)


def test_historical_disclosure_is_capped():
    client, _ = fake_client(text_response({**VERDICT, "disclosure_stage": "historical"}))
    assert classify(CAND, client, model="m").score == 0.4
