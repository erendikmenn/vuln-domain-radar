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
    return SimpleNamespace(beta=SimpleNamespace(messages=messages)), messages


def text_response(data):
    return SimpleNamespace(
        stop_reason="end_turn",
        stop_details=None,
        content=[SimpleNamespace(type="text", text=json.dumps(data))],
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
    assert call["output_config"]["format"]["schema"] is VERDICT_SCHEMA


def test_negative_verdict_is_capped():
    client, _ = fake_client(text_response({**VERDICT, "likely_disclosure": False, "confidence": 0.95}))
    assert classify(CAND, client, model="m").score == 0.3


def test_refusal_is_recorded_not_raised():
    resp = SimpleNamespace(
        stop_reason="refusal", stop_details=SimpleNamespace(category="cyber"), content=[]
    )
    client, _ = fake_client(resp)
    verdict = classify(CAND, client, model="m")
    assert verdict.refused is True
    assert verdict.data == {"refused": True, "category": "cyber"}


def test_prompt_wraps_candidate_as_data():
    from datetime import date

    prompt = build_prompt(CAND, today=date(2026, 11, 27))
    assert prompt.startswith("Today is 2026-11-27.")
    assert "<candidate>" in prompt
    assert "react2shell.com" in prompt


def test_backend_selection(monkeypatch):
    from radar import classify as c

    monkeypatch.delenv("RADAR_BACKEND", raising=False)
    monkeypatch.delenv("RADAR_MODEL", raising=False)
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    assert c.backend() == "bedrock"
    assert c.default_model() == "anthropic.claude-opus-5-5"
    monkeypatch.setenv("OPENROUTER_API_KEY", "test")
    assert c.backend() == "openrouter"
    assert c.default_model() == "anthropic/claude-opus-5.5"
    assert type(c.make_client()).__name__ == "Anthropic"
    monkeypatch.setenv("RADAR_BACKEND", "bedrock")
    assert c.backend() == "bedrock"


def test_historical_disclosure_is_capped():
    client, _ = fake_client(text_response({**VERDICT, "disclosure_stage": "historical"}))
    assert classify(CAND, client, model="m").score == 0.4
