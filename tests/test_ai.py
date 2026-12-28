"""Tests for safe, opt-in AI explanation contracts and provider behavior."""

from types import SimpleNamespace

import pytest

from aisg.ai.contracts import FindingExplanation
from aisg.ai.openai_provider import OpenAIExplanationProvider
from aisg.ai.payload import build_finding_payload
from aisg.ai.provider import ProviderError


@pytest.fixture
def finding():
    return {
        "rule_id": "AISG-PYTHON-DANGEROUS-EXEC",
        "severity": "high",
        "confidence": "high",
        "path": "src/agent.py",
        "line": 12,
        "message": "Python code calls high-risk execution primitive os.system.",
        "recommendation": "Use a narrow allowlisted operation.",
        "source_code": "THIS MUST NEVER BE SENT",
        "secret_value": "DO_NOT_SEND",
    }


def test_payload_contains_only_allowlisted_bounded_metadata(finding):
    payload = build_finding_payload(finding)
    assert set(payload) == {
        "rule_id", "severity", "confidence", "path", "line", "message", "recommendation"
    }
    assert "source_code" not in payload
    assert "secret_value" not in payload
    assert "DO_NOT_SEND" not in str(payload)


def test_payload_rejects_missing_required_fields():
    with pytest.raises(ValueError, match="missing required fields"):
        build_finding_payload({"rule_id": "AISG-TEST"})


def test_payload_rejects_non_integer_line(finding):
    finding["line"] = "not-a-line"
    with pytest.raises((TypeError, ValueError)):
        build_finding_payload(finding)


def test_explanation_schema_rejects_extra_fields():
    with pytest.raises(ValueError):
        FindingExplanation.model_validate({
            "summary": "Summary",
            "why_it_matters": "Impact",
            "review_steps": ["Review the tool boundary."],
            "remediation_guidance": "Use least privilege.",
            "limitations": ["Static evidence only."],
            "severity": "critical",
        })


def test_explanation_schema_enforces_bounded_content():
    with pytest.raises(ValueError):
        FindingExplanation.model_validate({
            "summary": "x" * 501,
            "why_it_matters": "Impact",
            "review_steps": ["Review."],
            "remediation_guidance": "Guidance",
            "limitations": ["Static evidence only."],
        })


def test_provider_sends_minimized_data_and_returns_validated_response(finding):
    expected = FindingExplanation(
        summary="A process execution primitive was detected.",
        why_it_matters="Untrusted input may reach an operating-system command.",
        review_steps=["Trace the command arguments to their source."],
        remediation_guidance="Replace general shell access with a narrow allowlist.",
        limitations=["The static finding does not prove attacker control."],
    )
    captured = {}

    class FakeResponses:
        def parse(self, **kwargs):
            captured.update(kwargs)
            return SimpleNamespace(output_parsed=expected)

    provider = OpenAIExplanationProvider(
        model="test-model",
        client=SimpleNamespace(responses=FakeResponses()),
    )
    result = provider.explain(finding)

    assert result == expected
    assert captured["store"] is False
    assert captured["tools"] == []
    request_text = str(captured["input"])
    assert "THIS MUST NEVER BE SENT" not in request_text
    assert "DO_NOT_SEND" not in request_text


def test_provider_handles_empty_structured_response(finding):
    class FakeResponses:
        def parse(self, **kwargs):
            return SimpleNamespace(output_parsed=None)

    provider = OpenAIExplanationProvider(
        model="test-model",
        client=SimpleNamespace(responses=FakeResponses()),
    )
    with pytest.raises(ProviderError, match="no structured explanation"):
        provider.explain(finding)


def test_provider_error_does_not_expose_provider_exception_text(finding):
    class FakeResponses:
        def parse(self, **kwargs):
            raise RuntimeError("secret-token-value")

    provider = OpenAIExplanationProvider(
        model="test-model",
        client=SimpleNamespace(responses=FakeResponses()),
    )
    with pytest.raises(ProviderError) as error:
        provider.explain(finding)

    assert "secret-token-value" not in str(error.value)
    assert "RuntimeError" in str(error.value)


def test_provider_requires_explicit_model():
    with pytest.raises(ValueError, match="model ID"):
        OpenAIExplanationProvider(model=" ")
