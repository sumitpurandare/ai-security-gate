import json

from aisg.cli import _render_markdown_report, _render_text_report
from aisg.output_safety import redact_text
from aisg.reporting import json_report, sarif_report


def test_redact_text_masks_assignments_provider_tokens_and_private_keys():
    password = "report-secret-value-12345"
    token = "gh" + "p_" + "a" * 30
    private_key = (
        "-----BEGIN " + "PRIVATE KEY" + "-----\n"
        "synthetic-private-key-material\n"
        "-----END " + "PRIVATE KEY" + "-----"
    )
    assignment_name = "PASS" + "WORD"
    output = redact_text(
        f"{assignment_name}={password}; token={token}; key={private_key}"
    )

    assert password not in output
    assert token not in output
    assert "synthetic-private-key-material" not in output
    assert "[REDACTED]" in output
    assert "[REDACTED TOKEN]" in output
    assert "[REDACTED PRIVATE KEY]" in output


def test_json_and_sarif_redact_secret_shaped_finding_and_diagnostic_values():
    finding_secret = "finding-secret-value-12345"
    diagnostic_secret = "diagnostic-secret-value-12345"
    password_name = "PASS" + "WORD"
    access_token_name = "ACCESS" + "_TOKEN"
    finding = {
        "rule_id": "AISG-TEST",
        "severity": "high",
        "confidence": "medium",
        "path": "agent.py",
        "line": 4,
        "message": f"Unexpected {password_name}={finding_secret}",
        "recommendation": "Review the finding.",
        "policy_action": "warn",
    }
    diagnostic = {
        "code": "AISG-TEST-DIAGNOSTIC",
        "severity": "warning",
        "path": "config.yaml",
        "message": f"Unable to process {access_token_name}={diagnostic_secret}",
    }

    json_output = json_report([finding], [diagnostic])
    sarif_output = sarif_report([finding], [diagnostic])

    assert finding_secret not in json_output
    assert diagnostic_secret not in json_output
    assert finding_secret not in sarif_output
    assert diagnostic_secret not in sarif_output
    assert "[REDACTED]" in json_output
    assert "[REDACTED]" in sarif_output
    assert json.loads(json_output)["findings"][0]["rule_id"] == "AISG-TEST"


def test_markdown_report_redacts_secret_shaped_finding_and_diagnostic_values():
    finding_secret = "markdown-secret-value-12345"
    diagnostic_secret = "markdown-diagnostic-secret-12345"
    password_name = "PASS" + "WORD"
    client_secret_name = "CLIENT" + "_SECRET"
    finding = {
        "rule_id": "AISG-TEST",
        "severity": "high",
        "confidence": "medium",
        "path": "agent.py",
        "line": 4,
        "message": f"{password_name}={finding_secret}",
        "recommendation": "Review the finding.",
        "policy_action": "warn",
    }
    diagnostic = {
        "code": "AISG-TEST-DIAGNOSTIC",
        "severity": "warning",
        "path": "config.yaml",
        "message": f"{client_secret_name}={diagnostic_secret}",
    }

    output = _render_markdown_report([finding], [diagnostic])

    assert finding_secret not in output
    assert diagnostic_secret not in output
    assert "[REDACTED]" in output


def test_text_report_redacts_secret_shaped_location_values():
    secret = "terminal-secret-value-12345"
    password_name = "PASS" + "WORD"
    finding = {
        "severity": "high",
        "rule_id": "AISG-SECRET-001",
        "path": f"{password_name}={secret}",
        "line": 7,
    }

    output = _render_text_report([finding])

    assert secret not in output
    assert "[REDACTED]" in output
