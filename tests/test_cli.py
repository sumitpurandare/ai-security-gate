from aisg.cli import _render_text_report


def test_text_report_renders_aisg_banner_and_findings_table():
    finding = {
        "severity": "high",
        "rule_id": "AISG-TEST-001",
        "path": "agent.py",
        "line": 12,
        "policy_action": "block",
        "message": "An agent tool uses an unsafe execution pattern.",
        "recommendation": "Replace unrestricted execution with an allowlisted operation.",
    }

    report = _render_text_report([finding])

    assert "AI SECURITY GATE — SCAN REPORT" in report
    assert "SEVERITY" in report
    assert "RULE" in report
    assert "LOCATION" in report
    assert "ACTION" in report
    assert "FINDING" in report
    assert "AISG-TEST-001" in report
    assert "agent.py:12" in report
    assert "Replace unrestricted execution" in report
    assert "HIGH: 1" in report
    assert "Policy blocks: 1" in report


def test_text_report_shows_clean_scan_when_no_findings():
    report = _render_text_report([])

    assert "AI SECURITY GATE — SCAN REPORT" in report
    assert "Findings: 0" in report
    assert "No findings detected." in report


def test_text_report_can_bold_banner_for_terminal():
    report = _render_text_report([], use_color=True)

    assert "\033[1m" in report
    assert "\033[0m" in report
