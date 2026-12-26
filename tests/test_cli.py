from aisg.cli import _render_text_report


def test_text_report_renders_stable_wordmark_and_compact_table():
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

    assert "+--------------------------------------+" in report
    assert "AISG  |  AI SECURITY GATE" in report
    assert "SCAN REPORT" in report
    assert "SEV" in report
    assert "RULE" in report
    assert "LOCATION" in report
    assert "FINDING" in report
    assert "ACTION" not in report
    assert "AISG-TEST-001" in report
    assert "agent.py:12" in report
    assert "An agent tool uses an unsafe..." in report
    assert "Fix:" not in report
    assert "TOTAL 1" in report
    assert "HIGH 1" in report
    assert "BLOCKED 1" in report


def test_text_report_shows_compact_clean_scan_when_no_findings():
    report = _render_text_report([])

    assert "SCAN REPORT" in report
    assert "0 finding(s)" in report
    assert "CLEAN  No security findings." in report


def test_text_report_can_bold_banner_for_terminal():
    report = _render_text_report([], use_color=True)

    assert "\033[1m" in report
    assert "\033[0m" in report
