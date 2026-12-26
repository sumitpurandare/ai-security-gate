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

    assert "+" + "-" * 54 + "+" in report
    assert "AISG  |  AI SECURITY GATE" in report
    assert "STATIC SECURITY FOR AI AGENTS" in report
    assert "SCAN SUMMARY" in report
    assert "SEVERITY" in report
    assert "RULE" in report
    assert "LOCATION" in report
    assert "FINDING" in report
    assert "ACTION" not in report
    assert "AISG-TEST-001" in report
    assert "agent.py:12" in report
    assert "An agent tool" in report
    assert "..." in report
    assert "Fix:" not in report
    assert "SECURITY BLOCKED" in report
    assert "HIGH 1" in report
    assert "BLOCK 1" in report
    assert "Resolve blocking findings before merging or deploying." in report


def test_text_report_shows_conclusive_clean_scan_when_no_findings():
    report = _render_text_report([])

    assert "SCAN SUMMARY" in report
    assert "Findings: 0" in report
    assert "CLEAN" in report
    assert "Safe to proceed." in report


def test_text_report_can_color_severity_and_bold_banner():
    finding = {
        "severity": "critical",
        "rule_id": "AISG-TEST-002",
        "path": "agent.py",
        "line": 4,
        "policy_action": "block",
        "message": "Critical test finding.",
    }

    report = _render_text_report([finding], use_color=True)

    assert "\033[1m" in report
    assert "\033[91;1m" in report
    assert "\033[0m" in report
    assert "SECURITY BLOCKED" in report


def test_text_report_concludes_with_warning_when_nothing_is_blocked():
    finding = {
        "severity": "medium",
        "rule_id": "AISG-TEST-003",
        "path": "agent.py",
        "line": 8,
        "policy_action": "warn",
        "message": "Review this configuration.",
    }

    report = _render_text_report([finding])

    assert "WARNINGS FOUND" in report
    assert "WARN 1" in report
    assert "Review findings and remediate before production deployment." in report
