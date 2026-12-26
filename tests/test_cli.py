from aisg.cli import _render_markdown_report, _render_text_report


def test_markdown_report_is_a_shareable_engineering_triage_table():
    finding = {
        "severity": "high",
        "rule_id": "AISG-TOOL-UNSCOPED-SHELL",
        "path": "agent.yaml",
        "line": 14,
        "confidence": "medium",
        "policy_action": "warn",
        "message": "Shell-like tool appears broadly enabled at $.tools.shell.",
        "recommendation": "Restrict the tool to explicit commands, paths, and least-privilege permissions.",
    }

    report = _render_markdown_report([finding])

    assert "# AISG Security Scan" in report
    assert "| # | Severity | Confidence | Rule ID | Location | Detection / evidence | Why it matters | Recommended action | Policy |" in report
    assert "| 1 | HIGH | MEDIUM | AISG-TOOL-UNSCOPED-SHELL | agent.yaml:14 |" in report
    assert "broad shell access" in report
    assert "Restrict the tool to explicit commands" in report
    assert "REVIEW REQUIRED" in report


def test_markdown_report_escapes_table_delimiters():
    finding = {
        "severity": "low",
        "rule_id": "AISG-TEST",
        "path": "agent.py",
        "line": 1,
        "confidence": "low",
        "policy_action": "warn",
        "message": "Value contains | delimiter",
        "recommendation": "Review | safely",
    }

    report = _render_markdown_report([finding])

    assert "Value contains \\| delimiter" in report
    assert "Review \\| safely" in report


def test_markdown_report_shows_clean_result():
    report = _render_markdown_report([])

    assert "**Findings:** 0" in report
    assert "**Result: CLEAN**" in report


def test_text_report_shows_large_banner_and_finding_context():
    finding = {
        "severity": "high",
        "rule_id": "AISG-TEST-001",
        "path": "agent.py",
        "line": 12,
        "confidence": "high",
        "policy_action": "block",
        "message": "Agent tool can execute unrestricted shell commands.",
        "recommendation": "Use an allowlist and validate command arguments.",
    }

    report = _render_text_report([finding])

    assert "+" + "-" * 66 + "+" in report
    assert "A I S G" in report
    assert "A I  S E C U R I T Y  G A T E" in report
    assert "SCAN SUMMARY" in report
    assert "FINDING DETAILS" in report
    assert "[HIGH] AISG-TEST-001" in report
    assert "agent.py:12" in report
    assert "What: Agent tool can execute unrestricted shell commands." in report
    assert "Confidence: HIGH" in report
    assert "Why it matters:" in report
    assert "Recommended action: Use an allowlist" in report
    assert "Policy: BLOCK" in report
    assert "SECURITY BLOCKED" in report


def test_text_report_shows_conclusive_clean_scan_when_no_findings():
    report = _render_text_report([])

    assert "SCAN SUMMARY" in report
    assert "Findings detected: 0" in report
    assert "CLEAN" in report
    assert "Safe to proceed." in report


def test_text_report_colors_severity_and_bold_banner():
    finding = {
        "severity": "critical",
        "rule_id": "AISG-TEST-002",
        "path": "agent.py",
        "line": 4,
        "policy_action": "warn",
        "message": "Critical test finding.",
        "recommendation": "Investigate immediately.",
    }

    report = _render_text_report([finding], use_color=True)

    assert "\\033[1m" in report
    assert "\\033[91;1m" in report
    assert "\\033[0m" in report
    assert "REVIEW REQUIRED" in report


def test_text_report_recommends_review_for_warning_only_findings():
    finding = {
        "severity": "medium",
        "rule_id": "AISG-TEST-003",
        "path": "agent.py",
        "line": 8,
        "policy_action": "warn",
        "message": "Review this configuration.",
        "recommendation": "Narrow the permissions.",
    }

    report = _render_text_report([finding])

    assert "REVIEW REQUIRED" in report
    assert "Policy: WARN" in report
    assert "Recommended action: Narrow the permissions." in report
    assert "Fix genuine risks or tune policy for confirmed false positives." in report
