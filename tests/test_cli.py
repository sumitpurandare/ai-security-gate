from aisg.cli import _render_markdown_report, _render_text_report, build_parser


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
    assert "| # | Severity | Confidence | Rule ID | Location | Detection message | Why it matters | Recommended action | Policy |" in report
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


def test_text_report_has_readable_width_limited_findings_table():
    finding = {
        "severity": "critical",
        "rule_id": "AISG-TOOL-UNSCOPED-SHELL",
        "path": "src/agent/tools/shell_executor.py",
        "line": 128,
        "confidence": "high",
        "policy_action": "block",
        "message": "Agent tool can execute unrestricted shell commands and access files outside its workspace.",
        "recommendation": "Use an allowlist, validate command arguments, and restrict filesystem access.",
    }

    report = _render_text_report([finding])

    assert "A I  S E C U R I T Y  G A T E" in report
    assert "FINDINGS" in report
    assert "| #  | SEVERITY   | RULE ID" in report
    assert "AISG-TOOL-UNSCOPED-SHELL" in report
    assert "Location: src/agent/tools/shell_executor.py:128" in report
    assert "Finding: Agent tool can execute unrestricted shell commands" in report
    assert "Fix: Use an allowlist" in report
    assert "Confidence: HIGH  |  Policy: BLOCK" in report
    assert "SECURITY BLOCKED" in report



def test_scan_defaults_to_compact_terminal_report():
    args = build_parser().parse_args(["scan", "."])
    assert args.format == "text"


def test_text_report_shows_conclusive_clean_scan_when_no_findings():
    report = _render_text_report([])

    assert "A I  S E C U R I T Y  G A T E" in report
    assert "Scan summary: 0 finding(s)" in report
    assert "CLEAN" in report
    assert "Safe to proceed." in report


def test_text_report_colors_only_critical_and_medium_severity_labels():
    findings = [
        {
            "severity": "critical",
            "rule_id": "AISG-TEST-002",
            "path": "agent.py",
            "line": 4,
            "policy_action": "warn",
            "message": "Critical test finding.",
            "recommendation": "Investigate immediately.",
        },
        {
            "severity": "medium",
            "rule_id": "AISG-TEST-003",
            "path": "config.yaml",
            "line": 9,
            "policy_action": "warn",
            "message": "Review this configuration.",
            "recommendation": "Narrow the permissions.",
        },
        {
            "severity": "high",
            "rule_id": "AISG-TEST-004",
            "path": "high-risk.py",
            "line": 2,
            "policy_action": "warn",
            "message": "High severity test finding.",
            "recommendation": "Review it.",
        },
    ]

    report = _render_text_report(findings, use_color=True)

    assert "\\033[91;1m[CRITICAL]\\033[0m" in report
    assert "\\033[96;1m[MEDIUM]\\033[0m" in report
    assert "[HIGH]" in report
    assert "\\033[33;1m[HIGH]" not in report
    assert "AISG-TEST-002" in report
    assert "agent.py:4" in report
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
    assert "Fix: Narrow the permissions." in report
    assert "Validate findings; fix confirmed risks" in report
