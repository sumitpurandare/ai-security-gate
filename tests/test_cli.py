from importlib.metadata import version as distribution_version

from aisg import __version__
from aisg.cli import _render_markdown_report, _render_text_report, build_parser


def test_cli_version_matches_current_package_release():
    assert __version__ == distribution_version("ai-security-gate")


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


def test_text_report_contains_only_logo_and_findings_table():
    finding = {
        "severity": "high",
        "rule_id": "AISG-SECRET-001",
        "path": "tests/test_scanner.py",
        "line": 128,
        "confidence": "medium",
        "policy_action": "warn",
        "message": "A finding message that should not appear.",
        "recommendation": "A recommendation that should not appear.",
    }

    report = _render_text_report([finding])

    assert "A I  S E C U R I T Y  G A T E" in report
    assert "SEVERITY" in report and "RULE ID" in report and "LOCATION" in report
    assert "| 1 | [HIGH]" in report
    assert "AISG-SECRET-001" in report
    assert "tests/test_scanner.py:128" in report
    assert "finding message" not in report
    assert "recommendation" not in report
    assert "Scan summary" not in report
    assert "RESULT:" not in report


def test_scan_defaults_to_compact_terminal_report():
    args = build_parser().parse_args(["scan", "."])
    assert args.format == "text"


def test_text_report_shows_only_table_header_when_no_findings():
    report = _render_text_report([])

    assert "A I  S E C U R I T Y  G A T E" in report
    assert "| # | SEVERITY | RULE ID | LOCATION |" in report
    assert "NO FINDINGS" in report
    assert "Safe to proceed" not in report


def test_text_report_colors_only_critical_and_medium_severity_labels():
    findings = [
        {
            "severity": "critical",
            "rule_id": "AISG-TEST-002",
            "path": "agent.py",
            "line": 4,
        },
        {
            "severity": "medium",
            "rule_id": "AISG-TEST-003",
            "path": "config.yaml",
            "line": 9,
        },
        {
            "severity": "high",
            "rule_id": "AISG-TEST-004",
            "path": "high-risk.py",
            "line": 2,
        },
    ]

    report = _render_text_report(findings, use_color=True)

    assert "\x1b[91;1m[CRITICAL]\x1b[0m" in report
    assert "\x1b[96;1m[MEDIUM]\x1b[0m" in report
    assert "[HIGH]" in report
    assert "\\x1b[33;1m[HIGH]" not in report


def test_cli_returns_operational_error_for_malformed_config(tmp_path, monkeypatch, capsys):
    from aisg.cli import main

    (tmp_path / "broken.json").write_text('{"broken": ', encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["aisg", "scan", str(tmp_path), "--format", "json"])
    assert main() == 3
    captured = capsys.readouterr()
    assert "AISG-CONFIG-PARSE-ERROR" in captured.out
    assert "scan incomplete" in captured.err


def test_markdown_report_includes_diagnostics_even_without_findings():
    diagnostic = {
        "code": "AISG-FILE-TOO-LARGE",
        "severity": "error",
        "path": "large.yaml",
        "message": "File exceeds scan limit.",
    }
    report = _render_markdown_report([], [diagnostic], {
        "scanned_files": 0, "unsupported_files": 0, "skipped_files": 1, "error_count": 1
    })
    assert "AISG-FILE-TOO-LARGE" in report
    assert "File exceeds scan limit." in report
