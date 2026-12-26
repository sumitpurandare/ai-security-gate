"""Command-line interface for AISG."""

import argparse
import re
import sys
import textwrap
from pathlib import Path

from aisg import __version__
from aisg.policy import apply_policy, load_policy
from aisg.reporting import json_report, sarif_report
from aisg.scanner import scan_path


def _why_it_matters(finding: dict) -> str:
    """Explain the risk and call out heuristic limitations for each rule."""

    rule_id = finding.get("rule_id")
    explanations = {
        "AISG-TOOL-UNSCOPED-SHELL": (
            "If this is an active tool configuration, broad shell access may let an "
            "agent run commands outside its intended task or access files and services "
            "it does not need. Text-based matches in README, docs, and tests can be "
            "examples rather than live permissions; inspect the matched line."
        ),
        "AISG-MCP-UNPINNED": (
            "A mutable tag or branch can resolve to different code over time, making "
            "deployments less reproducible and increasing software supply-chain risk. "
            "Confirm that the matched value is an actual server image or package version."
        ),
        "AISG-PROMPT-INJECTION-001": (
            "If this text is used as trusted agent instructions, override language may "
            "try to supersede policy or expose privileged prompt content. In docs and "
            "tests it may be an illustrative attack example, not an active prompt."
        ),
        "AISG-SECRET-001": (
            "A real credential committed to a repository may be copied and used to "
            "access the associated service. AISG redacts the matched value; test "
            "fixtures and synthetic examples should be verified before treating this "
            "as an exposed credential."
        ),
        "AISG-PYTHON-DANGEROUS-EXEC": (
            "Dynamic code or shell execution can run commands with the process user's "
            "permissions. Risk is higher when arguments can be influenced by users, "
            "retrieved content, or an AI agent."
        ),
        "AISG-FRAMEWORK-TOOL-DANGEROUS-EXEC": (
            "A framework-exposed agent tool that invokes process or dynamic-code "
            "execution may give the model a path to run commands. Restrict inputs and "
            "execution permissions, and isolate the operation."
        ),
    }
    return explanations.get(
        rule_id,
        "Review the matched code or configuration in context to determine whether "
        "the detected pattern is reachable and creates a real security exposure.",
    )



def _markdown_cell(value: object) -> str:
    """Make a finding field safe to place inside a Markdown table cell."""
    return " ".join(str(value).replace("|", "\\|").split())


def _render_markdown_report(findings: list[dict]) -> str:
    """Render a shareable engineering triage table."""

    lines = [
        "# AISG Security Scan",
        "",
        f"**Findings:** {len(findings)}",
    ]
    if not findings:
        lines.extend(["", "**Result: CLEAN** — no security findings detected."])
        return "\n".join(lines)

    counts: dict[str, int] = {}
    for finding in findings:
        severity = str(finding.get("severity", "unknown")).upper()
        counts[severity] = counts.get(severity, 0) + 1

    blocked = sum(f.get("policy_action") == "block" for f in findings)
    warned = sum(f.get("policy_action") == "warn" for f in findings)
    ignored = sum(f.get("policy_action") == "ignore" for f in findings)
    summary = " | ".join(
        f"**{name}: {counts[name]}**"
        for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        if counts.get(name)
    )
    lines.extend([
        "",
        summary,
        "",
        f"**Policy:** BLOCK {blocked} | WARN {warned} | IGNORE {ignored}",
        "",
        (
            "> Triage guidance: validate whether the match is active code/configuration or only documentation/test data. "
            "A finding is not proof of exploitability."
        ),
        "",
        "| # | Severity | Confidence | Rule ID | Location | Detection message | Why it matters | Recommended action | Policy |",
        "|---:|---|---|---|---|---|---|---|---|",
    ])

    for index, finding in enumerate(findings, start=1):
        severity = str(finding.get("severity", "unknown")).upper()
        rule_id = finding.get("rule_id", "UNKNOWN")
        why = _why_it_matters(finding)
        cells = (
            index,
            severity,
            str(finding.get("confidence", "unknown")).upper(),
            rule_id,
            f"{finding.get('path', '?')}:{finding.get('line', '?')}",
            finding.get("message", "Security finding detected."),
            why,
            finding.get("recommendation", "Review the finding and apply least-privilege controls."),
            str(finding.get("policy_action", "warn")).upper(),
        )
        lines.append("| " + " | ".join(_markdown_cell(cell) for cell in cells) + " |")

    if blocked:
        result = "**SECURITY BLOCKED** — resolve blocking findings before merge/deploy."
    else:
        result = "**REVIEW REQUIRED** — validate each finding, fix confirmed risks, and document accepted false positives."
    lines.extend(["", f"**Result:** {result}", ""])
    return "\n".join(lines)

def _render_text_report(findings: list[dict], *, use_color: bool = False) -> str:
    """Render a branded, terminal-width-friendly report with a compact findings table."""

    bold = "\\033[1m" if use_color else ""
    reset = "\\033[0m" if use_color else ""
    severity_colors = {
        "CRITICAL": "\\033[91;1m",
        "MEDIUM": "\\033[96;1m",
    }

    def severity_label(value: object) -> str:
        severity = str(value or "unknown").upper()
        label = f"[{severity}]"
        color = severity_colors.get(severity)
        return f"{color}{label}{reset}" if use_color and color else label

    def cell(value: object, width: int) -> str:
        text = " ".join(str(value).split())
        visible = re.sub(r"\\x1b\\[[0-9;]*m", "", text)
        if len(visible) > width:
            return visible[: width - 1] + "…"
        return text + (" " * (width - len(visible)))

    def table_line(widths: tuple[int, ...], fill: str = "-") -> str:
        return "+" + "+".join(fill * (width + 2) for width in widths) + "+"

    def table_row(values: tuple[str, ...], widths: tuple[int, ...]) -> str:
        return "| " + " | ".join(
            cell(value, width) for value, width in zip(values, widths)
        ) + " |"

    counts: dict[str, int] = {}
    for finding in findings:
        severity = str(finding.get("severity", "unknown")).upper()
        counts[severity] = counts.get(severity, 0) + 1

    blocked = sum(f.get("policy_action") == "block" for f in findings)
    warned = sum(f.get("policy_action") == "warn" for f in findings)
    ignored = sum(f.get("policy_action") == "ignore" for f in findings)

    logo = (
        "    _    ___ ____   ____",
        "   / \\  |_ _/ ___| / ___|",
        "  / _ \\  | |\\___ \\| |  _",
        " / ___ \\ | | ___) | |_| |",
        "/_/   \\_\\___|____/ \\____|",
    )
    lines = [f"{bold}{line}{reset}" if use_color else line for line in logo]
    brand = "  A I  S E C U R I T Y  G A T E"
    lines.extend([
        f"{bold}{brand}{reset}" if use_color else brand,
        "  Static security checks for AI agent repositories",
        "",
        f"  Scan summary: {len(findings)} finding(s)",
    ])

    summary = [
        f"{severity_label(name)} {counts[name]}"
        for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
        if counts.get(name)
    ]
    if summary:
        lines.append("  Severity: " + "   ".join(summary))
    lines.append(f"  Policy: BLOCK {blocked}  |  WARN {warned}  |  IGNORE {ignored}")

    if not findings:
        lines.extend(["", "  RESULT: CLEAN", "  No security findings detected. Safe to proceed."])
        return "\\n".join(lines)

    # Keep the grid within a standard 80-column terminal. Full paths and details
    # are repeated underneath each row so the compact cells never lose context.
    widths = (2, 10, 25, 25)
    lines.extend([
        "",
        "  FINDINGS",
        "  " + table_line(widths),
        "  " + table_row(("#", "SEVERITY", "RULE ID", "LOCATION"), widths),
        "  " + table_line(widths, "="),
    ])

    for index, finding in enumerate(findings, start=1):
        severity = str(finding.get("severity", "unknown")).upper()
        rule_id = str(finding.get("rule_id", "UNKNOWN"))
        location = f"{finding.get('path', '?')}:{finding.get('line', '?')}"
        row = table_row((str(index), severity_label(severity), rule_id, location), widths)
        lines.append("  " + row)
        lines.append("      " + f"Location: {location}")
        message = " ".join(str(finding.get(
            "message", "Security finding detected."
        )).split())
        recommendation = " ".join(str(finding.get(
            "recommendation",
            "Review the finding and apply least-privilege controls.",
        )).split())
        lines.append(textwrap.fill(
            message,
            width=76,
            initial_indent="      Finding: ",
            subsequent_indent="               ",
        ))
        lines.append(textwrap.fill(
            recommendation,
            width=76,
            initial_indent="      Fix: ",
            subsequent_indent="           ",
        ))
        lines.append(
            f"      Confidence: {str(finding.get('confidence', 'unknown')).upper()}"
            f"  |  Policy: {str(finding.get('policy_action', 'warn')).upper()}"
        )
        lines.append("  " + table_line(widths))

    if blocked:
        lines.extend([
            "",
            "  RESULT: SECURITY BLOCKED",
            "  Resolve blocking findings before merging or deploying.",
        ])
    else:
        lines.extend([
            "",
            "  RESULT: REVIEW REQUIRED",
            "  Validate findings; fix confirmed risks and document accepted false positives.",
        ])
    return "\\n".join(lines)

def build_parser():
    parser = argparse.ArgumentParser(
        prog="aisg",
        description="Static security checks for AI agent repositories.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser(
        "scan",
        help="Scan a file or directory without executing its contents.",
    )
    scan.add_argument("path")
    scan.add_argument("--policy")
    scan.add_argument(
        "--format",
        choices=("markdown", "json", "sarif", "text"),
        default="text",
    )
    scan.add_argument("--output")
    return parser


def main():
    args = build_parser().parse_args()
    try:
        findings = apply_policy(
            scan_path(args.path),
            load_policy(args.policy),
        )
    except (OSError, ValueError) as exc:
        print(f"aisg: error: {exc}", file=sys.stderr)
        return 2

    if args.format == "markdown":
        output = _render_markdown_report(findings)
    elif args.format == "json":
        output = json_report(findings)
    elif args.format == "sarif":
        output = sarif_report(findings)
    else:
        output = _render_text_report(
            findings,
            use_color=not args.output and sys.stdout.isatty(),
        )

    try:
        if args.output:
            Path(args.output).write_text(
                output + "\n",
                encoding="utf-8",
            )
        else:
            print(output)
    except OSError as exc:
        print(f"aisg: error: unable to write output: {exc}", file=sys.stderr)
        return 2

    return 1 if any(
        finding.get("policy_action") == "block"
        for finding in findings
    ) else 0


if __name__ == "__main__":
    raise SystemExit(main())
