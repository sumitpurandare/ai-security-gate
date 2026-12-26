"""Command-line interface for AISG."""

import argparse
import sys
from pathlib import Path

from aisg import __version__
from aisg.policy import apply_policy, load_policy
from aisg.reporting import json_report, sarif_report
from aisg.scanner import scan_path


def _render_text_report(findings: list[dict], *, use_color: bool = False) -> str:
    """Render a clear, severity-colored terminal report."""

    bold = "\033[1m" if use_color else ""
    reset = "\033[0m" if use_color else ""
    colors = {
        "CRITICAL": "\033[91;1m",
        "HIGH": "\033[31;1m",
        "MEDIUM": "\033[33;1m",
        "LOW": "\033[94;1m",
        "UNKNOWN": "\033[90m",
    }

    inner_width = 54
    frame = "+" + "-" * inner_width + "+"
    banner = (
        frame,
        f"|{'AISG  |  AI SECURITY GATE':^{inner_width}}|",
        f"|{'STATIC SECURITY FOR AI AGENTS':^{inner_width}}|",
        frame,
    )
    lines = [f"{bold}{line}{reset}" for line in banner]
    lines.extend([
        "",
        f"{bold}SCAN SUMMARY{reset}",
        f"Findings: {len(findings)}",
    ])

    if not findings:
        lines.extend([
            "",
            f"{'CLEAN':>8}  No security findings. Safe to proceed.",
        ])
        return "\n".join(lines)

    headers = ("SEVERITY", "RULE", "LOCATION", "FINDING")
    widths = (8, 14, 18, 28)

    def fit(value: str, width: int) -> str:
        value = " ".join(value.split())
        if len(value) > width:
            return value[: width - 3] + "..."
        return value

    def border(left: str, middle: str, right: str) -> str:
        return left + middle.join("-" * (width + 2) for width in widths) + right

    def render_row(values: tuple[str, ...], *, header: bool = False) -> str:
        cells = [
            f" {fit(value, widths[index]):<{widths[index]}} "
            for index, value in enumerate(values)
        ]
        row = "|" + "|".join(cells) + "|"
        return f"{bold}{row}{reset}" if header else row

    lines.extend([
        "",
        border("+", "+", "+"),
        render_row(headers, header=True),
        border("+", "+", "+"),
    ])

    counts: dict[str, int] = {}
    for finding in findings:
        raw_severity = str(finding.get("severity", "unknown")).upper()
        severity = raw_severity if raw_severity in colors else "UNKNOWN"
        counts[severity] = counts.get(severity, 0) + 1
        display_severity = {
            "CRITICAL": "CRITICAL",
            "HIGH": "HIGH",
            "MEDIUM": "MED",
            "LOW": "LOW",
            "UNKNOWN": "UNKNOWN",
        }[severity]
        location = f"{finding.get('path', '?')}:{finding.get('line', '?')}"
        row = (
            display_severity,
            str(finding.get("rule_id", "UNKNOWN")),
            location,
            str(finding.get("message", "Security finding")),
        )
        rendered = render_row(row)
        if use_color:
            rendered = f"{colors[severity]}{rendered}{reset}"
        lines.append(rendered)

    lines.append(border("+", "+", "+"))

    blocked = sum(finding.get("policy_action") == "block" for finding in findings)
    warned = sum(finding.get("policy_action") == "warn" for finding in findings)
    ignored = sum(finding.get("policy_action") == "ignore" for finding in findings)
    severity_summary = [
        f"{label} {counts[key]}"
        for key, label in (
            ("CRITICAL", "CRITICAL"),
            ("HIGH", "HIGH"),
            ("MEDIUM", "MEDIUM"),
            ("LOW", "LOW"),
            ("UNKNOWN", "UNKNOWN"),
        )
        if counts.get(key)
    ]

    if blocked:
        conclusion = "SECURITY BLOCKED"
        action = "Resolve blocking findings before merging or deploying."
        conclusion_color = "\033[91;1m"
    else:
        conclusion = "WARNINGS FOUND"
        action = "Review findings and remediate before production deployment."
        conclusion_color = "\033[33;1m"

    lines.extend([
        "",
        f"{bold}RESULT{reset}  {conclusion}",
        "  ".join([f"TOTAL {len(findings)}", *severity_summary]),
        f"Policy actions: BLOCK {blocked}  WARN {warned}  IGNORE {ignored}",
        f"Next step: {action}",
    ])
    if use_color:
        lines[-4] = f"{conclusion_color}{lines[-4]}{reset}"
    return "\n".join(lines)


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
        choices=("json", "sarif", "text"),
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

    if args.format == "json":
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
