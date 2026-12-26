"""Command-line interface for AISG."""

import argparse
import sys
import textwrap
from pathlib import Path

from aisg import __version__
from aisg.policy import apply_policy, load_policy
from aisg.reporting import json_report, sarif_report
from aisg.scanner import scan_path


_LOGO = (
    "  A     IIIII   SSSS    GGGG  ",
    " A A      I    S       G      ",
    "AAAAA     I     SSS    G  GG  ",
    "A   A     I        S   G   G  ",
    "A   A   IIIII  SSSS     GGGG  ",
)


def _render_text_report(findings: list[dict], *, use_color: bool = False) -> str:
    """Render findings as a readable terminal table without dependencies."""

    bold = "\033[1m" if use_color else ""
    reset = "\033[0m" if use_color else ""
    lines = [
        f"{bold}{line}{reset}" for line in _LOGO
    ]
    lines.extend([
        f"{bold}AI SECURITY GATE — SCAN REPORT{reset}",
        f"Findings: {len(findings)}",
        "",
    ])

    if not findings:
        lines.append("No findings detected. Your scan is clean.")
        return "\n".join(lines)

    headers = ("SEVERITY", "RULE", "LOCATION", "ACTION", "FINDING")
    rows = []
    for finding in findings:
        location = f"{finding['path']}:{finding['line']}"
        rows.append((
            str(finding["severity"]).upper(),
            str(finding["rule_id"]),
            location,
            str(finding.get("policy_action", "warn")).upper(),
            str(finding["message"]),
        ))

    widths = [len(header) for header in headers]
    for row in rows:
        for index, value in enumerate(row):
            widths[index] = min(max(widths[index], len(value)), 52)

    def border(left: str, middle: str, right: str) -> str:
        return left + middle.join("─" * (width + 2) for width in widths) + right

    def render_row(values: tuple[str, ...], *, header: bool = False) -> list[str]:
        wrapped = [
            textwrap.wrap(value, width=widths[index]) or [""]
            for index, value in enumerate(values)
        ]
        height = max(len(value) for value in wrapped)
        output = []
        for line_index in range(height):
            cells = []
            for index, value in enumerate(wrapped):
                cell = value[line_index] if line_index < len(value) else ""
                cells.append(f" {cell:<{widths[index]}} ")
            rendered = "│" + "│".join(cells) + "│"
            if header:
                rendered = f"{bold}{rendered}{reset}"
            output.append(rendered)
        return output

    lines.append(border("┌", "┬", "┐"))
    lines.extend(render_row(headers, header=True))
    lines.append(border("├", "┼", "┤"))

    for index, row in enumerate(rows):
        lines.extend(render_row(row))
        recommendation = findings[index].get("recommendation")
        if recommendation:
            lines.append(
                f"  Fix: {recommendation}"
            )
        if index < len(rows) - 1:
            lines.append(border("├", "┼", "┤"))

    lines.append(border("└", "┴", "┘"))

    counts = {}
    for finding in findings:
        severity = str(finding["severity"]).lower()
        counts[severity] = counts.get(severity, 0) + 1

    lines.extend([
        "",
        "Summary: "
        + " | ".join(
            f"{severity.upper()}: {counts[severity]}"
            for severity in ("critical", "high", "medium", "low")
            if counts.get(severity)
        ),
    ])
    blocked = sum(
        finding.get("policy_action") == "block"
        for finding in findings
    )
    lines.append(f"Policy blocks: {blocked}")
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
