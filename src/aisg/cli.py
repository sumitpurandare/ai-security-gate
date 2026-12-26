"""Command-line interface for AISG."""

import argparse
import sys
from pathlib import Path

from aisg import __version__
from aisg.policy import apply_policy, load_policy
from aisg.reporting import json_report, sarif_report
from aisg.scanner import scan_path


def _render_text_report(findings: list[dict], *, use_color: bool = False) -> str:
    """Render a compact, fixed-width terminal report."""

    bold = "\033[1m" if use_color else ""
    reset = "\033[0m" if use_color else ""
    frame = "+" + "-" * 38 + "+"
    logo = (
        frame,
        "|  AISG  |  AI SECURITY GATE".ljust(39) + "|",
        "|  STATIC SECURITY FOR AI AGENTS".ljust(39) + "|",
        frame,
    )
    lines = [f"{bold}{line}{reset}" for line in logo]
    lines.extend([
        "",
        f"{bold}SCAN REPORT{reset}  |  {len(findings)} finding(s)",
        "",
    ])

    if not findings:
        lines.append("CLEAN  No security findings.")
        return "\n".join(lines)

    headers = ("SEV", "RULE", "LOCATION", "FINDING")
    widths = (5, 14, 18, 28)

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

    lines.append(border("+", "+", "+"))
    lines.append(render_row(headers, header=True))
    lines.append(border("+", "+", "+"))

    counts = {}
    for finding in findings:
        severity = str(finding.get("severity", "unknown")).upper()
        counts[severity] = counts.get(severity, 0) + 1
        severity = {"CRITICAL": "CRIT", "MEDIUM": "MED"}.get(severity, severity)
        location = f"{finding.get('path', '?')}:{finding.get('line', '?')}"
        row = (
            severity,
            str(finding.get("rule_id", "UNKNOWN")),
            location,
            str(finding.get("message", "Security finding")),
        )
        lines.append(render_row(row))
    lines.append(border("+", "+", "+"))

    summary = [
        f"{label} {counts[key]}"
        for key, label in (
            ("CRITICAL", "CRIT"),
            ("HIGH", "HIGH"),
            ("MEDIUM", "MED"),
            ("LOW", "LOW"),
        )
        if counts.get(key)
    ]
    blocked = sum(
        finding.get("policy_action") == "block"
        for finding in findings
    )
    lines.extend([
        "",
        "  ".join([f"TOTAL {len(findings)}", *summary, f"BLOCKED {blocked}"]),
    ])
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
