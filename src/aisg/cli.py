"""Command-line interface for AISG."""

import argparse
import sys
from pathlib import Path

from aisg import __version__
from aisg.policy import apply_policy, load_policy
from aisg.reporting import json_report, sarif_report
from aisg.scanner import scan_path


def _render_text_report(findings: list[dict], *, use_color: bool = False) -> str:
    """Render a readable, severity-colored report with per-finding context."""

    bold = "\033[1m" if use_color else ""
    reset = "\033[0m" if use_color else ""
    colors = {
        "CRITICAL": "\033[91;1m",
        "HIGH": "\033[31;1m",
        "MEDIUM": "\033[33;1m",
        "LOW": "\033[94;1m",
        "UNKNOWN": "\033[90m",
    }

    width = 66
    frame = "+" + "-" * width + "+"
    banner = (
        frame,
        f"|{'A I S G':^{width}}|",
        f"|{'A I  S E C U R I T Y  G A T E':^{width}}|",
        f"|{'STATIC SECURITY FOR AI AGENTS':^{width}}|",
        frame,
    )
    lines = [f"{bold}{line}{reset}" for line in banner]
    lines.extend([
        "",
        f"{bold}SCAN SUMMARY{reset}",
        f"Findings detected: {len(findings)}",
    ])

    if not findings:
        lines.extend([
            "",
            f"{bold}\033[92mCLEAN{reset}" if use_color else "CLEAN",
            "No security findings detected. Safe to proceed.",
        ])
        return "\n".join(lines)

    counts: dict[str, int] = {}
    for finding in findings:
        severity = str(finding.get("severity", "unknown")).upper()
        severity = severity if severity in colors else "UNKNOWN"
        counts[severity] = counts.get(severity, 0) + 1

    blocked = sum(f.get("policy_action") == "block" for f in findings)
    warned = sum(f.get("policy_action") == "warn" for f in findings)
    ignored = sum(f.get("policy_action") == "ignore" for f in findings)

    lines.extend([
        "",
        f"{bold}FINDINGS AT A GLANCE{reset}",
        "  ".join(
            f"{label}: {counts[key]}"
            for key, label in (
                ("CRITICAL", "CRITICAL"),
                ("HIGH", "HIGH"),
                ("MEDIUM", "MEDIUM"),
                ("LOW", "LOW"),
                ("UNKNOWN", "UNKNOWN"),
            )
            if counts.get(key)
        ),
        "",
        f"{bold}FINDING DETAILS{reset}",
        "Each item explains what was detected, why it matters, and what to do next.",
    ])

    for index, finding in enumerate(findings, start=1):
        raw_severity = str(finding.get("severity", "unknown")).upper()
        severity = raw_severity if raw_severity in colors else "UNKNOWN"
        color = colors[severity]
        heading = (
            f"[{severity}] {finding.get('rule_id', 'UNKNOWN')}  "
            f"{finding.get('path', '?')}:{finding.get('line', '?')}"
        )
        if use_color:
            heading = f"{color}{heading}{reset}"
        lines.extend([
            "",
            f"{bold}{index:02d}. {heading}{reset}",
            f"  What: {finding.get('message', 'Security finding detected.')}",
            f"  Confidence: {str(finding.get('confidence', 'unknown')).upper()}",
            f"  Why it matters: {finding.get('impact', 'This pattern may increase the risk of unsafe agent behavior or unintended access. Review the specific code or configuration before deciding whether it is exploitable.')}",
            f"  Recommended action: {finding.get('recommendation', 'Review this finding and apply least-privilege controls where appropriate.')}",
            f"  Policy: {str(finding.get('policy_action', 'warn')).upper()}",
        ])

    if blocked:
        conclusion = "SECURITY BLOCKED"
        action = "Resolve blocking findings before merging or deploying."
        conclusion_color = "\033[91;1m"
    else:
        conclusion = "REVIEW REQUIRED"
        action = "Validate each finding. Fix genuine risks or tune policy for confirmed false positives."
        conclusion_color = "\033[33;1m"

    result = f"{bold}RESULT{reset}  {conclusion}"
    if use_color:
        result = f"{conclusion_color}{result}{reset}"
    lines.extend([
        "",
        result,
        f"Policy actions: BLOCK {blocked}  WARN {warned}  IGNORE {ignored}",
        f"Next step: {action}",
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
