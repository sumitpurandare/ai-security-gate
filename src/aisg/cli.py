"""Command-line interface for AISG."""

import argparse
import sys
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
        "AISG-MCP-UNPINNED": (
            "A mutable tag or branch can resolve to different code over time, making "
            "deployments less reproducible and increasing software supply-chain risk."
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
        return "\\n".join(lines)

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
        "> Triage guidance: validate whether the match is active code/configuration or only documentation/test data. "
        "A finding is not proof of exploitability.",
        "",
        "| # | Severity | Confidence | Rule ID | Location | Detection / evidence | Why it matters | Recommended action | Policy |",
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
    return "\\n".join(lines)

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
            f"  Why it matters: {_why_it_matters(finding)}",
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
        choices=("markdown", "json", "sarif", "text"),
        default="markdown",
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
