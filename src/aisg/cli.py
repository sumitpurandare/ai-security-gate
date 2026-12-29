"""Command-line interface for AISG."""

import argparse
import re
import sys
from pathlib import Path

from aisg import __version__
from aisg.policy import apply_policy, load_policy
from aisg.output_safety import redact_data, redact_text
from aisg.policy import apply_policy, load_policy
from aisg.reporting import json_report, sarif_report
from aisg.scanner import scan_path_detailed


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
        "AISG-PYTHON-SQL-INJECTION": (
            "Dynamically constructed SQL can allow untrusted input to alter query structure. "
            "Use parameterized statements and bind values separately. This static rule checks "
            "direct string construction at execute calls; it is not full taint analysis."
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


def _render_markdown_report(findings: list[dict], diagnostics: list[dict] | None = None, summary: dict | None = None) -> str:
    """Render a shareable engineering triage table."""

    findings = redact_data(findings)
    diagnostics = redact_data(diagnostics or [])
    summary = redact_data(summary)
    lines = [
        "# AISG Security Scan",
        "",
        f"**Findings:** {len(findings)}",
    ]
    if summary:
        lines.append(
            "**Files:** scanned {scanned_files} | unsupported {unsupported_files} | skipped {skipped_files} | errors {error_count}".format(**summary)
        )
    if not findings:
        lines.extend(["", "**Result: CLEAN** — no security findings detected."])
        if diagnostics:
            lines.extend(["", "## Scan diagnostics", ""])
            for diagnostic in diagnostics:
                lines.append(
                    f"- **{diagnostic.get('severity', 'warning').upper()}** "
                    f"{diagnostic.get('code', 'AISG-SCAN-DIAGNOSTIC')} "
                    f"{diagnostic.get('path', '.')}: {diagnostic.get('message', 'Scan diagnostic.')}"
                )
            lines.append("")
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
    if diagnostics:
        lines.extend(["## Scan diagnostics", ""])
        for diagnostic in diagnostics:
            lines.append(
                f"- **{diagnostic.get('severity', 'warning').upper()}** "
                f"{diagnostic.get('code', 'AISG-SCAN-DIAGNOSTIC')} "
                f"{diagnostic.get('path', '.')}: {diagnostic.get('message', 'Scan diagnostic.')}"
            )
        lines.append("")
    return "\n".join(lines)

def _render_text_report(findings: list[dict], *, use_color: bool = False) -> str:
    """Render the AISG logo followed by a compact findings table."""

    bold = "\033[1m" if use_color else ""
    reset = "\033[0m" if use_color else ""
    severity_colors = {
        "CRITICAL": "\033[91;1m",
        "MEDIUM": "\033[96;1m",
    }

    def severity_label(value: object) -> str:
        severity = str(value or "unknown").upper()
        label = f"[{severity}]"
        color = severity_colors.get(severity)
        return f"{color}{label}{reset}" if use_color and color else label

    def visible_length(value: str) -> int:
        return len(re.sub(r"\x1b\[[0-9;]*m", "", value))

    def pad(value: str, width: int) -> str:
        return value + (" " * max(0, width - visible_length(value)))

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
        "",
    ])

    headers = ("#", "SEVERITY", "RULE ID", "LOCATION")
    rows = []
    for index, finding in enumerate(findings, start=1):
        severity = str(finding.get("severity", "unknown")).upper()
        rule_id = str(finding.get("rule_id", "UNKNOWN"))
        location = redact_text(f"{finding.get('path', '?')}:{finding.get('line', '?')}")
        rows.append((str(index), severity_label(severity), rule_id, location))

    widths = tuple(
        max(
            len(headers[column]),
            max((visible_length(row[column]) for row in rows), default=0),
        )
        for column in range(len(headers))
    )

    def border(fill: str = "-") -> str:
        return "+" + "+".join(fill * (width + 2) for width in widths) + "+"

    def render_row(values: tuple[str, ...]) -> str:
        return "| " + " | ".join(
            pad(value, width) for value, width in zip(values, widths)
        ) + " |"

    lines.extend([
        border(),
        render_row(headers),
        border("="),
    ])
    if rows:
        lines.extend(render_row(row) for row in rows)
    else:
        lines.append(render_row(("-", "NO FINDINGS", "-", "-")))
    lines.append(border())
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
        default="text",
    )
    scan.add_argument("--output")
    return parser


def main():
    args = build_parser().parse_args()
    try:
        scan_result = scan_path_detailed(args.path)
        findings = apply_policy(
            scan_result.findings,
            load_policy(args.policy),
        )
    except (OSError, ValueError) as exc:
        print(f"aisg: error: {redact_text(str(exc))}", file=sys.stderr)
        return 2

    if args.format == "markdown":
        output = _render_markdown_report(findings, scan_result.diagnostics, scan_result.to_dict()["summary"])
    elif args.format == "json":
        output = json_report(findings, scan_result.diagnostics, scan_result.to_dict()["summary"])
    elif args.format == "sarif":
        output = sarif_report(findings, scan_result.diagnostics)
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
        print(f"aisg: error: unable to write output: {redact_text(str(exc))}", file=sys.stderr)
        return 2

    if scan_result.error_count:
        print(
            f"aisg: scan incomplete: {scan_result.error_count} error(s); "
            "review JSON/SARIF diagnostics before treating this scan as clean.",
            file=sys.stderr,
        )
        return 3
    if scan_result.diagnostics and args.format == "text":
        print(
            f"aisg: {len(scan_result.diagnostics)} scan diagnostic(s); "
            "use --format json or --format sarif for details.",
            file=sys.stderr,
        )

    return 1 if any(
        finding.get("policy_action") == "block"
        for finding in findings
    ) else 0


if __name__ == "__main__":
    raise SystemExit(main())
