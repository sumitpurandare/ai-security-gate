"""Command-line interface for AISG."""
import argparse
from pathlib import Path
import sys
from aisg import __version__
from aisg.policy import apply_policy, load_policy
from aisg.reporting import json_report, sarif_report
from aisg.scanner import scan_path

def build_parser():
    parser = argparse.ArgumentParser(prog="aisg", description="Static security checks for AI agent repositories.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Scan a file or directory without executing its contents.")
    scan.add_argument("path")
    scan.add_argument("--policy")
    scan.add_argument("--format", choices=("json", "sarif", "text"), default="text")
    scan.add_argument("--output")
    return parser

def main():
    args = build_parser().parse_args()
    try:
        findings = apply_policy(scan_path(args.path), load_policy(args.policy))
    except (OSError, ValueError) as exc:
        print(f"aisg: error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        output = json_report(findings)
    elif args.format == "sarif":
        output = sarif_report(findings)
    else:
        output = "\n".join(f'{f["severity"].upper()} {f["rule_id"]} {f["path"]}:{f["line"]} [{f["policy_action"]}] - {f["message"]}\n  Fix: {f["recommendation"]}' for f in findings) or "AISG: no findings."
    if args.output:
        Path(args.output).write_text(output + "\n", encoding="utf-8")
    else:
        print(output)
    return 1 if any(f["policy_action"] == "block" for f in findings) else 0

if __name__ == "__main__":
    raise SystemExit(main())
