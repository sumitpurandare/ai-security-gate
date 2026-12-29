"""JSON and SARIF 2.1.0 report serializers."""
import json

from aisg.output_safety import redact_data


def json_report(
    findings: list[dict],
    diagnostics: list[dict] | None = None,
    summary: dict | None = None,
) -> str:
    findings = redact_data(findings)
    diagnostics = redact_data(diagnostics)
    summary = redact_data(summary)
    report = {"version": "0.1.0", "findings": findings}
    if diagnostics is not None:
        report["diagnostics"] = diagnostics
    if summary is not None:
        report["summary"] = summary
    return json.dumps(report, indent=2)


def sarif_report(
    findings: list[dict],
    diagnostics: list[dict] | None = None,
) -> str:
    findings = redact_data(findings)
    diagnostics = redact_data(diagnostics)
    ids = sorted({f["rule_id"] for f in findings})
    rules = [{"id": rule_id, "shortDescription": {"text": rule_id}} for rule_id in ids]
    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    results = []
    for finding in findings:
        results.append({
            "ruleId": finding["rule_id"],
            "level": levels.get(str(finding.get("severity", "medium")).lower(), "warning"),
            "message": {"text": finding["message"] + " " + finding["recommendation"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": finding["path"]},
                    "region": {"startLine": finding["line"]},
                }
            }],
            "properties": {
                "severity": finding.get("severity", "medium"),
                "confidence": finding.get("confidence", "unknown"),
                "policyAction": finding.get("policy_action", "warn"),
            },
        })

    notifications = []
    for diagnostic in diagnostics or []:
        severity = diagnostic.get("severity", "warning")
        notifications.append({
            "level": {"error": "error", "warning": "warning", "info": "note"}.get(severity, "warning"),
            "message": {"text": f'{diagnostic.get("code", "AISG-SCAN-DIAGNOSTIC")}: {diagnostic.get("message", "Scan diagnostic.")}'},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": diagnostic.get("path", ".")}
                }
            }],
        })

    run = {
        "tool": {"driver": {"name": "AISG", "rules": rules}},
        "results": results,
    }
    if notifications:
        run["invocations"] = [{
            "executionSuccessful": not any(item.get("severity") == "error" for item in diagnostics or []),
            "toolExecutionNotifications": notifications,
        }]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }, indent=2)
