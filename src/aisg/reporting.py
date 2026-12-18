"""JSON and SARIF 2.1.0 report serializers."""
import json

def json_report(findings: list[dict]) -> str:
    return json.dumps({"version": "0.1.0", "findings": findings}, indent=2)

def sarif_report(findings: list[dict]) -> str:
    ids = sorted({f["rule_id"] for f in findings})
    rules = [{"id": rule_id, "shortDescription": {"text": rule_id}} for rule_id in ids]
    levels = {"high": "error", "medium": "warning", "low": "note"}
    results = []
    for f in findings:
        results.append({"ruleId": f["rule_id"], "level": levels.get(f["severity"], "warning"), "message": {"text": f["message"] + " " + f["recommendation"]}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["path"]}, "region": {"startLine": f["line"]}}}], "properties": {"severity": f["severity"], "confidence": f["confidence"], "policyAction": f["policy_action"]}})
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{"tool": {"driver": {"name": "AISG", "rules": rules}}, "results": results}]}, indent=2)
