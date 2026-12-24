"""Strict, safe YAML policy loading and finding actions."""
from pathlib import Path
import yaml
DEFAULT_POLICY = {"version": 1, "rules": {"AISG-TOOL-UNSCOPED-SHELL": {"action": "warn"}, "AISG-MCP-UNPINNED": {"action": "warn"}, "AISG-FRAMEWORK-TOOL-DANGEROUS-EXEC": {"action": "warn"}, "AISG-SECRET-001": {"action": "warn"}, "AISG-PYTHON-DANGEROUS-EXEC": {"action": "warn"}, "AISG-RAG-UNSAFE-DESERIALIZATION": {"action": "warn"}, "AISG-RAG-UNSCOPED-RETRIEVAL": {"action": "warn"}, "AISG-RAG-UNTRUSTED-SYSTEM-CONTEXT": {"action": "warn"}, "AISG-RAG-REMOTE-CODE-EXECUTION": {"action": "warn"}}}

def load_policy(path: str | None) -> dict:
    if path is None:
        return DEFAULT_POLICY
    source = Path(path)
    if source.stat().st_size > 100_000:
        raise ValueError("Policy file exceeds 100 KB limit")
    try:
        policy = yaml.safe_load(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ValueError(f"Unable to safely parse policy: {exc}") from exc
    if not isinstance(policy, dict) or policy.get("version") != 1:
        raise ValueError("Policy must be a mapping with version: 1")
    rules = policy.get("rules")
    if not isinstance(rules, dict):
        raise ValueError("Policy must contain a rules mapping")
    for rule_id, config in rules.items():
        if not isinstance(rule_id, str) or not isinstance(config, dict) or config.get("action") not in {"ignore", "warn", "block"}:
            raise ValueError(f"Invalid rule configuration for {rule_id}")
    return policy

def apply_policy(findings: list[dict], policy: dict) -> list[dict]:
    output = []
    for finding in findings:
        item = dict(finding)
        item["policy_action"] = policy.get("rules", {}).get(item["rule_id"], {}).get("action", "warn")
        if item["policy_action"] != "ignore":
            output.append(item)
    return output
