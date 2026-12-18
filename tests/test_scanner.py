import json
from aisg.scanner import scan_path
from aisg.policy import apply_policy, load_policy
from aisg.reporting import json_report, sarif_report

def test_detects_broad_shell_and_mutable_mcp(tmp_path):
    (tmp_path / "agent.yaml").write_text("tools:\n  shell: all\nmcpServers:\n  demo:\n    image: demo:latest\n", encoding="utf-8")
    ids = {f["rule_id"] for f in scan_path(tmp_path)}
    assert "AISG-TOOL-UNSCOPED-SHELL" in ids
    assert "AISG-MCP-UNPINNED" in ids

def test_policy_block_and_ignore(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text("version: 1\nrules:\n  AISG-TOOL-UNSCOPED-SHELL:\n    action: block\n  AISG-MCP-UNPINNED:\n    action: ignore\n", encoding="utf-8")
    result = apply_policy([{"rule_id": "AISG-TOOL-UNSCOPED-SHELL"}, {"rule_id": "AISG-MCP-UNPINNED"}], load_policy(str(path)))
    assert len(result) == 1 and result[0]["policy_action"] == "block"

def test_reports_are_valid_json():
    finding = {"rule_id": "AISG-TEST", "severity": "low", "confidence": "high", "path": "agent.py", "line": 3, "message": "test", "recommendation": "review", "policy_action": "warn"}
    assert json.loads(json_report([finding]))["findings"]
    assert json.loads(sarif_report([finding]))["version"] == "2.1.0"
