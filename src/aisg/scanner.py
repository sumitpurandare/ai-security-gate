"""Safe, read-only static checks. Scanned files are never executed."""
from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Any
import yaml

SUPPORTED = {".yaml", ".yml", ".json", ".toml", ".py", ".md"}
MAX_FILE_BYTES = 1_000_000
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".aisg"}
SHELL_RE = re.compile(r"(?:shell|terminal|bash|powershell|command[_ -]?exec|run[_ -]?command)", re.I)
BROAD_RE = re.compile(r"(?:\*|all|unrestricted|full[_ -]?access|allow[_ -]?all)", re.I)
MCP_KEY_RE = re.compile(r"mcpServers|mcp_servers|mcp-servers", re.I)

def _finding(rule_id: str, severity: str, confidence: str, path: Path, message: str, recommendation: str, line: int = 1) -> dict[str, Any]:
    return {"rule_id": rule_id, "severity": severity, "confidence": confidence, "path": path.as_posix(), "line": line, "message": message, "recommendation": recommendation, "policy_action": "warn"}

def _walk(value: Any, path: str = "$"):
    if isinstance(value, dict):
        for key, child in value.items():
            yield str(key), child, path
            yield from _walk(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _walk(child, f"{path}[{index}]")

def _parse_config(path: Path, text: str) -> Any:
    if path.suffix.lower() == ".json":
        return json.loads(text)
    if path.suffix.lower() in {".yaml", ".yml"}:
        return yaml.safe_load(text)
    return None

def scan_file(path: Path, root: Path) -> list[dict[str, Any]]:
    findings = []
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return findings
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return findings
    relative = path.relative_to(root)
    try:
        data = _parse_config(path, text)
    except (ValueError, yaml.YAMLError):
        data = None
    if data is not None:
        for key, value, parent in _walk(data):
            if SHELL_RE.search(key):
                details = json.dumps(value, ensure_ascii=False, default=str)[:200]
                if BROAD_RE.search(details) or value is True or value == "*":
                    findings.append(_finding("AISG-TOOL-UNSCOPED-SHELL", "high", "medium", relative, f"Shell-like tool appears broadly enabled at {parent}.{key}.", "Restrict the tool to explicit commands, paths, and least-privilege permissions."))
            if MCP_KEY_RE.search(key) and isinstance(value, dict):
                for server, config in value.items():
                    rendered = json.dumps(config, ensure_ascii=False, default=str)
                    if re.search(r"\b(?:latest|main|master|develop|nightly)\b", rendered, re.I):
                        findings.append(_finding("AISG-MCP-UNPINNED", "medium", "medium", relative, f"MCP server '{server}' appears to use a mutable tag or branch.", "Pin the server package or container to an immutable version or digest."))
    for number, line in enumerate(text.splitlines(), start=1):
        if SHELL_RE.search(line) and BROAD_RE.search(line):
            findings.append(_finding("AISG-TOOL-UNSCOPED-SHELL", "high", "low", relative, "Possible broadly enabled shell or terminal capability (text heuristic).", "Review this declaration and restrict commands and filesystem/network access.", number))
        if MCP_KEY_RE.search(line) and re.search(r":\s*(?:latest|main|master|develop|nightly)\b", line, re.I):
            findings.append(_finding("AISG-MCP-UNPINNED", "medium", "low", relative, "Possible MCP server reference to a mutable tag or branch.", "Pin the server package or container to an immutable version or digest.", number))
    unique = {}
    for item in findings:
        unique[(item["rule_id"], item["line"], item["message"])] = item
    return list(unique.values())

def scan_path(target: str | Path) -> list[dict[str, Any]]:
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {root}")
    if root.is_file():
        candidates, base = [root], root.parent
    else:
        base = root
        candidates = [p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in SUPPORTED and not any(part in SKIP_DIRS for part in p.parts)]
    results = []
    for candidate in candidates:
        if candidate.suffix.lower() in SUPPORTED:
            results.extend(scan_file(candidate, base))
    return sorted(results, key=lambda item: (item["path"], item["line"], item["rule_id"]))
