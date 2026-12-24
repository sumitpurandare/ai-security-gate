"""Safe, read-only static checks. Scanned files are never executed."""
from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

import yaml

from aisg.secrets import scan_secrets
from aisg.prompt_security import scan_prompt_injection
from aisg.rag_security import scan_rag_security

SUPPORTED = {".yaml", ".yml", ".json", ".toml", ".py", ".md", ".env", ".ini", ".cfg", ".conf", ".properties"}
MAX_FILE_BYTES = 1_000_000
# Intentionally vulnerable benchmark fixtures are scanned by dedicated tests,
# never as part of a repository self-scan / ordinary project scan.
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".aisg", "build", "dist", "benchmarks"}
SHELL_RE = re.compile(r"(?:shell|terminal|bash|powershell|command[_ -]?exec|run[_ -]?command)", re.I)
BROAD_RE = re.compile(r"(?:\ball\b|\bunrestricted\b|\bfull[_ -]?access\b|\ballow[_ -]?all\b|(?<!\*)\*(?!\*))", re.I)
MCP_KEY_RE = re.compile(r"mcpServers|mcp_servers|mcp-servers", re.I)

# Framework support is intentionally explicit. These checks use AST only; imports
# and decorators are inspected as syntax and are never imported or executed.
_FRAMEWORK_TOOL_IMPORTS = {
    "langchain": {"langchain.tools", "langchain_core.tools"},
    "crewai": {"crewai.tools"},
    "openai_agents": {"agents"},
}
_EXECUTABLE_CALLS = {"run", "Popen", "call", "check_call", "check_output", "system"}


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


def _dotted_name(node: ast.AST) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _framework_tool_findings(path: Path, text: str) -> list[dict[str, Any]]:
    """Find powerful execution primitives inside explicitly imported agent tools."""
    try:
        tree = ast.parse(text, filename=path.as_posix())
    except (SyntaxError, ValueError, TypeError):
        return []

    decorator_aliases: dict[str, str] = {}
    module_aliases: dict[str, str] = {}
    direct_exec_aliases: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                module_aliases[item.asname or item.name.split(".")[0]] = item.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for framework, modules in _FRAMEWORK_TOOL_IMPORTS.items():
                if node.module in modules:
                    for item in node.names:
                        if item.name in {"tool", "function_tool"}:
                            decorator_aliases[item.asname or item.name] = framework
            if node.module == "subprocess":
                direct_exec_aliases.update(
                    item.asname or item.name for item in node.names
                    if item.name in _EXECUTABLE_CALLS
                )

    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        framework = None
        for decorator in node.decorator_list:
            target = decorator.func if isinstance(decorator, ast.Call) else decorator
            if isinstance(target, ast.Name) and target.id in decorator_aliases:
                framework = decorator_aliases[target.id]
                break
        if framework is None:
            continue

        for call in (child for child in ast.walk(node) if isinstance(child, ast.Call)):
            name = _dotted_name(call.func)
            dangerous = False
            if isinstance(call.func, ast.Name):
                dangerous = call.func.id in {"eval", "exec"} or call.func.id in direct_exec_aliases
            elif name:
                module, _, member = name.partition(".")
                imported_module = module_aliases.get(module, module)
                dangerous = (
                    (imported_module == "os" and member == "system")
                    or (imported_module == "subprocess" and member.split(".")[0] in _EXECUTABLE_CALLS)
                )
            if dangerous:
                findings.append(_finding(
                    "AISG-FRAMEWORK-TOOL-DANGEROUS-EXEC",
                    "high",
                    "medium",
                    path,
                    f"{framework} tool '{node.name}' calls a process or dynamic-code execution primitive.",
                    "Avoid exposing unrestricted execution to an agent; use a narrow allowlisted operation, validated arguments, and an isolated execution boundary.",
                    getattr(call, "lineno", node.lineno),
                ))
    return findings



def _python_dangerous_exec_findings(path: Path, text: str) -> list[dict[str, Any]]:
    """Flag high-risk Python execution primitives regardless of framework decorators."""
    try:
        tree = ast.parse(text, filename=path.as_posix())
    except (SyntaxError, ValueError, TypeError):
        return []

    module_aliases: dict[str, str] = {}
    direct_aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                module_aliases[item.asname or item.name.split(".")[0]] = item.name
        elif isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            for item in node.names:
                direct_aliases[item.asname or item.name] = item.name

    findings = []
    for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
        name = _dotted_name(call.func)
        dangerous_name = None
        if isinstance(call.func, ast.Name):
            if call.func.id in {"eval", "exec"}:
                dangerous_name = call.func.id
            elif call.func.id in direct_aliases and direct_aliases[call.func.id] in _EXECUTABLE_CALLS:
                dangerous_name = f"subprocess.{direct_aliases[call.func.id]}"
        elif name:
            module, _, member = name.partition(".")
            imported_module = module_aliases.get(module, module)
            if imported_module == "os" and member in {"system", "popen"}:
                dangerous_name = f"os.{member}"
            elif imported_module == "subprocess" and member.split(".")[0] in _EXECUTABLE_CALLS:
                shell_enabled = any(
                    keyword.arg == "shell"
                    and isinstance(keyword.value, ast.Constant)
                    and keyword.value.value is True
                    for keyword in call.keywords
                )
                if shell_enabled:
                    dangerous_name = f"subprocess.{member.split('.')[0]}(shell=True)"
        if dangerous_name:
            findings.append(_finding(
                "AISG-PYTHON-DANGEROUS-EXEC",
                "high",
                "high",
                path,
                f"Python code calls high-risk execution primitive {dangerous_name}.",
                "Avoid executing untrusted or user-controlled input. Replace shell execution with a narrow allowlisted operation, pass validated argument arrays, and isolate any required process.",
                getattr(call, "lineno", 1),
            ))
    return findings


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
    if path.suffix.lower() == ".py":
        findings.extend(_framework_tool_findings(relative, text))
        findings.extend(_python_dangerous_exec_findings(relative, text))
        findings.extend(scan_rag_security(relative, text))
    findings.extend(scan_secrets(relative, text))
    findings.extend(scan_prompt_injection(relative, text))
    unique = {}
    for item in findings:
        unique[(item["rule_id"], item["line"], item["message"])] = item
    return list(unique.values())


def _is_supported(path: Path) -> bool:
    return path.suffix.lower() in SUPPORTED or path.name == ".env" or path.name.startswith(".env.")


def scan_path(target: str | Path) -> list[dict[str, Any]]:
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {root}")
    if root.is_file():
        candidates, base = [root], root.parent
    else:
        base = root
        candidates = [
            p for p in root.rglob("*")
            if p.is_file()
            and _is_supported(p)
            and not any(part in SKIP_DIRS for part in p.parts)
            and not (
                root == Path(__file__).resolve().parents[2]
                and p.relative_to(root).parts[0] == "benchmarks"
            )
        ]
    results = []
    for candidate in candidates:
        if _is_supported(candidate):
            results.extend(scan_file(candidate, base))
    return sorted(results, key=lambda item: (item["path"], item["line"], item["rule_id"]))
