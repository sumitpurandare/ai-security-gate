"""Safe, read-only static checks. Scanned files are never executed."""
from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 compatibility
    import tomli as tomllib

import yaml

from aisg.secrets import scan_secrets
from aisg.prompt_security import scan_prompt_injection

SUPPORTED = {".yaml", ".yml", ".json", ".toml", ".py", ".md", ".env", ".ini", ".cfg", ".conf", ".properties"}
MAX_FILE_BYTES = 1_000_000
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".aisg"}
SHELL_RE = re.compile(r"(?:shell|terminal|bash|powershell|command[_ -]?exec|run[_ -]?command)", re.I)
BROAD_RE = re.compile(r"(?:\*|(?<!\w)all(?!\w)|(?<!\w)unrestricted(?!\w)|(?<!\w)full[_ -]?access(?!\w)|(?<!\w)allow[_ -]?all(?!\w))", re.I)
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


def _has_mutable_mcp_reference(value: Any) -> bool:
    """Inspect version-like MCP fields rather than arbitrary descriptive text."""
    mutable = {"latest", "main", "master", "develop", "nightly"}
    version_fields = {"image", "tag", "version", "ref", "branch", "revision", "commit", "package", "container"}
    if isinstance(value, dict):
        for key, child in value.items():
            if str(key).lower() in version_fields and isinstance(child, str):
                candidate = child.strip().lower()
                if candidate in mutable or re.search(r"[:/@](?:latest|main|master|develop|nightly)$", candidate):
                    return True
            if _has_mutable_mcp_reference(child):
                return True
    elif isinstance(value, list):
        return any(_has_mutable_mcp_reference(item) for item in value)
    return False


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
    if path.suffix.lower() == ".toml":
        return tomllib.loads(text)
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


def _diagnostic(code: str, severity: str, path: Path, message: str) -> dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "path": path.as_posix(),
        "message": message,
    }


@dataclass
class ScanResult:
    findings: list[dict[str, Any]] = field(default_factory=list)
    diagnostics: list[dict[str, Any]] = field(default_factory=list)
    scanned_files: int = 0
    unsupported_files: int = 0
    skipped_files: int = 0

    @property
    def error_count(self) -> int:
        return sum(item.get("severity") == "error" for item in self.diagnostics)

    def to_dict(self) -> dict[str, Any]:
        return {
            "findings": self.findings,
            "diagnostics": self.diagnostics,
            "summary": {
                "scanned_files": self.scanned_files,
                "unsupported_files": self.unsupported_files,
                "skipped_files": self.skipped_files,
                "error_count": self.error_count,
            },
        }


def _python_sql_injection_findings(path: Path, text: str) -> list[dict[str, Any]]:
    """Detect direct dynamic SQL construction passed to common execute APIs.

    This is a conservative syntax heuristic, not taint analysis. It does not
    prove attacker control and may miss query construction through helpers.
    """
    try:
        tree = ast.parse(text, filename=path.as_posix())
    except (SyntaxError, ValueError, TypeError):
        return []

    sql_words = re.compile(r"(?i)\b(?:SELECT|INSERT|UPDATE|DELETE|REPLACE)\b")
    dynamic_sql_names: set[str] = set()
    for assignment in (node for node in ast.walk(tree) if isinstance(node, (ast.Assign, ast.AnnAssign))):
        value = assignment.value
        targets = assignment.targets if isinstance(assignment, ast.Assign) else [assignment.target]
        if isinstance(value, ast.JoinedStr):
            dynamic = any(isinstance(part, ast.FormattedValue) for part in value.values)
            static = " ".join(part.value for part in value.values if isinstance(part, ast.Constant) and isinstance(part.value, str))
        elif isinstance(value, ast.BinOp) and isinstance(value.op, (ast.Add, ast.Mod)):
            dynamic = True
            static = " ".join(part.value for part in ast.walk(value) if isinstance(part, ast.Constant) and isinstance(part.value, str))
        elif isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "format":
            dynamic = True
            static = value.func.value.value if isinstance(value.func.value, ast.Constant) and isinstance(value.func.value.value, str) else ""
        else:
            dynamic, static = False, ""
        if dynamic and sql_words.search(static):
            dynamic_sql_names.update(target.id for target in targets if isinstance(target, ast.Name))

    findings = []
    for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
        name = _dotted_name(call.func)
        if not name or name.rsplit(".", 1)[-1].lower() not in {"execute", "executemany"}:
            continue
        if not call.args:
            continue
        query = call.args[0]
        dynamic = False
        static_parts: list[str] = []

        if isinstance(query, ast.Name) and query.id in dynamic_sql_names:
            dynamic = True
            static_parts = ["SELECT"]
        elif isinstance(query, ast.JoinedStr):
            dynamic = any(isinstance(value, ast.FormattedValue) for value in query.values)
            static_parts = [
                value.value for value in query.values
                if isinstance(value, ast.Constant) and isinstance(value.value, str)
            ]
        elif isinstance(query, ast.BinOp) and isinstance(query.op, (ast.Add, ast.Mod)):
            dynamic = True
            for node in ast.walk(query):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    static_parts.append(node.value)
        elif isinstance(query, ast.Call) and isinstance(query.func, ast.Attribute) and query.func.attr == "format":
            dynamic = True
            if isinstance(query.func.value, ast.Constant) and isinstance(query.func.value.value, str):
                static_parts.append(query.func.value.value)

        if dynamic and sql_words.search(" ".join(static_parts)):
            findings.append(_finding(
                "AISG-PYTHON-SQL-INJECTION",
                "high",
                "medium",
                path,
                "SQL query passed to an execute API is dynamically constructed with string interpolation or concatenation.",
                "Use parameterized queries and bind values separately. Do not build SQL by interpolating untrusted input; validate identifiers with strict allowlists where parameters cannot represent them.",
                getattr(call, "lineno", 1),
            ))
    return findings


def _scan_file_detailed(path: Path, root: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    findings: list[dict[str, Any]] = []
    diagnostics: list[dict[str, Any]] = []
    relative = path.relative_to(root)

    try:
        size = path.stat().st_size
    except OSError as exc:
        return [], [_diagnostic("AISG-FILE-STAT-ERROR", "error", relative, f"Unable to inspect file metadata: {exc.__class__.__name__}.")], False

    if size > MAX_FILE_BYTES:
        return [], [_diagnostic("AISG-FILE-TOO-LARGE", "error", relative, f"File exceeds the {MAX_FILE_BYTES}-byte scan limit and was not scanned.")], False

    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeError:
        return [], [_diagnostic("AISG-FILE-ENCODING", "error", relative, "File is not valid UTF-8 and was not scanned.")], False
    except OSError as exc:
        return [], [_diagnostic("AISG-FILE-READ-ERROR", "error", relative, f"Unable to read file: {exc.__class__.__name__}.")], False

    data = None
    if path.suffix.lower() in {".json", ".yaml", ".yml", ".toml"}:
        try:
            data = _parse_config(path, text)
        except (ValueError, yaml.YAMLError) as exc:
            diagnostics.append(_diagnostic(
                "AISG-CONFIG-PARSE-ERROR",
                "error",
                relative,
                f"Unable to parse {path.suffix.lower()} configuration: {exc.__class__.__name__}.",
            ))

    if path.suffix.lower() == ".py":
        try:
            ast.parse(text, filename=relative.as_posix())
        except (SyntaxError, ValueError, TypeError) as exc:
            diagnostics.append(_diagnostic(
                "AISG-PYTHON-PARSE-ERROR",
                "error",
                relative,
                f"Python syntax could not be analyzed: {exc.__class__.__name__}.",
            ))

    if data is not None:
        for key, value, parent in _walk(data):
            if SHELL_RE.search(key):
                details = json.dumps(value, ensure_ascii=False, default=str)[:200]
                if BROAD_RE.search(details) or value is True or value == "*":
                    findings.append(_finding("AISG-TOOL-UNSCOPED-SHELL", "high", "medium", relative, f"Shell-like tool appears broadly enabled at {parent}.{key}.", "Restrict the tool to explicit commands, paths, and least-privilege permissions."))
            if MCP_KEY_RE.search(key) and isinstance(value, dict):
                for server, config in value.items():
                    if _has_mutable_mcp_reference(config):
                        findings.append(_finding("AISG-MCP-UNPINNED", "medium", "medium", relative, f"MCP server '{server}' appears to use a mutable tag or branch.", "Pin the server package or container to an immutable version or digest."))

    # Line heuristics are limited to simple configuration formats without a
    # structured parser. Avoid scanning prose, docs and examples as live config.
    if path.suffix.lower() in {".ini", ".cfg", ".conf", ".properties"}:
        for number, line in enumerate(text.splitlines(), start=1):
            if SHELL_RE.search(line) and BROAD_RE.search(line):
                findings.append(_finding("AISG-TOOL-UNSCOPED-SHELL", "high", "low", relative, "Possible broadly enabled shell or terminal capability (text heuristic).", "Review this declaration and restrict commands and filesystem/network access.", number))
            if MCP_KEY_RE.search(line) and re.search(r":\s*(?:latest|main|master|develop|nightly)\b", line, re.I):
                findings.append(_finding("AISG-MCP-UNPINNED", "medium", "low", relative, "Possible MCP server reference to a mutable tag or branch.", "Pin the server package or container to an immutable version or digest.", number))

    if path.suffix.lower() == ".py":
        findings.extend(_framework_tool_findings(relative, text))
        findings.extend(_python_dangerous_exec_findings(relative, text))
        findings.extend(_python_sql_injection_findings(relative, text))
    findings.extend(scan_secrets(relative, text))
    findings.extend(scan_prompt_injection(relative, text))

    unique = {}
    for item in findings:
        unique[(item["rule_id"], item["line"], item["message"])] = item
    return list(unique.values()), diagnostics, True


def scan_file(path: Path, root: Path) -> list[dict[str, Any]]:
    """Backward-compatible findings-only helper."""
    findings, _, _ = _scan_file_detailed(path, root)
    return findings


def _is_supported(path: Path) -> bool:
    return path.suffix.lower() in SUPPORTED or path.name == ".env" or path.name.startswith(".env.")


def scan_path_detailed(target: str | Path) -> ScanResult:
    """Scan a target and return findings plus explicit coverage diagnostics."""
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {root}")

    result = ScanResult()
    if root.is_file():
        candidates = [root]
        base = root.parent
        if not _is_supported(root):
            result.unsupported_files = 1
            result.diagnostics.append(_diagnostic(
                "AISG-UNSUPPORTED-FILE",
                "warning",
                Path(root.name),
                "File type is not supported by the current scanner; no language-specific analysis was performed.",
            ))
            return result
    else:
        base = root
        candidates = []
        unsupported_paths = []
        for candidate in root.rglob("*"):
            if any(part in SKIP_DIRS for part in candidate.relative_to(root).parts):
                continue
            if candidate.is_symlink():
                result.skipped_files += 1
                if len(result.diagnostics) < 50:
                    result.diagnostics.append(_diagnostic(
                        "AISG-SYMLINK-SKIPPED",
                        "info",
                        candidate.relative_to(root),
                        "Symbolic link was not followed during scanning.",
                    ))
                continue
            if not candidate.is_file():
                continue
            if _is_supported(candidate):
                candidates.append(candidate)
            else:
                result.unsupported_files += 1
                if len(unsupported_paths) < 10:
                    unsupported_paths.append(candidate.relative_to(root).as_posix())
        if result.unsupported_files:
            sample = ", ".join(unsupported_paths)
            result.diagnostics.append(_diagnostic(
                "AISG-UNSUPPORTED-FILES",
                "info",
                Path("."),
                f"{result.unsupported_files} file(s) were not analyzed because their formats are unsupported. Sample: {sample or 'not available'}.",
            ))

    for candidate in candidates:
        findings, diagnostics, scanned = _scan_file_detailed(candidate, base)
        result.findings.extend(findings)
        result.diagnostics.extend(diagnostics)
        if scanned:
            result.scanned_files += 1
        else:
            result.skipped_files += 1

    result.findings.sort(key=lambda item: (item["path"], item["line"], item["rule_id"]))
    result.diagnostics.sort(key=lambda item: (item["path"], item["code"]))
    return result


def scan_path(target: str | Path) -> list[dict[str, Any]]:
    """Backward-compatible findings-only API; use scan_path_detailed for scan status."""
    return scan_path_detailed(target).findings
