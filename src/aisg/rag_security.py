"""Static security checks for common RAG implementation hazards.

These checks inspect Python syntax only. They never import or execute scanned code.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

_DESERIALIZATION_MODULES = {"pickle", "dill", "cloudpickle", "joblib"}
_DESERIALIZATION_CALLS = {"load", "loads"}
_RETRIEVAL_METHODS = {
    "similarity_search",
    "similarity_search_with_score",
    "max_marginal_relevance_search",
    "as_retriever",
    "query",
}
_IDENTITY_NAMES = {"tenant_id", "user_id", "owner_id", "org_id", "organization_id"}
_RAG_IMPORT_MARKERS = ("chromadb", "langchain", "llama_index", "llamaindex")


def _dotted_name(node: ast.AST) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _finding(rule_id: str, severity: str, confidence: str, path: Path,
             line: int, message: str, recommendation: str) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "confidence": confidence,
        "path": path.as_posix(),
        "line": line,
        "message": message,
        "recommendation": recommendation,
        "policy_action": "warn",
    }


def _has_true_keyword(call: ast.Call, name: str) -> bool:
    return any(
        keyword.arg == name
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is True
        for keyword in call.keywords
    )


def _has_filter_keyword(call: ast.Call) -> bool:
    for keyword in call.keywords:
        if keyword.arg in {"filter", "where"}:
            return True
        if keyword.arg == "search_kwargs" and isinstance(keyword.value, ast.Dict):
            for key in keyword.value.keys:
                if isinstance(key, ast.Constant) and key.value in {"filter", "where"}:
                    return True
    return False


def _unsafe_deserialization(path: Path, tree: ast.AST) -> list[dict[str, Any]]:
    module_aliases: dict[str, str] = {}
    direct_aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                module_aliases[item.asname or item.name.split(".")[0]] = item.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            module = node.module.split(".")[0]
            if module in _DESERIALIZATION_MODULES:
                for item in node.names:
                    if item.name in _DESERIALIZATION_CALLS:
                        direct_aliases[item.asname or item.name] = module

    findings = []
    for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
        name = _dotted_name(call.func)
        dangerous = None
        if isinstance(call.func, ast.Name) and call.func.id in direct_aliases:
            dangerous = direct_aliases[call.func.id]
        elif name:
            module, _, member = name.partition(".")
            imported = module_aliases.get(module, module)
            if imported.split(".")[0] in _DESERIALIZATION_MODULES and member.split(".")[0] in _DESERIALIZATION_CALLS:
                dangerous = imported.split(".")[0]
            if member == "load_local" and _has_true_keyword(call, "allow_dangerous_deserialization"):
                dangerous = "FAISS.load_local with dangerous deserialization enabled"
        if dangerous:
            findings.append(_finding(
                "AISG-RAG-UNSAFE-DESERIALIZATION",
                "high",
                "high",
                path,
                getattr(call, "lineno", 1),
                f"Potentially unsafe deserialization call detected: {dangerous}.",
                "Do not deserialize untrusted vector-store or document artifacts. Prefer non-executable formats, verify artifact provenance and integrity, and only enable dangerous deserialization for trusted artifacts in an isolated environment.",
            ))
    return findings


def _unscoped_retrieval(path: Path, tree: ast.AST, text: str) -> list[dict[str, Any]]:
    lowered = text.lower()
    if not any(marker in lowered for marker in _RAG_IMPORT_MARKERS) and not any(
        marker in lowered for marker in ("vectorstore", "vector_store", "vector store")
    ):
        return []

    findings = []
    for function in (node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))):
        arguments = {
            arg.arg for arg in (
                function.args.posonlyargs + function.args.args + function.args.kwonlyargs
            )
        }
        if not arguments.intersection(_IDENTITY_NAMES):
            continue
        for call in (node for node in ast.walk(function) if isinstance(node, ast.Call)):
            if not isinstance(call.func, ast.Attribute) or call.func.attr not in _RETRIEVAL_METHODS:
                continue
            if _has_filter_keyword(call):
                continue
            findings.append(_finding(
                "AISG-RAG-UNSCOPED-RETRIEVAL",
                "medium",
                "low",
                path,
                getattr(call, "lineno", function.lineno),
                f"RAG retrieval call '{call.func.attr}' appears inside a function with tenant/user identity but has no explicit filter or where constraint.",
                "Apply an authorization-derived tenant/user filter to every vector-store retrieval, and enforce access control server-side. Verify isolation with cross-tenant tests; this heuristic cannot prove whether filtering occurs in a wrapper.",
            ))
    return findings




_CONTEXT_NAMES = {"context", "docs", "documents", "retrieved_docs", "retrieved_documents", "chunks"}
_MODEL_LOAD_METHODS = {"from_pretrained", "from_config"}


def _context_names(node: ast.AST) -> set[str]:
    found = {
        child.id.lower()
        for child in ast.walk(node)
        if isinstance(child, ast.Name) and child.id.lower() in _CONTEXT_NAMES
    }
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            found.update(
                name.lower()
                for name in re.findall(r"\\{\\s*([A-Za-z_][A-Za-z0-9_]*)\\s*\\}", child.value)
                if name.lower() in _CONTEXT_NAMES
            )
    return found


def _untrusted_system_context(path: Path, tree: ast.AST) -> list[dict[str, Any]]:
    findings = []
    for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
        name = _dotted_name(call.func) or ""
        if name.endswith("SystemMessage") or name.endswith("SystemMessagePromptTemplate.from_template"):
            candidates = [keyword.value for keyword in call.keywords if keyword.arg in {"content", "template"}]
            if not candidates and call.args:
                candidates = [call.args[0]]
            for candidate in candidates:
                names = _context_names(candidate)
                if names:
                    findings.append(_finding(
                        "AISG-RAG-UNTRUSTED-SYSTEM-CONTEXT",
                        "high",
                        "medium",
                        path,
                        getattr(call, "lineno", 1),
                        "Retrieved document/context data appears to be inserted directly into a system-level message.",
                        "Keep retrieved content in a clearly delimited untrusted-data section or a lower-trust message. Do not let retrieved text override system/developer instructions, and test with adversarial documents.",
                    ))
                    break
        if name.endswith("ChatPromptTemplate.from_messages") and call.args:
            for item in ast.walk(call.args[0]):
                if not isinstance(item, (ast.Tuple, ast.List)) or len(item.elts) < 2:
                    continue
                role, template = item.elts[0], item.elts[1]
                if not (isinstance(role, ast.Constant) and str(role.value).lower() in {"system", "developer"}):
                    continue
                if _context_names(template):
                    findings.append(_finding(
                        "AISG-RAG-UNTRUSTED-SYSTEM-CONTEXT",
                        "high",
                        "medium",
                        path,
                        getattr(item, "lineno", getattr(call, "lineno", 1)),
                        "Retrieved document/context data appears in a system/developer prompt template.",
                        "Keep retrieved content in a clearly delimited untrusted-data section or a lower-trust message. Do not let retrieved text override system/developer instructions, and test with adversarial documents.",
                    ))
                    break
    return findings


def _remote_code_loading(path: Path, tree: ast.AST) -> list[dict[str, Any]]:
    findings = []
    for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
        name = _dotted_name(call.func) or ""
        if not any(name.endswith("." + method) for method in _MODEL_LOAD_METHODS):
            continue
        if _has_true_keyword(call, "trust_remote_code"):
            findings.append(_finding(
                "AISG-RAG-REMOTE-CODE-EXECUTION",
                "high",
                "high",
                path,
                getattr(call, "lineno", 1),
                "Model or tokenizer loading enables trust_remote_code=True, which may execute repository-provided code.",
                "Keep trust_remote_code disabled unless the model repository has been reviewed and pinned to a trusted immutable revision. Run any required custom code in an isolated environment.",
            ))
    return findings
\n\ndef scan_rag_security(path: Path, text: str) -> list[dict[str, Any]]:
    """Return conservative RAG security findings using AST-only inspection."""
    try:
        tree = ast.parse(text, filename=path.as_posix())
    except (SyntaxError, ValueError, TypeError):
        return []
    return (\n        _unsafe_deserialization(path, tree)\n        + _unscoped_retrieval(path, tree, text)\n        + _untrusted_system_context(path, tree)\n        + _remote_code_loading(path, tree)\n    )
