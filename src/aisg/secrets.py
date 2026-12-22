"""Conservative secret heuristics; matched values are never included in findings."""
import re
from pathlib import Path

ASSIGNMENT = re.compile(
    r"""(?i)\b(?P<name>[A-Z0-9_]*(?:API_KEY|ACCESS_TOKEN|AUTH_TOKEN|SECRET_KEY|CLIENT_SECRET|PASSWORD)[A-Z0-9_]*)\b\s*[:=]\s*["']?(?P<value>[^\s"',;}]{8,})"""
)
TOKENS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
)
PLACEHOLDERS = {
    "changeme", "change_me", "your_api_key", "your_api_key_here",
    "your_token", "your_secret", "example", "placeholder", "redacted",
    "xxxxxxxx", "12345678", "replace_me", "none", "null", "todo",
}
ENV_REFERENCE = re.compile(
    r"^(?:\$[A-Z_][A-Z0-9_]*|\$\{[^}]+\}|"
    r"os\.getenv\(.*\)|os\.environ(?:\.get)?\(.*\)|"
    r"environ\.get\(.*\)|getenv\(.*\)|process\.env\.[A-Z0-9_]+)$",
    re.IGNORECASE,
)
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")


def _is_placeholder(value: str) -> bool:
    normalized = value.strip().strip("\\\"'").lower()
    return (
        normalized in PLACEHOLDERS
        or normalized.startswith(("your_", "example_", "{{", "<"))
        or bool(ENV_REFERENCE.fullmatch(normalized))
    )


def scan_secrets(path: Path, text: str) -> list[dict]:
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith(("#", "//", ";")):
            continue

        match = ASSIGNMENT.search(line)
        if match:
            value = match.group("value").rstrip(",;")
            if not _is_placeholder(value):
                findings.append(_finding(
                    path, number,
                    f"Potential hardcoded credential assigned to {match.group('name')}; value redacted.",
                    "high", "medium",
                ))
                continue

        if PRIVATE_KEY.search(line):
            findings.append(_finding(
                path, number, "Private-key material detected; contents redacted.",
                "critical", "high",
            ))
            continue
        if any(pattern.search(line) for pattern in TOKENS):
            findings.append(_finding(
                path, number, "Potential provider credential detected; value redacted.",
                "high", "medium",
            ))
    return findings


def _finding(path: Path, line: int, message: str, severity: str, confidence: str) -> dict:
    return {
        "rule_id": "AISG-SECRET-001",
        "severity": severity,
        "confidence": confidence,
        "path": path.as_posix(),
        "line": line,
        "message": message,
        "recommendation": "Move credentials to a secret manager or protected environment variable; rotate exposed credentials and remove them from repository history where appropriate.",
        "policy_action": "warn",
    }
