"""Last-line redaction for values copied into user-facing reports.

Detection rules should avoid retaining matched credentials. This module provides
an additional output boundary for accidental secret-shaped strings in report data.
It is deliberately conservative and does not claim to discover every secret.
"""
from __future__ import annotations

import re
from typing import Any

_ASSIGNMENT_SECRET = re.compile(
    r"""(?i)(\b[A-Z0-9_]*(?:API_KEY|ACCESS_TOKEN|AUTH_TOKEN|SECRET_KEY|CLIENT_SECRET|PASSWORD)[A-Z0-9_]*\b["']?\s*[:=]\s*["']?)([^\s"',;]{8,})"""
)
_PROVIDER_TOKENS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
)
_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?"
    r"(?:-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
_PRIVATE_KEY_HEADER = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
)


def redact_text(value: str) -> str:
    """Redact common credential assignments, provider tokens and private keys."""
    value = _PRIVATE_KEY_BLOCK.sub("[REDACTED PRIVATE KEY]", value)
    value = _PRIVATE_KEY_HEADER.sub("[REDACTED PRIVATE KEY]", value)
    value = _ASSIGNMENT_SECRET.sub(r"\1[REDACTED]", value)
    for pattern in _PROVIDER_TOKENS:
        value = pattern.sub("[REDACTED TOKEN]", value)
    return value


def redact_data(value: Any) -> Any:
    """Return a recursively redacted copy of report data without mutating inputs."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {
            redact_text(key) if isinstance(key, str) else key: redact_data(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_data(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_data(item) for item in value)
    return value
