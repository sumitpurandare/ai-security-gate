"""Minimize scanner findings before any optional external AI request."""

from typing import Any

_MAX_FIELD_CHARS = 500


def _safe_text(value: Any) -> str:
    """Bound strings and remove control characters before prompt construction."""
    text = str(value or "")
    text = "".join(char for char in text if char in "\\n\\t" or ord(char) >= 32)
    return text[:_MAX_FIELD_CHARS]


def build_finding_payload(finding: dict[str, Any]) -> dict[str, Any]:
    """Return an allowlisted metadata-only payload; never include source contents."""
    required = ("rule_id", "severity", "confidence", "path", "line", "message", "recommendation")
    missing = [key for key in required if key not in finding]
    if missing:
        raise ValueError(f"finding is missing required fields: {', '.join(missing)}")

    # Keep only the fields needed to explain the detector's existing result.
    # In particular, do not serialize arbitrary finding keys or raw source snippets.
    return {
        "rule_id": _safe_text(finding["rule_id"]),
        "severity": _safe_text(finding["severity"]),
        "confidence": _safe_text(finding["confidence"]),
        "path": _safe_text(finding["path"]),
        "line": int(finding["line"]),
        "message": _safe_text(finding["message"]),
        "recommendation": _safe_text(finding["recommendation"]),
    }
