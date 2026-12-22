"""Static prompt-injection pattern checks; no model or project code is executed."""
from __future__ import annotations
import re
from pathlib import Path

PROMPT_CONTEXT = re.compile(
    r"(?i)(?:system[_ -]?prompt|developer[_ -]?prompt|prompt[_ -]?(?:template|text|instruction)|"
    r"agent[_ -]?instructions|system[_ -]?instructions|prompt\s*=|instructions\s*=)"
)
INJECTION_PATTERNS = (
    re.compile(r"(?i)\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b"),
    re.compile(r"(?i)\bdisregard\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b"),
    re.compile(r"(?i)\b(?:reveal|disclose|print|show)\s+(?:the\s+)?(?:hidden\s+)?(?:system|developer)\s+prompt\b"),
    re.compile(r"(?i)\bignore\s+(?:the\s+)?system\s+prompt\b"),
    re.compile(r"(?i)\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|unfiltered|different)\b"),
)

def scan_prompt_injection(path: Path, text: str) -> list[dict]:
    """Flag explicit override language only when the file has prompt context."""
    if not PROMPT_CONTEXT.search(text):
        return []
    findings = []
    for line_number, line in enumerate(text.splitlines(), 1):
        if any(pattern.search(line) for pattern in INJECTION_PATTERNS):
            findings.append({
                "rule_id": "AISG-PROMPT-INJECTION-001",
                "severity": "medium",
                "confidence": "medium",
                "path": path.as_posix(),
                "line": line_number,
                "message": "Prompt-like content contains explicit instruction-override or hidden-prompt disclosure language.",
                "recommendation": "Review whether this text is trusted instruction or untrusted content. Keep system instructions separate from user/retrieved data and do not expose secrets or privileged tools.",
                "policy_action": "warn",
            })
    return findings
