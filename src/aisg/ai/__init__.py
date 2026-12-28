"""Optional AI-assisted analysis for deterministic AISG findings."""

from aisg.ai.contracts import FindingExplanation
from aisg.ai.payload import build_finding_payload
from aisg.ai.provider import ExplanationProvider, ProviderError

__all__ = [
    "ExplanationProvider",
    "FindingExplanation",
    "ProviderError",
    "build_finding_payload",
]
