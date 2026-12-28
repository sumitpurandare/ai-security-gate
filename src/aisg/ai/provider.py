"""Provider interface and safe error contract for AI explanations."""

from typing import Any, Protocol

from aisg.ai.contracts import FindingExplanation


class ProviderError(RuntimeError):
    """A provider failed; deterministic scanner results remain authoritative."""


class ExplanationProvider(Protocol):
    def explain(self, finding: dict[str, Any]) -> FindingExplanation:
        """Explain one normalized finding without taking actions."""
