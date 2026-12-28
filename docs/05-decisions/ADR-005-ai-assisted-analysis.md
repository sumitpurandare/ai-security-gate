# ADR-005: Optional AI-assisted finding explanations

- **Status:** Accepted for implementation
- **Date:** 2026-12-28

## Context

AISG is a local-first, read-only static scanner. Its current findings are produced by deterministic checks and are intentionally independent of external services. AI can make findings easier to understand, but it also introduces privacy, prompt-injection, reliability, cost, and false-assurance risks.

## Decision

Introduce AI as an optional advisory layer after deterministic scanning.

The first capability will explain one normalized scanner finding at a time. The model will not receive repository source files or raw configuration contents in this first iteration. The original finding remains authoritative and immutable from the AI layer's perspective.

The initial hosted provider will use the official OpenAI Python SDK and Responses API behind a narrow provider interface. The integration will use structured output and local validation. Provider/model configuration will be explicit; no assumed universal model ID will be embedded.

## Required invariants

1. Default scans are offline-capable and make no AI/network request.
2. AI cannot create, remove, suppress, reprioritize, or change the policy action of scanner findings.
3. AI cannot execute commands, access files, call tools, or apply fixes.
4. Provider failure never converts a scanner finding into a clean result.
5. Only minimized, redacted finding metadata is sent to a hosted provider.
6. AI output is labeled advisory and is validated before display.
7. The user explicitly opts in before any data is sent to an external provider.

## Consequences

- The deterministic scanner remains the core security control.
- AI can improve explanation quality without becoming a policy authority.
- The first implementation has a narrow scope and is testable with a fake provider.
- Hosted AI requires a separately configured API key and may incur usage charges.
- Local model support can be added later through the same provider interface.
- A future change that sends source snippets requires a separate privacy/security review and explicit consent design.
