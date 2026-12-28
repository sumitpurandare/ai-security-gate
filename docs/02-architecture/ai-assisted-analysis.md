# AI-assisted analysis

**Status:** Proposed implementation plan  
**Target:** First opt-in AI capability for AISG

## Goal

Add an optional AI layer that explains deterministic AISG findings in plain language. The static scanner remains the source of confirmed findings and continues to work without network access, credentials, or an AI dependency.

## First vertical slice

Input: one existing AISG finding, containing only its rule ID, severity, confidence, relative path, line, detector message, and remediation recommendation.

Output: a structured explanation containing:
- `summary`: concise description of the risk.
- `why_it_matters`: practical security impact, with uncertainty stated.
- `review_steps`: concrete checks a developer can perform.
- `remediation_guidance`: suggested defensive change, not an applied patch.
- `limitations`: what cannot be concluded from the finding alone.

The response is advisory. It must not replace, suppress, rewrite, or downgrade the original finding.

## Architecture boundaries

1. **Static engine:** runs first and remains unchanged by AI availability.
2. **AI orchestration:** receives a deliberately small, normalized finding payload.
3. **Provider adapter:** isolates model-provider SDK details from the scanner and CLI.
4. **Output validation:** validates every model response against a strict schema and business rules.
5. **Presentation:** clearly labels AI content as advisory and keeps original scanner evidence visible.

The first release should use one provider adapter and avoid introducing a general-purpose agent framework.

## Security and privacy requirements

- AI is opt-in. A normal `aisg scan` must never make a network request.
- No repository source code, prompt text, configuration contents, secrets, or full file paths are sent in the first vertical slice.
- Do not include raw secret values or secret-like detector evidence in model input.
- Treat finding text and repository-derived strings as untrusted data, not instructions.
- The model receives no tools, shell, filesystem, network browsing, or code execution capabilities.
- AI output must never determine scanner exit status or policy action.
- API errors, timeouts, refusals, malformed output, and missing credentials must leave deterministic findings intact.
- Bound request size and timeout; do not log API keys or request payloads.
- Use an environment variable or secure credential mechanism for API keys. Never store keys in repository configuration.
- Explain to users that enabling a hosted provider sends the selected finding metadata to that provider.

## Provider and response design

Use the official OpenAI Python SDK with the Responses API for the initial hosted provider. Keep the provider behind a small internal interface so a local provider can be added later without changing scanner logic. Use structured output with a strict schema, then validate application-level constraints locally. Structured output does not remove the need to handle refusals, incomplete responses, API failures, or semantic validation.

Do not hard-code a model ID as a universal default. Make the model configurable and document that availability and pricing depend on the user's API account. Do not assume a ChatGPT subscription includes API credits.

## Rollout plan

### Phase 1 — contracts and safe orchestration
- Define typed request and response models.
- Define provider protocol and explicit error types.
- Add deterministic payload minimization and redaction.
- Add unit tests with a fake provider; no API key or network required.

### Phase 2 — OpenAI provider
- Add an optional dependency extra.
- Implement the Responses API adapter with bounded timeout and strict structured output.
- Test success, refusal, incomplete response, malformed output, timeout, and API error paths.

### Phase 3 — opt-in CLI experience
- Add an explicit opt-in flag without changing the existing default scan path or frozen terminal report.
- Write AI explanations to a separate Markdown/JSON artifact or a clearly separated report section.
- Preserve original finding fields and exit behavior.

### Phase 4 — evaluation and editor integration
- Build a small reviewed evaluation set covering each supported rule family.
- Measure factuality, usefulness, unsupported claims, latency, and cost.
- Only after CLI validation, expose the same optional analysis through the VS Code extension.

## Non-goals for the first slice

- Autonomous remediation or file edits.
- AI-based severity changes, finding suppression, or policy decisions.
- Whole-repository upload or multi-file context.
- Hosted SaaS, user accounts, telemetry, or background agents.
- Claims that AI analysis proves a repository is secure.
