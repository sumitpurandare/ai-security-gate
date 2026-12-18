# Problem Statement

**Status:** Proposed

## Context
AI applications combine model-generated output with tools, external data, retrieval systems, and credentials. Their security posture depends on more than whether application code compiles or unit tests pass.

A change to a prompt, tool definition, model configuration, or retrieval path can alter application risk without causing a conventional build failure.

## Problems AISG intends to address

| Area | Example risk | Potential impact |
|---|---|---|
| Agent tools | Broad shell, filesystem, HTTP, or database privileges | Unauthorized actions |
| Prompt handling | Direct or indirect prompt injection | Instruction manipulation |
| Output handling | Model output reaches shell, SQL, or eval unsafely | Injection or execution |
| Sensitive data | Credentials or private data appear in prompts, logs, or outputs | Disclosure |
| Retrieval | Untrusted documents contain hostile instructions | Indirect prompt injection |
| Integrations | Unreviewed MCP servers or remote tools | Expanded trust boundary |
| Supply chain | Unpinned or untrusted dependencies and model artifacts | Tampering or compromise |
| Change management | Prompt/model/tool changes receive no security regression tests | Undetected regression |

## Why a CI/CD security gate?
A repository-integrated gate can run locally and in CI, produce repeatable findings, and enforce policy before release. It complements runtime controls; it does not replace them.

## Initial target
The MVP focuses on agent repositories with machine-readable configuration and Python code. Additional frameworks and formats require fixtures and documented coverage.

## Out of scope for MVP
- Guaranteeing resistance to all prompt injection or jailbreaks.
- Replacing application security testing or runtime monitoring.
- Proving model weights are benign.
- Automatically approving tool calls.
- Executing arbitrary agent tools during security tests.
- Providing a hosted multi-tenant SaaS service.