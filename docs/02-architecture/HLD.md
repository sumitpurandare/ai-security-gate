# High-Level Design (HLD)

**Status:** Proposed | **Version:** 0.2

## Architecture goals

- Local-first repository analysis.
- Language-agnostic core with pluggable language and configuration analyzers.
- Automatic file/language discovery and analyzer selection.
- One normalized finding and scan-diagnostic contract.
- Policy-driven gate decisions.
- Separation of analysis and reporting.
- Safe handling of untrusted input.
- Cross-platform operation with evidence from macOS, Windows and Linux CI.

## Context and component diagram

~~~mermaid
flowchart TD
    Dev[Developer / CI] --> CLI[AISG CLI]
    Repo[Customer Repository] --> Discovery[File Discovery and Classification]
    CLI --> Discovery
    Discovery --> Orchestrator[Language-Agnostic Orchestrator]
    Orchestrator --> Registry[Analyzer Registry]
    Registry --> Py[Python Analyzer]
    Registry --> JS[JavaScript / TypeScript Analyzer]
    Registry --> JVM[Java Analyzer]
    Registry --> Go[Go Analyzer]
    Registry --> Config[JSON / YAML / TOML Analyzers]
    Registry --> Cross[Cross-Cutting Checks]
    Cross --> Secrets[Secrets]
    Cross --> Agent[AI Agent / MCP / Prompt / RAG]
    Orchestrator --> Diagnostics[Scan Diagnostics]
    Py --> Findings[Normalized Findings]
    JS --> Findings
    JVM --> Findings
    Go --> Findings
    Config --> Findings
    Secrets --> Findings
    Agent --> Findings
    Diagnostics --> Gate[Policy and Gate Evaluation]
    Findings --> Gate
    Gate --> Reports[CLI / JSON / SARIF]
    Reports --> Integrations[VS Code / GitHub Actions / Future SaaS]
~~~

The diagram shows target components, not a claim that every analyzer is implemented today.

## Major components

| Component | Responsibility | Trust consideration |
|---|---|---|
| CLI | Parse commands and options | Validate paths and arguments |
| Discovery/classifier | Find files and identify applicable analyzers | Respect ignore rules, symlinks and resource limits |
| Analyzer registry | Select compatible analyzers | Declare capabilities; do not overstate coverage |
| Orchestrator | Coordinate scanners | Isolate failures; resource limits |
| Language analyzers | Parse source and detect language-specific risks | Never import or execute target code |
| Config analyzers | Inspect supported agent/config formats | Safe parser; strict schema |
| Cross-cutting analyzers | Secrets, AI-agent, prompt and infrastructure checks | Redact sensitive evidence; document heuristic limits |
| Scan diagnostics | Track scanned, unsupported, skipped and errored files | An error must not look like a clean result |
| Finding aggregator | Normalize and deduplicate | Preserve safe evidence and stable rule IDs |
| Policy engine | Evaluate organizational rules | Invalid policy must fail |
| Gate evaluator | Determine process result | Stable exit-code contract |
| Reporters | Terminal, JSON, SARIF | Escape and redact untrusted strings |
| Integrations | VS Code, CI and future cloud control plane | Least privilege; no source upload by default |

## Analyzer contract

Each analyzer should expose a small stable contract:

- Analyzer identifier and version.
- Supported language/file formats and version constraints.
- File applicability/discovery metadata.
- Rule metadata (stable ID, title, severity, confidence, remediation).
- A deterministic analysis operation over bounded input.
- Structured findings and structured diagnostics.
- Declared limitations and known false-positive conditions.

The core engine should not need to understand parser-specific AST objects. Analyzers convert their results into the shared finding contract.

## Finding and diagnostic model

A finding should preserve at least:

- Rule ID, title, severity and confidence.
- File path and source region when available.
- Short redacted evidence and rationale.
- Remediation guidance.
- Analyzer ID/version.
- Policy outcome.

Scan diagnostics are separate from security findings and should distinguish:
- scanned successfully,
- unsupported,
- intentionally skipped,
- malformed input,
- unreadable input,
- analyzer failure,
- resource limit reached.

A scan with operational errors must not be presented as a clean scan.

## Execution flow

1. User invokes a CLI command.
2. CLI validates options and resolves target path.
3. Policy and AISG configuration are loaded and validated.
4. Discovery identifies candidate files while applying ignore and resource rules.
5. The analyzer registry selects only analyzers that declare support for each file.
6. Analyzers inspect files without importing or executing customer code.
7. Findings and diagnostics are normalized.
8. Policy evaluates findings and configuration controls.
9. Gate evaluator determines pass/fail and operational status.
10. Reporters write configured outputs and summarize coverage.

Optional dynamic tests run only when explicitly configured against an authorized target, with bounded requests and timeouts.

## Cross-platform design

The core should use portable Python APIs and avoid shell-specific assumptions. OS-specific behavior, if unavoidable, must be isolated behind a small adapter.

CI must test:
- macOS, Windows and Linux.
- Supported Python versions.
- Paths with spaces and non-ASCII characters.
- CLI invocation, scan behavior, JSON/SARIF and exit codes.
- File permission and encoding edge cases.

Do not advertise an operating system as supported until its CI job passes.

## Deployment model

The initial deployment remains a Python package installed in a developer environment or CI runner. Static scanning requires no server. The commercial direction is hybrid: local scanning remains the default, while an optional cloud control plane can manage organizations, policies, scan metadata and governance. Source code is not uploaded by default.

## Quality attributes

Security, portability, extensibility, bounded performance, usability, explainability, deterministic behavior and interoperability (JSON/SARIF).

## Out of scope for the scanner foundation

Runtime enforcement, autonomous remediation, hosted model execution and the full multi-tenant cloud control plane. These are separate product layers and must not compromise local scanner reliability.
