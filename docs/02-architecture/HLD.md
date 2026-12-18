# High-Level Design (HLD)

**Status:** Proposed | **Version:** 0.1

## Architecture goals
- Local-first repository analysis.
- Pluggable scanners and test providers.
- One normalized finding contract.
- Policy-driven gate decisions.
- Separation of analysis and reporting.
- Safe handling of untrusted input.

## Context and component diagram

~~~mermaid
flowchart LR
    Dev[Developer] --> Repo[AI Agent Repository]
    Repo --> CLI[AISG CLI]
    CLI --> Engine[Scan Orchestrator]
    Engine --> Static[Static Scanners]
    Engine --> Policy[Policy Engine]
    Engine --> Dynamic[Opt-in Test Runner]
    Static --> Findings[Finding Aggregator]
    Dynamic --> Findings
    Policy --> Gate[Gate Evaluator]
    Findings --> Gate
    Gate --> Reports[JSON / SARIF]
    Reports --> CI[GitHub Actions / Code Scanning]
~~~

## Major components

| Component | Responsibility | Trust consideration |
|---|---|---|
| CLI | Parse commands and options | Validate paths and arguments |
| Config loader | Load AISG config and policy | Safe parser; strict schema |
| Orchestrator | Coordinate scanners | Isolate failures; resource limits |
| Config scanner | Inspect supported agent configs | Treat config as data |
| Secret scanner | Find likely credentials | Redact matched values |
| Code scanner | Inspect selected AST patterns | Never import or execute target code |
| Supply-chain scanner | Inspect manifests and metadata | Do not load artifacts |
| Attack runner | Send cases to explicit test target | Opt-in, timeouts, bounded requests |
| Finding aggregator | Normalize and deduplicate | Preserve safe evidence |
| Policy engine | Evaluate organizational rules | Invalid policy must fail |
| Gate evaluator | Determine process result | Stable exit-code contract |
| Reporters | Terminal, JSON, SARIF | Escape and redact untrusted strings |

## Execution flow
1. User invokes a CLI command.
2. CLI validates options and resolves target path.
3. Configuration and policy are loaded and validated.
4. Orchestrator selects supported scanners.
5. Scanners inspect repository files without executing them.
6. Optional dynamic tests run only when explicitly configured.
7. Results are normalized into findings.
8. Policy evaluates findings and configuration controls.
9. Gate evaluator determines pass/fail.
10. Reporters write results to configured destinations.

## Deployment model
The initial deployment is a Python package installed in a developer environment or CI runner. Static scanning requires no server. Dynamic testing may call a user-provided local or remote endpoint; this is an explicit network operation.

## Quality attributes
Security, portability, extensibility, bounded performance, usability, and interoperability (JSON/SARIF).

## Out of scope
Centralized dashboard, multi-tenant service, hosted model execution, runtime enforcement, and automatic remediation.