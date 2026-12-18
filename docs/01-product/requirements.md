# Product Requirements

**Status:** Proposed | **Version:** 0.1

## Functional requirements

| ID | Requirement | Priority |
|---|---|---:|
| FR-001 | Discover supported AI configuration files | P0 |
| FR-002 | Parse configuration safely and validate structure | P0 |
| FR-003 | Detect risky tool capabilities against policy | P0 |
| FR-004 | Detect likely secrets in supported text files | P0 |
| FR-005 | Detect selected unsafe LLM-output execution patterns | P0 |
| FR-006 | Load and validate versioned YAML policy | P0 |
| FR-007 | Normalize scanner output into a common finding model | P0 |
| FR-008 | Generate JSON reports | P0 |
| FR-009 | Generate SARIF 2.1.0 reports | P0 |
| FR-010 | Apply policy thresholds and return stable exit codes | P0 |
| FR-011 | Run controlled adversarial cases against an explicit target | P1 |
| FR-012 | Inspect dependency and model metadata | P1 |
| FR-013 | Integrate with GitHub Actions | P1 |
| FR-014 | Provide local Git hook integration | P1 |
| FR-015 | Add RAG- and MCP-specific rules | P2 |

## Non-functional requirements

| ID | Requirement |
|---|---|
| NFR-001 | Target Python 3.12+ initially; validate platforms in CI |
| NFR-002 | Static scanning works without network access |
| NFR-003 | No source-code upload to an AISG service by default |
| NFR-004 | Scanners are modular and independently testable |
| NFR-005 | Static rules are deterministic for the same input and policy |
| NFR-006 | Findings explain evidence, confidence where available, and remediation |
| NFR-007 | Untrusted inputs are parsed safely and bounded by resource limits |
| NFR-008 | Secrets are not echoed into logs or reports |
| NFR-009 | CLI exit codes are documented and stable |
| NFR-010 | Reports are machine-readable and versioned |

## Proposed exit-code contract
- 0: scan completed and policy passed.
- 1: scan completed and policy failed.
- 2: invalid arguments or policy/configuration error.
- 3: operational error prevented completion.

This contract may be refined before first release, but changes must be documented and tested.

## MVP acceptance criteria
1. Vulnerable fixtures produce expected findings; safe fixtures do not.
2. Malformed or hostile config does not execute code.
3. Policy thresholds determine gate outcome.
4. JSON and SARIF preserve rule identifiers and locations when available.
5. Reports do not reveal secret values.
6. GitHub Actions can run the CLI and upload SARIF with least-privilege permissions.
7. Documentation states unsupported formats and detection limits.

## Learning note
Functional requirements describe what the product does. Non-functional requirements describe qualities and constraints, such as security, portability, and performance.