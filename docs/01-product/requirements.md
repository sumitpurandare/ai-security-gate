# Product Requirements

**Status:** Proposed | **Version:** 0.2

## Product direction

AISG is a language-agnostic security platform with language- and format-specific analyzers. The core scanner, policy engine, finding model and reporting pipeline must remain independent of any single programming language.

AISG should provide a plug-and-play developer experience: discover files automatically, select applicable analyzers, run supported checks and produce one unified report. It must never imply that an unsupported language was fully analyzed.

## Functional requirements

| ID | Requirement | Priority |
|---|---|---:|
| FR-001 | Discover supported AI configuration files and source files | P0 |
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
| FR-015 | Add RAG- and MCP-specific rules | P1 |
| FR-016 | Report scan diagnostics for scanned, unsupported, skipped and errored files | P0 |
| FR-017 | Parse supported configuration formats consistently, including TOML | P0 |
| FR-018 | Automatically select analyzers based on detected file/language types | P1 |
| FR-019 | Support pluggable language analyzers behind a stable analyzer contract | P1 |
| FR-020 | Publish a tested coverage matrix for every supported language, framework and rule | P0 |
| FR-021 | Provide language-aware security analysis for JavaScript/TypeScript | P1 |
| FR-022 | Add further language analyzers incrementally based on test coverage | P2 |
| FR-023 | Run scanner and CLI compatibility tests on macOS, Windows and Linux | P1 |
| FR-024 | Keep source code local by default; cloud reporting is opt-in and metadata-minimized | P0 |
| FR-025 | Detect selected directly constructed SQL queries in supported Python patterns | P1 |

## Non-functional requirements

| ID | Requirement |
|---|---|
| NFR-001 | Python 3.10+ is the current package floor; validate supported Python versions in CI |
| NFR-002 | Static scanning works without network access |
| NFR-003 | No source-code upload to an AISG service by default |
| NFR-004 | Scanners are modular and independently testable |
| NFR-005 | Static rules are deterministic for the same input and policy |
| NFR-006 | Findings explain evidence, confidence where available, and remediation |
| NFR-007 | Untrusted inputs are parsed safely and bounded by resource limits |
| NFR-008 | Secrets are not echoed into logs or reports |
| NFR-009 | CLI exit codes are documented and stable |
| NFR-010 | Reports are machine-readable and versioned |
| NFR-011 | Core orchestration and finding contracts do not depend on a particular language parser |
| NFR-012 | Unsupported, skipped, malformed and unreadable inputs are distinguishable from clean scans |
| NFR-013 | Platform-specific behavior is isolated behind portable abstractions |
| NFR-014 | Cross-platform support is claimed only for operating systems and Python versions covered by CI |
| NFR-015 | Analyzer failures must not silently produce a successful clean scan |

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
8. Every release-ready rule has positive, negative, boundary and regression tests.
9. Scan output distinguishes scanned, unsupported, skipped and errored files.
10. Every advertised language has an analyzer and tested coverage entry.
11. CI validates the supported operating-system matrix before cross-platform support is advertised.
12. An unsupported language is never represented as fully scanned.

## Definition of done for a language analyzer

- A documented analyzer contract and supported language/runtime versions.
- Automatic discovery and safe parsing.
- Stable rule IDs, severity/confidence semantics and remediation.
- Positive, negative, boundary and regression fixtures.
- No execution of customer source code during static scanning.
- Unified finding output and JSON/SARIF assertions.
- Documented limitations and a coverage-matrix entry.

## Learning note

Functional requirements describe what the product does. Non-functional requirements describe qualities and constraints, such as security, portability, and performance.
