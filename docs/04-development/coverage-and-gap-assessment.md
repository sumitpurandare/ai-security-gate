# AISG Scanner Coverage and Gap Assessment

**Status:** Engineering baseline | **Reviewed:** 2026-12-26
**Baseline branch:** `feature/scanner-reliability-baseline`
**Assessment type:** Repository code and documentation inspection, updated for the reliability branch. CI validation is pending.

## Executive summary

AISG is an early Python-based static scanner with useful initial checks for AI-agent configuration and selected Python patterns. It is not yet a general-purpose, multi-language security scanner, and cross-platform compatibility has not yet been demonstrated by CI.

The next engineering priority is scanner trustworthiness: every supported check needs positive, negative, boundary, and regression fixtures; scanner errors must be visible rather than silently interpreted as a clean scan; and coverage claims must match executable tests.

## Verified current coverage

| Area | Current implementation observed | Current limitation |
|---|---|---|
| Python | AST checks for selected dynamic/process execution patterns and selected LangChain, CrewAI, and OpenAI Agents SDK tool decorators | Syntax-pattern analysis only; no general taint/data-flow analysis |
| JSON | Parsed with the standard JSON parser; selected agent configuration checks | Limited schema and semantic validation |
| YAML | Parsed with safe YAML loading; selected agent configuration checks | Limited schema and semantic validation |
| TOML | Parsed with `tomllib` or the Python 3.10 `tomli` fallback; selected shell/MCP config checks | Limited schema and semantic validation; regression test added, CI pending |
| Markdown | Text heuristics, prompt-injection and secret checks | Heuristic context detection; examples and documentation can affect results |
| Secrets | Assignment patterns, selected token prefixes and private-key header detection; matched values are redacted | Limited provider coverage and no general entropy/context analysis |
| Prompt injection | Explicit override/disclosure phrases when prompt context is present | Static phrase matching; cannot establish runtime exploitability |
| MCP | Selected mutable-reference checks | Limited syntax/context coverage |
| Shell/tool permissions | Configuration and line-based heuristics | Broad regular expressions can produce false positives |
| SQL injection | Initial Python AST heuristic for dynamic SQL passed directly to `execute`/`executemany` | Narrow syntax heuristic; no general taint analysis, indirect query flow or reachability analysis |
| JavaScript / TypeScript | No language-specific analyzer observed | Not implemented |
| Java, Go, C#, PHP, Ruby, Rust | No language-specific analyzers observed | Not implemented |
| SARIF / JSON | Report generation is present | Must continue validating output against real consumers and regression fixtures |

## Reliability work added on the feature branch

1. **Scan diagnostics:** oversized, unreadable, invalid-encoding, malformed JSON/YAML/TOML and invalid Python syntax inputs now produce structured diagnostics.
2. **Coverage accounting:** detailed scan results record scanned, unsupported, skipped and errored files; unsupported formats and skipped symlinks are explicitly identified.
3. **Report propagation:** JSON and SARIF include scan diagnostics; SARIF uses invocation notifications. CLI returns exit code 3 when scan errors occur.
4. **TOML support:** TOML parsing is implemented, including a Python 3.10 fallback.
5. **Initial SQL injection rule:** direct dynamic SQL construction at common execute APIs is checked with a deliberately narrow AST heuristic.
6. **False-positive controls:** broad permission matching uses word boundaries; MCP mutable-reference checks inspect version-like fields; line heuristics are restricted to simple configuration formats.
7. **Cross-platform CI:** a macOS/Windows/Linux and Python 3.10–3.13 matrix has been configured. Compatibility is not confirmed until jobs pass.

## Remaining reliability gaps

1. **Validation evidence:** all new and existing tests need an actual successful CI run; no test pass is claimed yet.
2. **Rule precision:** shell/MCP heuristics need more safe fixtures, boundary cases and confidence calibration.
3. **Secret redaction:** verify every output and exception path, including SARIF, JSON, Markdown, terminal and diagnostics.
4. **SQL injection depth:** expand coverage for formatting, variable propagation, aliases and safe parameter binding; do not overstate the current heuristic.
5. **Resource limits:** add bounded traversal, file-count/time limits and deterministic tests for symlink handling.
6. **Independent security regression corpus:** create and maintain the dedicated multi-language security test lab.
7. **Cross-platform evidence:** CI matrix is configured but operating-system support must wait for successful jobs.

## Target architecture

AISG should use a language-agnostic core with pluggable analyzers:

- **Core:** file discovery, ignore rules, bounded file access, scan diagnostics, orchestration, normalized findings, policy evaluation, exit codes and reporting.
- **Language analyzers:** independently versioned/registered analyzers for Python, JavaScript/TypeScript, Java, Go, C#, PHP, Ruby and Rust.
- **Configuration analyzers:** JSON, YAML and TOML parsing plus format-specific schemas and AI-agent configuration rules.
- **Cross-cutting analyzers:** secrets, dependency metadata, prompt/config checks and infrastructure-as-code checks where the file format supports them.
- **Outputs:** one normalized finding contract for CLI, JSON, SARIF, VS Code, CI and future SaaS.

An analyzer must declare the languages/formats, rule IDs, supported versions, prerequisites and known limitations it actually tests. Unsupported language files must be reported as unsupported, not silently described as scanned.

## Proposed language rollout

| Stage | Target | Release gate |
|---|---|---|
| Foundation | Core diagnostics, TOML parsing, stable finding contract, Python regression corpus | Positive, negative, boundary and error-path tests for each P0 rule |
| 1 | Python + JSON/YAML/TOML + secrets | Rule coverage documented and CI verified |
| 2 | JavaScript / TypeScript | Dedicated parser/analyzer, fixtures and cross-platform tests |
| 3 | Java + Go | Independent analyzers and security regression fixtures |
| 4 | C# + PHP + Ruby | Analyzer-specific acceptance suites |
| 5 | Rust and further formats | Only after maintainable test coverage exists |

Do not claim "any language" until each advertised language has a real analyzer and an executable coverage suite. Generic text checks may apply across files, but they do not replace language-aware vulnerability analysis.

## Cross-platform release gates

The scanner and CLI should be tested on:

- macOS
- Windows
- Linux

For each supported OS, CI should verify installation from a source checkout, CLI invocation, scanning a representative fixture repository, JSON/SARIF generation, exit codes, paths with spaces and non-ASCII characters, and clean handling of unreadable/oversized inputs.

The current CI workflow is Ubuntu-only; a platform matrix remains work to do.

## Independent security test corpus

A separate repository, proposed as `aisg-security-test-lab`, should own reusable synthetic fixtures and expected outcomes. It must remain separate from the product package.

Each case should include:
- Stable test ID and category.
- Language/framework and version where relevant.
- Vulnerable or safe classification.
- Expected rule IDs and expected detection outcome.
- Execution mode (static or explicitly authorized dynamic).
- Short rationale and safe remediation.
- Regression link or issue reference.

The corpus should include positive attacks, safe lookalikes, false-positive cases, boundary cases and malformed inputs. Initial categories: SQL injection, command injection, unsafe code execution, secrets, prompt injection, MCP/tool abuse, RAG poisoning, SSRF, unsafe deserialization and controlled red-team scenarios.

Use synthetic data, mocks and isolated local targets. Do not include real credentials, malware, destructive payloads, persistence, exfiltration or tests against unauthorized systems.

## Prioritized engineering backlog

### P0 — Make current scanner trustworthy
1. Add explicit scan diagnostics for skipped, unsupported, malformed and unreadable files.
2. Parse TOML safely and test JSON/YAML/TOML behavior.
3. Build a rule inventory with positive, negative, boundary and regression fixtures.
4. Reduce broad heuristic false positives without suppressing genuine findings in docs/tests.
5. Validate secret redaction in every reporter and error path.
6. Add dedicated Python SQL injection coverage only with clear source/sink evidence and honest limits.
7. Reconcile policy defaults, rule inventory and documentation.

### P1 — Expand developer and language coverage
1. Establish the independent security test lab.
2. Add JavaScript/TypeScript analyzer and fixtures.
3. Add macOS/Windows/Linux CI coverage.
4. Add analyzer capability reporting and unified scan summary.
5. Validate GitHub Actions and SARIF against representative customer repositories.

### P2 — Commercial platform foundations
1. Define stable scanner/API contracts for the hybrid model.
2. Design tenant isolation, authentication, authorization, audit and retention.
3. Build SaaS control-plane functionality after the scanner has dependable quality evidence.
4. Validate with startup and enterprise design partners.

## Definition of done for a scanner rule

A rule is not considered release-ready until it has:
- A stable rule ID, title, severity, confidence semantics and remediation.
- At least one positive fixture and multiple safe/negative fixtures.
- Boundary and malformed-input coverage where applicable.
- Evidence that the finding does not expose secret values.
- Deterministic output and a documented limitation statement.
- JSON and SARIF regression assertions.
- An entry in the published coverage matrix.

## Validation disclaimer

This document records findings from source inspection on 2026-12-26. GitHub connector edits are not local test execution. No test suite result or cross-platform compatibility claim is implied by this assessment.
