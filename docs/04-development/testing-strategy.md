# Testing Strategy

**Status:** Proposed

## Test layers

### Unit tests
Test individual rules, parsers, policy evaluation, finding models, redaction, and report serialization.

### Integration tests
Run the CLI against repository fixtures and validate output files and exit codes.

### Security regression tests
Maintain hostile inputs, malformed YAML, oversized files, terminal-control strings, and synthetic secrets. Verify AISG does not execute or disclose untrusted input.

### Dynamic harness tests
Use a local mock HTTP target and mock tools. Verify opt-in, timeout behavior, bounded requests, skipped/error states, and result assertions.

### Interoperability tests
Validate SARIF 2.1.0 structure and ensure rule IDs, levels, artifact paths, and regions map correctly.

## Fixture design
Every scanner rule should have:
- A positive fixture that should trigger.
- A negative/safe fixture that should not trigger.
- Boundary or malformed input where relevant.
- Regression coverage for fixed defects.

Fixtures must use synthetic credentials and non-sensitive sample data only.

## Merge quality gates
- Unit and integration tests pass.
- Formatting and lint checks pass.
- Scanner errors are not silently treated as clean.
- Documentation reflects actual implementation.
- New rules document limitations and remediation.

## Scan diagnostics regression coverage

The scanner must distinguish findings from scan diagnostics. Tests should assert that:
- Oversized, unreadable and invalid-encoding files are reported as scan errors.
- Malformed JSON, YAML and TOML are reported as parse errors.
- Invalid Python syntax is reported as an analysis error rather than a clean result.
- Unsupported files are counted and explicitly identified as unsupported.
- JSON and SARIF preserve diagnostics; SARIF uses invocation notifications.
- CLI returns the documented operational-error exit code when a scan is incomplete.
- The frozen terminal logo and findings table remain unchanged.

## Cross-platform CI

The AISG workflow should exercise the supported Python range on Ubuntu, macOS and Windows. A platform is considered supported only after the relevant CI matrix jobs pass. The SARIF upload should run once per workflow, not once per matrix leg.

## Initial Python SQL injection rule

The first SQL injection check is deliberately narrow: it looks for direct dynamically constructed SQL strings passed to common `execute` or `executemany` APIs. Include positive fixtures for f-strings, concatenation and formatting; negative fixtures for parameterized queries and non-SQL string construction.

This rule is a heuristic, not taint analysis. It cannot reliably determine whether an input is attacker-controlled or whether a query is reachable. It must not be marketed as comprehensive SQL injection protection.

## Independent security corpus

Maintain the larger attack and false-positive corpus in a separate repository, not in the distributable AISG package. Use synthetic code and data, deterministic expected outcomes, and local mock targets. Dynamic tests must be opt-in and restricted to systems the tester owns or is explicitly authorized to assess.
