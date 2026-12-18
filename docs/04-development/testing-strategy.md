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