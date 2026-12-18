# Contributing to AISG

AISG is in its initial design-baseline stage. Public interfaces and rules may change as the MVP is implemented.

## Working principles
- Keep static checks deterministic where possible.
- Treat repository files, prompts, model metadata, and tool configurations as untrusted input.
- Never execute scanned application code or load untrusted model artifacts.
- Add both a vulnerable fixture and a safe fixture for each new rule.
- Explain detection limits, false-positive conditions, and remediation.
- Keep documentation aligned with verified implementation.

## Proposed workflow
1. Open an issue with the problem and acceptance criteria.
2. Agree on scope and design.
3. Create a focused branch.
4. Implement the change and tests.
5. Update relevant documentation and ADRs.
6. Run tests, formatting, and lint checks.
7. Open a pull request with evidence and limitations.

## Rule contribution checklist
- [ ] Stable rule identifier.
- [ ] Clear title and explanation.
- [ ] Severity and confidence rationale.
- [ ] Vulnerable and safe fixtures.
- [ ] False-positive and false-negative notes.
- [ ] Remediation guidance.
- [ ] Unit tests and documentation.

Do not include real credentials, customer data, proprietary prompts, or sensitive logs in issues and fixtures.