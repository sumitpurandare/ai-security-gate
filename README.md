# AI Security Gate (AISG)

**Developer-first security checks for AI agents in the software delivery lifecycle.**

AISG is a proposed open-source, local-first tool for inspecting AI-agent repositories, evaluating policy, running controlled adversarial tests, and publishing findings in CI/CD.

> **Status: Early MVP implemented.** The repository now includes a read-only static scanner, CLI, YAML policy actions, JSON/SARIF output, initial tests, and a GitHub Actions workflow. Coverage is heuristic and intentionally limited.

## Why AISG?

AI applications combine model-generated output with tools, external data, retrieval systems, and credentials. Risks include over-privileged tools, prompt injection, unsafe output handling, sensitive-data disclosure, and untrusted model or dependency sources. AISG aims to bring selected checks into developer workflows.

## Planned MVP

- Static inspection of supported agent configuration files.
- Policy-based checks for risky tool permissions and missing safeguards.
- Secret scanning and selected unsafe LLM-output execution pattern checks.
- Strict YAML policy validation.
- Controlled adversarial tests against an explicitly configured target.
- JSON and SARIF 2.1.0 reporting.
- Policy-driven exit codes and GitHub Actions integration.

Static heuristics can produce false positives and false negatives. Passing a scan is not proof that an AI system is secure.

## Documentation

- [AI Security Gate eBook — publication page](docs/ebook/README.md)
- [Product vision](docs/01-product/vision.md)
- [Problem statement](docs/01-product/problem-statement.md)
- [Requirements](docs/01-product/requirements.md)
- [High-level design](docs/02-architecture/HLD.md)
- [Low-level design](docs/02-architecture/LLD.md)
- [Data flow](docs/02-architecture/data-flow.md)
- [Threat model](docs/03-security/threat-model.md)
- [Security controls](docs/03-security/security-controls.md)
- [Severity and gate policy](docs/03-security/risk-scoring.md)
- [Development guide](docs/04-development/development-guide.md)
- [Testing strategy](docs/04-development/testing-strategy.md)
- [Architecture decision records](docs/05-decisions/README.md)

## Principles

1. Local-first; no mandatory source upload.
2. Policy as code.
3. Explainable findings with remediation guidance.
4. Treat repository content as untrusted data, never code to execute.
5. Separate severity, confidence, and policy outcome.
6. State detection coverage and limitations honestly.

## Initial status

- [x] Repository created
- [x] Documentation baseline drafted
- [ ] Architecture reviewed
- [x] CLI foundation implemented
- [x] Initial static rules implemented (automated test execution pending)
- [x] JSON/SARIF reporting implemented (schema validation pending)
- [x] CI workflow added (first run pending)

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

No license has been selected yet. Reuse rights should not be assumed until a LICENSE file is added.


## Try the MVP

Install with `python -m pip install -e .`, then run `aisg scan . --policy policies/default.yaml`. See [MVP usage](docs/04-development/mvp-usage.md) for JSON/SARIF output and current limitations.
