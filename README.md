# AI Security Gate (AISG)

**Developer-first security checks for AI agents in the software delivery lifecycle.**

AISG is a proposed open-source, local-first tool for inspecting AI-agent repositories, evaluating policy, running controlled adversarial tests, and publishing findings in CI/CD.

> **Status: Early MVP implemented.** The repository includes a read-only static scanner, CLI, YAML policy actions, JSON/SARIF output, initial tests, and a GitHub Actions workflow. Coverage is heuristic and intentionally limited.

## Why AISG?

AI applications combine model-generated output with tools, external data, retrieval systems, and credentials. Risks include over-privileged tools, prompt injection, unsafe output handling, sensitive-data disclosure, and untrusted model or dependency sources. AISG aims to bring selected checks into developer workflows.

## Current capabilities

- Static inspection of YAML, JSON, TOML, Python, and Markdown files.
- Policy-based checks for broadly enabled shell declarations and mutable MCP references.
- Initial framework-aware Python tool analysis for selected LangChain, CrewAI, and OpenAI Agents SDK decorator patterns.
- JSON and SARIF 2.1.0 reporting.
- Local-first operation; scanned project code is not imported or executed.

## Planned capabilities

- Secret scanning and selected unsafe LLM-output execution pattern checks.
- Broader framework and agent configuration coverage.
- RAG ingestion and prompt-injection safeguards.
- Controlled adversarial tests against an explicitly configured target.
- Policy-driven CI/CD enforcement and enterprise reporting.

Static heuristics can produce false positives and false negatives. Passing a scan is not proof that an AI system is secure.

## VS Code extension (early development)

An initial VS Code extension implementation is available on the [`feature/vscode-extension-v0.1` branch](https://github.com/sumitpurandare/ai-security-gate/tree/feature/vscode-extension-v0.1). It invokes the local AISG CLI and displays its current findings in the editor. It is not yet published to the VS Code Marketplace; see [`vscode-extension/README.md`](vscode-extension/README.md) for local build and installation instructions.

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
- [Framework-aware checks](docs/04-development/framework-support.md)
- [Architecture decision records](docs/05-decisions/README.md)

## Principles

1. Local-first; no mandatory source upload.
2. Policy as code.
3. Explainable findings with remediation guidance.
4. Treat repository content as untrusted data, never code to execute.
5. Separate severity, confidence, and policy outcome.
6. State detection coverage and limitations honestly.

## License

AISG is licensed under the [MIT License](LICENSE). Copyright (c) 2026 Sumit Purandare.

The MIT License permits use, modification, distribution, sublicensing, and sale, provided the required copyright and license notice is retained. See the LICENSE file for the complete terms.

The license applies to this repository's original code and documentation. Third-party dependencies and assets remain subject to their respective licenses. The AISG name and branding are not granted as trademarks by this software license.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
