# AI Security Gate (AISG)

**Developer-first security checks for AI agents in the software delivery lifecycle.**

AISG is an open-source, local-first tool for inspecting AI-agent repositories, evaluating policy, and publishing findings in developer workflows.

> **Status: Early MVP.** AISG includes a read-only static scanner, CLI, policy checks, JSON/SARIF output, framework-aware Python analysis, GitHub Actions integration, and a VS Code extension. Detection coverage is heuristic and intentionally limited.

## Why AISG?

AI applications combine model-generated output with tools, external data, retrieval systems, and credentials. Risks include over-privileged tools, prompt injection, unsafe output handling, sensitive-data disclosure, and untrusted model or dependency sources. AISG brings selected security checks into developer workflows.

## Current capabilities

- Static inspection of YAML, JSON, TOML, Python, and Markdown files.
- Policy-based checks for broadly enabled shell declarations and mutable MCP references.
- Initial framework-aware Python tool analysis for selected LangChain, CrewAI, and OpenAI Agents SDK decorator patterns.
- Initial RAG security checks for unsafe deserialization, likely unscoped tenant/user retrieval, retrieved content in system prompts, and explicit remote model code execution.
- JSON and SARIF 2.1.0 reporting.
- Local-first operation; scanned project code is not imported or executed.
- Reusable GitHub Actions composite action with policy/severity gates, job summaries, and SARIF upload to GitHub Code Scanning.
- VS Code extension with editor diagnostics and Problems-panel findings.

## Quick start

**Requirements:** Python 3.10 or newer and pip.

Run these commands from the repository root — the directory containing `pyproject.toml`:

```bash
git clone https://github.com/sumitpurandare/ai-security-gate.git
cd ai-security-gate

# Create and activate an isolated environment
python3.12 -m venv .venv
source .venv/bin/activate

# Upgrade packaging tools and install AISG in editable mode
python -m pip install --upgrade pip
python -m pip install -e .

# Verify the CLI is available
aisg --help
```

If your system uses a different Python 3.10+ executable, replace `python3.12` with that command (for example, `python3`).

**Windows PowerShell:**

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
aisg --help
```

### Run a scan

From the repository root:

```bash
aisg scan . --policy policies/default.yaml
```

To check your current location before installing, run `pwd` (macOS/Linux) or `Get-Location` (PowerShell). If pip says `pyproject.toml` or `setup.py` is missing, you are not in the AISG repository root. If `aisg` is not found after installation, activate the same virtual environment used for `python -m pip install -e .`, then open a new terminal.

## GitHub Actions integration

Use the reusable action in your repository workflow:

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
  - uses: sumitpurandare/ai-security-gate/.github/actions/aisg@main
    with:
      path: .
      policy: policies/default.yaml
      fail-on: high
```

The action supports `none`, `critical`, and `high` severity thresholds, policy-block enforcement, a Markdown job summary, and SARIF upload. See [GitHub Actions integration](docs/github-actions.md) for inputs, outputs, permissions, and security notes. Pin a reviewed release tag or commit SHA for production workflows.

## VS Code extension

The **AI Security Gate** extension is published on the Visual Studio Marketplace:

[Install AI Security Gate for VS Code](https://marketplace.visualstudio.com/items?itemName=SumitPurandare.ai-security-gate)

The extension invokes the local AISG CLI and displays its current findings in the editor and Problems panel. It requires Python 3.10+ and an AISG installation accessible to the VS Code extension host. See [vscode-extension/README.md](vscode-extension/README.md) for configuration and troubleshooting.

## Development and tests

```bash
python -m pip install -e .
python -m pip install pytest
python -m pytest
```

For extension development, see [vscode-extension/README.md](vscode-extension/README.md).

## Planned capabilities

- Secret scanning and selected unsafe LLM-output execution pattern checks.
- Broader framework and agent configuration coverage.
- Broader RAG ingestion, retrieval authorization, and prompt-injection safeguards.
- Controlled adversarial tests against an explicitly configured target.
- GitLab CI integration, PR annotations, baseline/delta scanning, and enterprise reporting.

Static heuristics can produce false positives and false negatives. Passing a scan is not proof that an AI system is secure. AISG complements, rather than replaces, established SAST, dependency, and secret-scanning tools.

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
- [RAG security checks](docs/04-development/rag-security.md)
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
