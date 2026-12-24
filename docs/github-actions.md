# GitHub Actions integration

AISG can run in any GitHub Actions workflow through the composite action in this repository. It installs the scanner from the same AISG revision as the action, scans the checked-out workspace, writes a Markdown summary, and uploads SARIF to GitHub Code Scanning.

## Quick start

Create `.github/workflows/aisg.yml` in the repository you want to scan:

```yaml
name: AISG security scan

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  aisg:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run AI Security Gate
        uses: sumitpurandare/ai-security-gate/.github/actions/aisg@main
        with:
          path: .
          policy: policies/default.yaml
          fail-on: high
          fail-on-policy-block: true
```

For reproducible production use, replace `@main` with a reviewed release tag or commit SHA once you have pinned the AISG version you intend to run.

## Inputs

| Input | Default | Description |
|---|---|---|
| `path` | `.` | File or directory to scan, relative to the checked-out workspace. |
| `policy` | empty | Optional policy YAML path. Omit to use AISG defaults. |
| `python-version` | `3.12` | Python runtime used by the action. |
| `fail-on` | `high` | `none`, `critical`, or `high`. The threshold is inclusive. |
| `fail-on-policy-block` | `true` | Fail if any finding has `policy_action: block`. |

The severity threshold and policy-block behavior are independent. For example, `fail-on: none` with `fail-on-policy-block: true` still blocks findings whose policy action is `block`.

## Outputs

- `findings-count`: number of findings in the JSON report.
- `sarif-file`: absolute path to the generated SARIF report in the runner's temporary directory.

The action writes a readable summary to the GitHub Actions job summary and uploads the SARIF report under the `aisg` category. The workflow needs `security-events: write` permission for Code Scanning upload.

## Policy example

```yaml
version: 1
rules:
  AISG-PYTHON-DANGEROUS-EXEC:
    action: block
  AISG-SECRET-001:
    action: block
  AISG-PROMPT-INJECTION-001:
    action: warn
```

## Security notes

- The action scans the repository contents with the AISG static scanner; it does not import or execute scanned project code.
- The action does not need repository write permission. Use only `contents: read` and `security-events: write` when SARIF upload is enabled.
- Fork pull requests may not have permission to upload SARIF depending on repository settings and GitHub's token restrictions. Consider gating upload for fork PRs in workflows that need to support untrusted contributions.
- AISG is a focused static security layer for AI-agent and RAG projects. It complements, and does not replace, general SAST, secrets, and dependency scanning.
