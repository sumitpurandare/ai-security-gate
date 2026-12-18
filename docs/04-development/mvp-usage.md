# AISG MVP usage

## Install

Use Python 3.10 or newer:

    python -m venv .venv
    source .venv/bin/activate
    python -m pip install -e .

On Windows PowerShell, activate with:

    .venv\Scripts\Activate.ps1

## Scan

    aisg scan .
    aisg scan . --policy policies/default.yaml --format json --output report.json
    aisg scan . --format sarif --output aisg.sarif

AISG performs read-only static heuristics against YAML, JSON, TOML, Python, and Markdown files. It never imports or executes scanned project code. YAML is loaded with PyYAML safe_load; malformed files are not interpreted as structured configuration.

## Current rules

- AISG-TOOL-UNSCOPED-SHELL: flags shell-like tool declarations that appear broadly enabled.
- AISG-MCP-UNPINNED: flags MCP server declarations that appear to use mutable tags or branches such as latest or main.

Findings include severity, confidence, source path, line, and remediation. Configure each rule action as ignore, warn, or block. A block finding returns exit code 1; scanner/configuration errors return 2.

## Scope and limitations

This is an early MVP, not a complete security assessment. Heuristics can miss schema variants and can produce false positives. The current implementation does not inspect secrets, prove immutable image digests, execute adversarial tests, inspect runtime behavior, or guarantee that a clean scan is secure. Review findings before enforcing blocking policies.
