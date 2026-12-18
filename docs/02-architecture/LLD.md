# Low-Level Design (LLD)

**Status:** Proposed | **Version:** 0.1

## Proposed package layout

~~~text
src/aisg/
  __init__.py
  cli.py
  engine.py
  models.py
  core/
    config.py
    discovery.py
    finding.py
  scanners/
    base.py
    config_scanner.py
    secret_scanner.py
    code_scanner.py
    supply_chain.py
  policies/
    loader.py
    evaluator.py
  attacks/
    runner.py
    cases/
  reporting/
    terminal.py
    json_report.py
    sarif_report.py
~~~

The layout is a proposal and may change when implementation evidence emerges.

## CLI contract

~~~bash
aisg scan --path ./agent
aisg scan --path ./agent --policy ./aisg-policy.yaml --format json
aisg scan --path ./agent --format sarif --output ./aisg.sarif
aisg validate-policy --policy ./aisg-policy.yaml
aisg test --target http://127.0.0.1:8000
aisg version
~~~

Dynamic testing must be opt-in, require an explicit target, and disclose that requests will be sent.

## Shared finding model
Each finding should contain:
- Stable rule identifier.
- Title and explanatory message.
- Severity: critical, high, medium, low, info.
- Confidence: high, medium, low, where meaningful.
- Scanner identifier.
- Artifact path and line/column when available.
- Evidence summary that excludes secret values.
- Remediation guidance.
- Optional references and structured properties.

Do not collapse severity, confidence, and policy outcome into one opaque score.

## Scanner contract
Each scanner implements a common interface equivalent to scan(target: Path) -> list[Finding]. Static scanners should be deterministic. Scanner errors must remain distinct from clean results.

## Policy model
Illustrative policy:

~~~yaml
version: "1"
rules:
  AISG-AGENT-001:
    enabled: true
    action: deny
  AISG-AGENT-002:
    enabled: true
    action: require_approval
gate:
  fail_on:
    - critical
    - high
~~~

The final schema must define defaults, unknown-rule behavior, severity overrides, and invalid-policy behavior. YAML must be parsed safely and validated strictly.

## Implementation notes
- **Config scanner:** discover documented files, safely parse, normalize framework-specific fields, and flag policy mismatches.
- **Secret scanner:** use synthetic test secrets, redact values, skip binary files, and enforce limits.
- **Code scanner:** use Python AST; do not import modules. Detect selected flows into eval, exec, shell, or SQL APIs. Document aliasing and dynamic-dispatch blind spots.
- **Supply-chain scanner:** inspect manifests and metadata; do not download or execute artifacts by default.
- **Attack runner:** require opt-in and explicit target; use benign/mock tools, bounded requests, and avoid storing raw responses by default.
- **Reporters:** serialize normalized findings; keep secrets and sensitive response bodies out of output.

## Exit codes
See the proposed exit-code contract in the product requirements. All CLI paths and tests must use one shared definition.