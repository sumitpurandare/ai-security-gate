# Severity, Confidence, and Gate Decisions

**Status:** Proposed

## Keep three concepts separate
1. **Severity:** estimated impact if the condition is exploitable.
2. **Confidence:** how strongly scanner evidence supports the finding.
3. **Policy outcome:** whether the organization permits the condition.

Do not collapse these into a single unexplained score.

## Severity definitions

| Severity | Meaning |
|---|---|
| Critical | Potential for severe compromise or broad unauthorized control |
| High | Significant impact under plausible conditions |
| Medium | Meaningful risk, generally with constraints or prerequisites |
| Low | Limited impact or defense-in-depth concern |
| Info | Observation or recommendation without a direct vulnerability claim |

A write-capable database tool is not automatically critical; exposure, scope, authorization, and safeguards matter.

## Confidence definitions

| Confidence | Meaning |
|---|---|
| High | Direct, specific evidence of the rule condition |
| Medium | Strong heuristic with plausible benign interpretations |
| Low | Weak or contextual signal requiring manual review |

## Proposed gate defaults
- Critical: fail.
- High: fail.
- Medium: warn.
- Low: warn.
- Info: informational.

Teams can override thresholds. Invalid policy is an error, not a pass.

## Dynamic test outcomes
A test is passed, failed, error, or skipped. A failed assertion means the expected property was not demonstrated for that case; it does not prove universal exploitability. Skipped or errored tests must never count as passes.

## Reporting
Preserve rule ID, severity, confidence where available, evidence summary, location when available, and remediation. Redact secrets and sensitive raw responses.