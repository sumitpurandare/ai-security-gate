# AISG Documentation

This directory is the engineering handbook for AI Security Gate.

## Product
- [Product vision](01-product/vision.md)
- [Problem statement](01-product/problem-statement.md)
- [Product requirements](01-product/requirements.md)

## Architecture
- [High-level design (HLD)](02-architecture/HLD.md)
- [Low-level design (LLD)](02-architecture/LLD.md)
- [Data flow](02-architecture/data-flow.md)
- [AI-assisted analysis](02-architecture/ai-assisted-analysis.md) — proposed opt-in advisory layer

## Security
- [Threat model](03-security/threat-model.md)
- [Security controls](03-security/security-controls.md)
- [Severity, confidence, and gate decisions](03-security/risk-scoring.md)

## Development
- [Development guide](04-development/development-guide.md)
- [Testing strategy](04-development/testing-strategy.md)

## Architecture decisions
- [ADR index](05-decisions/README.md)

## Document lifecycle
Use these status labels consistently:
- **Proposed:** designed, not implemented.
- **In progress:** implementation underway.
- **Implemented:** code and tests are merged.
- **Verified:** behavior validated in the stated environment.

Every material architecture change should update the relevant HLD/LLD and include an ADR when it introduces or changes a durable technical decision. Update security documentation whenever trust boundaries, data handling, inputs, integrations, or execution behavior change.

## Review cadence
Review this handbook at every MVP milestone and before each tagged release.