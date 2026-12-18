# ADR-003: SARIF 2.1.0 Reporting

- **Status:** Accepted
- **Date:** 2026-12-18

## Context
Security findings should integrate with code-scanning platforms and identify rules, severity, files, and source regions in a standard form.

## Decision
Support SARIF 2.1.0 alongside AISG's native JSON report.

## Alternatives
- Custom JSON only: simplest, but requires bespoke integrations.
- JUnit XML: useful for test results but less expressive for static-analysis findings.

## Consequences
**Benefits:** interoperable findings and GitHub Code Scanning integration.

**Costs:** mapping and validation add complexity; not every finding has a precise source location.

## Implementation requirements
- Map rules and results consistently.
- Use valid SARIF levels and physical locations where available.
- Do not include secret values or sensitive raw snippets.
- Validate generated output against the SARIF 2.1.0 schema.