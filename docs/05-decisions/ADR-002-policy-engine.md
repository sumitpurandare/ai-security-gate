# ADR-002: YAML Policy with Strict Schema Validation

- **Status:** Accepted
- **Date:** 2026-12-18

## Context
Teams need repository-versioned controls that are readable in code review and customizable without modifying scanner code.

## Decision
Use YAML as the human-authored policy format, parse it safely, and validate it against a strict versioned schema.

## Alternatives
- TOML: simpler data model but less familiar to many infrastructure teams.
- JSON: strict and widely supported but less convenient for comments.
- Python policy plugins: flexible but execute code and create a larger trust surface.

## Consequences
**Benefits:** readable, diffable, suitable for policy as code.

**Costs:** indentation and schema errors require clear diagnostics; unknown keys and rule identifiers need explicit behavior.

## Security requirement
Never use unsafe YAML object construction. Invalid policy must fail rather than silently use permissive defaults.