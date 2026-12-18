# ADR-001: Python CLI for Initial Distribution

- **Status:** Accepted
- **Date:** 2026-12-18

## Context
AISG needs an approachable developer interface and an ecosystem suitable for configuration parsing, static analysis, testing, and future AI integrations.

## Decision
Use Python for the initial implementation and distribute a command-line interface.

## Alternatives
- Go: strong single-binary distribution and concurrency.
- Rust: strong performance and memory safety.
- Node.js: familiar ecosystem for many agent applications.

## Consequences
**Benefits:** strong ecosystem for AI, Python AST analysis, and testing; fast iteration; accessible contributor base.

**Costs:** runtime and dependency management need discipline; standalone distribution may need packaging work; performance must be measured on large repositories.

## Revisit when
Startup time, distribution friction, or performance becomes a demonstrated blocker.