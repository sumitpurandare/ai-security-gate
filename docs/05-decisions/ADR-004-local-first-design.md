# ADR-004: Local-First Scanning

- **Status:** Accepted
- **Date:** 2026-12-18

## Context
AI repositories may contain proprietary source code, prompts, customer data, and credentials. Requiring upload to a central service creates friction and a new data-handling boundary.

## Decision
Static repository scanning runs locally or in the user's CI runner. No AISG-hosted backend is required for the MVP.

## Alternatives
- Hosted API: central management, but requires secure upload, tenancy, retention, and availability controls.
- Hybrid: local scanner plus optional central reporting, potentially later.

## Consequences
**Benefits:** source stays under user control; static checks work offline; simpler initial deployment.

**Costs:** no built-in centralized dashboard; teams manage policy distribution and report retention.

## Revisit when
Users demonstrate a need for centralized team management and a data-governance design is approved.