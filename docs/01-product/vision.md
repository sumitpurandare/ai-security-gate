# Product Vision

**Status:** Proposed | **Version:** 0.1

## Vision
Build a developer-first security gate that brings selected AI-agent security checks into the software development lifecycle.

AISG helps teams identify risky agent configurations, inspect selected code patterns, exercise an agent with controlled adversarial tests, and enforce repository-specific policy before deployment.

## Mission
Make AI security testing a repeatable part of DevSecOps, alongside static analysis, dependency scanning, and secret detection.

## Intended users
- AI application developers building tool-using agents.
- DevOps and platform engineers operating AI delivery pipelines.
- MLOps engineers managing model and artifact workflows.
- Application security teams defining controls for AI-enabled applications.

## Product principles
1. Developer-first: clear CLI output and actionable remediation.
2. Local-first: no mandatory source-code upload or hosted control plane.
3. CI/CD-native: predictable exit codes and machine-readable reports.
4. Policy as code: versioned, reviewable security policy.
5. Explainable: findings include evidence and limitations.
6. Safe execution: analysis does not execute untrusted project inputs.

## MVP boundaries
The first release targets repository-level checks and controlled tests against an explicitly configured agent endpoint. It will not prove an agent is secure, guarantee prompt-injection prevention, or autonomously remediate findings.

## Long-term direction
Potential future capabilities include richer RAG and MCP analysis, model provenance checks, team dashboards, centralized policy management, and continuous assessment. These are exploratory, not MVP commitments.

## Success criteria
- Scan a documented set of AI-agent configuration formats.
- Detect known risky patterns with vulnerable and safe test fixtures.
- Apply user-supplied policy consistently.
- Generate valid JSON and SARIF 2.1.0 reports.
- Return documented process exit codes.
- Run in GitHub Actions without sending source code to an AISG-hosted service.