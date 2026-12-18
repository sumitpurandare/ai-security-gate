# AI Security Gate — Building AI Agent Security into DevSecOps

**Author:** Sumit Purandare  
**Edition:** First edition, December 2026  
**Repository:** https://github.com/sumitpurandare/ai-security-gate

This directory contains the companion manuscript and publication notes for the AI Security Gate eBook.

## Publication status

The PDF companion is currently generated as a local ChatGPT attachment. The GitHub connector available in this session can create text files and Git blobs, but it does not provide a binary-file upload handoff from the generated PDF attachment. To avoid committing a fake or corrupted PDF, this repository currently publishes the manuscript landing page only. The PDF should be added as `docs/ebook/AI-Security-Gate.pdf` once uploaded through a Git client or GitHub's web upload flow.

## What the guide covers

1. AI systems and the new security boundary
2. Why traditional DevSecOps is not enough
3. Mapping an AI agent attack surface
4. Prompt injection and untrusted context
5. Tool permissions, MCP and supply-chain risk
6. Secrets, data leakage and unsafe output handling
7. AISG product vision, scope and requirements
8. High-level architecture and data flow
9. Low-level design: scanner, rules and findings
10. Static analysis for AI repositories
11. Policy as code and risk scoring
12. Safe adversarial testing
13. JSON and SARIF reporting
14. Git hooks and GitHub Actions
15. Threat modelling, validation and release readiness
16. Implementation roadmap and project workflow
17. Hands-on exercises and review checklist
18. Glossary and further reading

## Accuracy note

As of this edition, the repository contains the product and engineering design baseline. The scanner, CLI, policy engine, dynamic test runner and CI integrations described in the guide are proposed implementation work, not completed or verified product features.

## Safety principles

- Read scanned repository files as data; never execute scanned code.
- Use safe parsers and enforce file-size and path limits.
- Keep dynamic tests opt-in, isolated, bounded and based on mocked tools.
- Do not send source code to a hosted service by default.
- Treat model outputs and retrieved content as untrusted.
- Enforce tool authorisation in deterministic application code, not in prompts alone.
