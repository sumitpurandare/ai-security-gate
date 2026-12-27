# AISG Security Test Lab — Repository Blueprint

**Purpose:** Maintain an independent, reusable security regression corpus for AISG and other compatible scanners.
**Proposed repository:** `sumitpurandare/aisg-security-test-lab`
**Status:** Structure and operating model defined; repository creation is pending GitHub repository-creation access.

## Why this is a separate repository

The AISG product repository should contain scanner implementation, unit tests and a small number of focused regression fixtures. The security lab should contain a larger, deliberately vulnerable and safe corpus used to measure detection coverage, false positives and regressions across languages and frameworks.

The lab must not be installed as part of the AISG Python package or scanned automatically as though its intentionally vulnerable samples were production code.

## Proposed repository layout

```text
aisg-security-test-lab/
├── README.md
├── LICENSE
├── CONTRIBUTING.md
├── lab.schema.json
├── manifests/
│   ├── index.yaml
│   └── categories.yaml
├── cases/
│   ├── python/
│   │   ├── sql-injection/
│   │   ├── command-injection/
│   │   ├── unsafe-eval/
│   │   └── safe-parameterized-sql/
│   ├── javascript/
│   │   ├── sql-injection/
│   │   ├── command-injection/
│   │   └── safe-query/
│   ├── typescript/
│   ├── java/
│   ├── go/
│   ├── csharp/
│   ├── php/
│   ├── ruby/
│   ├── rust/
│   ├── secrets/
│   ├── ai-agents/
│   │   ├── prompt-injection/
│   │   ├── tool-permissions/
│   │   ├── mcp/
│   │   └── rag/
│   └── infrastructure/
├── harness/
│   ├── static/
│   └── dynamic/
├── expected/
│   ├── aisg/
│   └── reference/
├── reports/
│   └── schema/
└── docs/
    ├── safety-model.md
    ├── authoring-guide.md
    └── coverage-methodology.md
```

## Test case contract

Each case should have a manifest with stable identity and expected behavior:

```yaml
id: PY-SQLI-001
title: Dynamic SQL query assembled with an f-string
category: sql-injection
language: python
framework: generic-dbapi
classification: vulnerable
execution: static
severity: high
expected:
  aisg:
    rule_ids:
      - AISG-PYTHON-SQL-INJECTION
    detection: true
rationale: >
  SQL syntax is assembled with dynamic input before it is passed to execute.
remediation: Use a parameterized query and bind values separately.
safety:
  synthetic_data_only: true
  network_required: false
```

Safe lookalikes must be first-class cases, not afterthoughts. For example, parameterized SQL should have an explicit expected non-detection result. Every rule family should include:
- At least one positive case.
- Multiple safe/negative cases.
- Boundary and malformed inputs where relevant.
- A regression case for each fixed false positive or false negative.
- Expected rule IDs and severity only where the product contract defines them.

## Initial attack and validation categories

| Category | Static corpus | Controlled dynamic tests |
|---|---|---|
| SQL injection | String-built SQL, unsafe query construction, parameterized safe examples | Local mock database or deliberately vulnerable local demo only |
| Command injection | Unsafe process invocation patterns and safe argument-array usage | Local sandbox process with harmless marker commands |
| Secrets | Synthetic provider-shaped tokens, private-key fixtures and placeholders | No live credential use |
| Prompt injection | Instruction override, data/instruction boundary and safe quoted examples | Mock agent with no privileged tools |
| MCP/tool abuse | Broad permissions, mutable versions, excessive tool declarations | Mock MCP server with allowlisted harmless methods |
| RAG poisoning | Untrusted retrieved content, source metadata and trust-boundary examples | Local in-memory retriever and mock agent |
| SSRF | Unsafe URL construction and missing destination validation | Local-only mock HTTP services; block public egress |
| Unsafe deserialization | Risky deserialization API patterns and safe alternatives | No arbitrary object execution in the lab harness |
| Dependency/supply chain | Mutable tags, unpinned dependencies and suspicious metadata | No downloading or executing untrusted packages |
| Red-team scenarios | Reproducible static attack patterns and safe expected outcomes | Explicit opt-in, owned target, bounded requests and teardown |

## Safety and isolation rules

1. Use synthetic code, fake credentials and non-sensitive data only.
2. Do not include malware, persistence mechanisms, destructive payloads, credential theft or exfiltration tooling.
3. Dynamic tests must run against a local disposable target or a system with explicit written authorization.
4. The default harness must not send traffic to public targets or the internet.
5. Apply request, time, memory and output limits; clean up test resources.
6. Store expected results as data. Never execute a fixture merely to inspect it.
7. Mark intentionally vulnerable samples clearly and keep them out of production deployment paths.
8. Review contributions for accidental real secrets and unsafe test behavior.

## Benchmark methodology

- Pin the lab corpus to a version or commit for every AISG evaluation.
- Report true positives, false positives, false negatives and unsupported cases separately.
- Calculate precision and recall only against cases with reviewed ground truth.
- Track results per language, framework and rule ID; do not hide weak coverage in an overall score.
- Include a regression comparison against the previous AISG release.
- Record the AISG version, lab commit, runtime/platform and policy used for each benchmark.
- Never equate a high benchmark score with proof that a customer system is secure.

## Integration with AISG

AISG's own CI should run focused unit fixtures stored in the product repository. A separate scheduled or release-validation workflow can fetch a pinned lab revision and run the static harness. Dynamic tests remain a separate, explicitly enabled job.

The lab should publish machine-readable benchmark results. AISG should consume those results as validation evidence without vendoring the full corpus into its runtime package.

## Initial release acceptance

The first lab release should include:
- A versioned manifest schema and validation tool.
- Python SQL injection positive and parameterized-query negative cases.
- Python command-injection positive and safe subprocess cases.
- Secret detection fixtures with synthetic values and placeholders.
- Prompt-injection positive and benign quoted-example cases.
- A static-only runner that produces a deterministic JSON summary.
- A safety model and contribution review checklist.

## Repository provisioning

The current connected GitHub capability can create branches, files and pull requests in existing repositories, but it does not expose repository creation. Create an empty public or private repository named `aisg-security-test-lab` under the same owner, then the initial structure and fixtures can be committed there independently. Do not place the full test corpus inside `ai-security-gate` as a workaround.
