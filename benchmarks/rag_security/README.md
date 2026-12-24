# RAG Security Benchmark v1

This benchmark is a deterministic regression corpus for AISG's static RAG checks. It contains intentionally vulnerable and safer Python examples.

## Run

From the repository root:

```bash
python -m pytest tests/test_rag_benchmark.py -q
```

## Cases and expected outcomes

| Fixture | Expected finding |
|---|---|
| `vulnerable/rag_app.py` | `AISG-RAG-UNSAFE-DESERIALIZATION` |
| `vulnerable/rag_app.py` | `AISG-RAG-UNSCOPED-RETRIEVAL` |
| `vulnerable/rag_app.py` | `AISG-RAG-UNTRUSTED-SYSTEM-CONTEXT` |
| `vulnerable/rag_app.py` | `AISG-RAG-REMOTE-CODE-EXECUTION` |
| `secure/rag_app.py` | No RAG findings |

The benchmark asserts expected detections and absence of findings in the safer fixture. It reports corpus-level precision and recall using the declared fixture labels. The top-level `benchmarks/` directory is excluded from ordinary scans so intentionally vulnerable fixtures do not fail a repository's own CI gate; benchmark tests scan these fixtures explicitly. The score is a regression signal for this small corpus, not a claim about real-world detection accuracy.

## Safety and limitations

- The fixtures are scanned as text and parsed with Python AST. They are never imported or executed.
- The safer example is illustrative, not a production security guarantee. Tenant identity must come from authenticated server-side context.
- The benchmark currently covers only four explicit static patterns. It does not measure semantic prompt injection, data-flow, wrapper-mediated authorization, runtime access control, or vector database deployment posture.
- Do not execute the vulnerable fixture.
