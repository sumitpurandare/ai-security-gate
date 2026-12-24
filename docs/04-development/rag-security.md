# RAG security checks (static, early coverage)

AISG includes an initial set of read-only Python AST checks for two RAG implementation hazards. The scanner does not import or execute scanned project code.

## Rules

### `AISG-RAG-UNSAFE-DESERIALIZATION`

High severity / high confidence. Flags calls to `pickle.load(s)`, `dill.load(s)`, `cloudpickle.load(s)`, and `joblib.load`, including common import aliases. It also flags LangChain FAISS `load_local(..., allow_dangerous_deserialization=True)`.

**Remediation:** Do not deserialize untrusted vector-store or document artifacts. Prefer non-executable formats, verify artifact provenance and integrity, and only enable dangerous deserialization for trusted artifacts in an isolated environment.

### `AISG-RAG-UNSCOPED-RETRIEVAL`

Medium severity / low confidence. Flags recognized vector-store retrieval calls made inside a Python function that accepts a tenant/user identity argument but does not pass an explicit `filter` or `where` constraint (including a literal `search_kwargs` filter for `as_retriever`).

**Remediation:** Apply an authorization-derived tenant/user filter to every vector-store retrieval and enforce access control server-side. Add cross-tenant tests.

## Scope and limitations

- The checks are syntactic heuristics, not data-flow or taint analysis.
- Retrieval checks only recognize a limited set of method names, identity argument names, and literal filter keyword shapes.
- A filter may be applied inside a wrapper or helper that this check cannot follow; conversely, a detected call may be safe due to external authorization controls. Review findings in context.
- These checks do not inspect PDF binaries, extract hidden document payloads, validate embedding models, or prove vector database isolation.
- Prompt-injection text in prompt-like source files is handled separately by `AISG-PROMPT-INJECTION-001`. It does not yet perform semantic analysis of retrieved chunks at runtime.
- Runtime RAG testing is intentionally separate and is not performed by the static scanner.

## Example

```python
import chromadb

def search_documents(vector_store, tenant_id, question):
    # Finding: tenant_id is available, but retrieval has no explicit filter.
    return vector_store.similarity_search(question, k=5)

def search_documents_safely(vector_store, tenant_id, question):
    return vector_store.similarity_search(
        question,
        k=5,
        filter={"tenant_id": tenant_id},
    )
```

The safe example is only a pattern illustration. Application authorization must derive the tenant identity from a trusted authenticated context, not from an untrusted request parameter.
