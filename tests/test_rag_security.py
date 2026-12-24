from aisg.scanner import scan_path


def _rag_rule_ids(tmp_path, source: str) -> set[str]:
    (tmp_path / "rag_app.py").write_text(source, encoding="utf-8")
    return {finding["rule_id"] for finding in scan_path(tmp_path)}


def test_rag_pickle_deserialization_is_flagged(tmp_path):
    ids = _rag_rule_ids(
        tmp_path,
        "import pickle as serializer\n"
        "def load_index(payload):\n"
        "    return serializer.loads(payload)\n",
    )
    assert "AISG-RAG-UNSAFE-DESERIALIZATION" in ids


def test_rag_direct_deserialization_import_is_flagged(tmp_path):
    ids = _rag_rule_ids(
        tmp_path,
        "from pickle import load as deserialize\n"
        "def load_document(handle):\n"
        "    return deserialize(handle)\n",
    )
    assert "AISG-RAG-UNSAFE-DESERIALIZATION" in ids


def test_faiss_dangerous_deserialization_is_flagged(tmp_path):
    ids = _rag_rule_ids(
        tmp_path,
        "from langchain_community.vectorstores import FAISS\n"
        "def load_index(path):\n"
        "    return FAISS.load_local(path, embeddings, allow_dangerous_deserialization=True)\n",
    )
    assert "AISG-RAG-UNSAFE-DESERIALIZATION" in ids


def test_faiss_safe_deserialization_setting_is_not_flagged(tmp_path):
    ids = _rag_rule_ids(
        tmp_path,
        "from langchain_community.vectorstores import FAISS\n"
        "def load_index(path):\n"
        "    return FAISS.load_local(path, embeddings, allow_dangerous_deserialization=False)\n",
    )
    assert "AISG-RAG-UNSAFE-DESERIALIZATION" not in ids


def test_rag_retrieval_without_tenant_filter_is_flagged(tmp_path):
    ids = _rag_rule_ids(
        tmp_path,
        "import chromadb\n"
        "def search_documents(vector_store, tenant_id, question):\n"
        "    return vector_store.similarity_search(question, k=5)\n",
    )
    assert "AISG-RAG-UNSCOPED-RETRIEVAL" in ids


def test_rag_retrieval_with_tenant_filter_is_not_flagged(tmp_path):
    ids = _rag_rule_ids(
        tmp_path,
        "import chromadb\n"
        "def search_documents(vector_store, tenant_id, question):\n"
        "    return vector_store.similarity_search(question, k=5, filter={\"tenant_id\": tenant_id})\n",
    )
    assert "AISG-RAG-UNSCOPED-RETRIEVAL" not in ids


def test_rag_retriever_search_kwargs_filter_is_not_flagged(tmp_path):
    ids = _rag_rule_ids(
        tmp_path,
        "import langchain\n"
        "def build_retriever(vector_store, user_id):\n"
        "    return vector_store.as_retriever(search_kwargs={\"filter\": {\"user_id\": user_id}})\n",
    )
    assert "AISG-RAG-UNSCOPED-RETRIEVAL" not in ids


def test_non_rag_query_is_not_flagged_for_missing_tenant_filter(tmp_path):
    ids = _rag_rule_ids(
        tmp_path,
        "def search_documents(database, tenant_id, question):\n"
        "    return database.query(question)\n",
    )
    assert "AISG-RAG-UNSCOPED-RETRIEVAL" not in ids


def test_malformed_python_does_not_crash_rag_scanner(tmp_path):
    ids = _rag_rule_ids(tmp_path, "import chromadb\ndef broken(:\n")
    assert "AISG-RAG-UNSAFE-DESERIALIZATION" not in ids
    assert "AISG-RAG-UNSCOPED-RETRIEVAL" not in ids


def test_retrieved_context_in_system_message_is_flagged(tmp_path):
    ids = _rag_rule_ids(
        tmp_path,
        "from langchain_core.messages import SystemMessage\\n"
        "def make_system_message(context):\\n"
        "    return SystemMessage(content=f\"Use this context: {context}\")\\n",
    )
    assert "AISG-RAG-UNTRUSTED-SYSTEM-CONTEXT" in ids


def test_context_placeholder_in_system_prompt_template_is_flagged(tmp_path):
    ids = _rag_rule_ids(
        tmp_path,
        "from langchain_core.prompts import ChatPromptTemplate\\n"
        "prompt = ChatPromptTemplate.from_messages([(\"system\", \"Answer using {context}\")])\\n",
    )
    assert "AISG-RAG-UNTRUSTED-SYSTEM-CONTEXT" in ids


def test_retrieved_context_in_user_message_is_not_flagged(tmp_path):
    ids = _rag_rule_ids(
        tmp_path,
        "from langchain_core.messages import HumanMessage\\n"
        "def make_user_message(context):\\n"
        "    return HumanMessage(content=f\"Reference material: {context}\")\\n",
    )
    assert "AISG-RAG-UNTRUSTED-SYSTEM-CONTEXT" not in ids


def test_trust_remote_code_true_is_flagged(tmp_path):
    ids = _rag_rule_ids(
        tmp_path,
        "from transformers import AutoModel\\n"
        "model = AutoModel.from_pretrained(\"org/model\", trust_remote_code=True)\\n",
    )
    assert "AISG-RAG-REMOTE-CODE-EXECUTION" in ids


def test_trust_remote_code_false_is_not_flagged(tmp_path):
    ids = _rag_rule_ids(
        tmp_path,
        "from transformers import AutoModel\\n"
        "model = AutoModel.from_pretrained(\"org/model\", trust_remote_code=False)\\n",
    )
    assert "AISG-RAG-REMOTE-CODE-EXECUTION" not in ids
