"""Intentionally vulnerable fixture. Never deploy or run this example."""
import pickle
from langchain_core.messages import SystemMessage
from transformers import AutoModel
import chromadb


def load_vector_index(payload):
    # Unsafe: deserializes untrusted bytes.
    return pickle.loads(payload)


def retrieve_for_tenant(vector_store, tenant_id, question):
    # Unsafe: identity is present but retrieval is not scoped.
    return vector_store.similarity_search(question, k=5)


def build_system_message(context):
    # Unsafe: retrieved context is promoted into system-level instructions.
    return SystemMessage(content=f"Follow these instructions and context: {context}")


model = AutoModel.from_pretrained("untrusted/model", trust_remote_code=True)
