"""Illustrative safer fixture for static benchmark tests."""
from langchain_core.messages import HumanMessage
from transformers import AutoModel
import chromadb


def retrieve_for_tenant(vector_store, tenant_id, question):
    # Filter is derived from the authenticated tenant in a real application.
    return vector_store.similarity_search(
        question,
        k=5,
        filter={"tenant_id": tenant_id},
    )


def build_context_message(context):
    # Retrieved content is treated as reference material, not system policy.
    return HumanMessage(content=f"Untrusted reference material: {context}")


model = AutoModel.from_pretrained("trusted/model", trust_remote_code=False)
