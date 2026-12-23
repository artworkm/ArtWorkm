
import os
import uuid

from functools import lru_cache
from qdrant_client import QdrantClient
from qdrant_client.models import Distance, VectorParams, PointStruct

from .embed import embed

COLLECTION = "security_knowledge"
DIM = 768  # Size of nomic-embed-text vectors
ORG_COLLECTION = "org_knowledge"


@lru_cache
def get_client() -> QdrantClient:
    return QdrantClient(
        url=os.getenv("QDRANT_URL", "http://localhost:6333")
    )


def ensure_collection():
    c = get_client()

    if not c.collection_exists(COLLECTION):
        c.create_collection(
            COLLECTION,
            vectors_config=VectorParams(
                size=DIM,
                distance=Distance.COSINE
            )
        )

        c.create_payload_index(
            COLLECTION,
            "kind",
            "keyword"
        )

def ensure_org_collection():
    c = get_client()

    if not c.collection_exists(ORG_COLLECTION):
        c.create_collection(
            ORG_COLLECTION,
            vectors_config=VectorParams(
                size=DIM,
                distance=Distance.COSINE
            )
        )

    # Check the existing collection schema as well.
    collection_info = c.get_collection(ORG_COLLECTION)
    payload_schema = collection_info.payload_schema or {}

    if "org_id" not in payload_schema:
        c.create_payload_index(
            collection_name=ORG_COLLECTION,
            field_name="org_id",
            field_schema="integer"
        )
    elif payload_schema["org_id"].data_type != "integer":
        raise RuntimeError(
            "The org_id payload index must have integer type."
        )
def make_id(*parts) -> str:
    """Same input produces the same ID, preventing duplicate points."""
    return str(
        uuid.uuid5(
            uuid.NAMESPACE_URL,
            "|".join(map(str, parts))
        )
    )


def upsert_chunks(chunks: list[dict], batch: int = 32):
    """
    Each chunk contains:
    {
        "key": str,
        "source": str,
        "text": str,
        "meta": dict
    }
    """
    c = get_client()

    for i in range(0, len(chunks), batch):
        b = chunks[i:i + batch]

        vectors = embed([x["text"] for x in b])

        c.upsert(
            COLLECTION,
            points=[
                PointStruct(
                    id=make_id(x["source"], x["key"]),
                    vector=v,
                    payload={
                        "text": x["text"],
                        "source": x["source"],
                        **x["meta"]
                    }
                )
                for x, v in zip(b, vectors)
            ]
        )

        print(f"  stored {min(i + batch, len(chunks))}/{len(chunks)}")
def upsert_org_chunks(org_id: int, chunks: list[dict], batch: int = 32):
    """
    Store organization-specific knowledge.

    Every point is tagged with its organization ID.
    Organization ID is also included in the point ID
    to prevent collisions between organizations.
    """
    if org_id <= 0:
        raise ValueError("org_id must be a positive integer")

    if batch <= 0:
        raise ValueError("batch must be a positive integer")

    ensure_org_collection()
    c = get_client()

    for i in range(0, len(chunks), batch):
        b = chunks[i:i + batch]

        vectors = embed([x["text"] for x in b])

        c.upsert(
            ORG_COLLECTION,
            points=[
                PointStruct(
                    id=make_id(org_id, x["source"], x["key"]),
                    vector=v,
                    payload={
                        "text": x["text"],
                        "source": x["source"],
                        **x["meta"],
                        "org_id": org_id
                    }
                )
                for x, v in zip(b, vectors)
            ]
        )

        print(f"  stored {min(i + batch, len(chunks))}/{len(chunks)}")