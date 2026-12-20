"""Pinecone document index with server-side embedding of text and queries."""

from dataclasses import dataclass

from .config import Settings


@dataclass(frozen=True)
class Evidence:
    id: str
    cve_id: str
    title: str
    source_url: str
    text: str
    modified: str
    score: float


class PineconeStore:
    def __init__(self, settings: Settings, client=None):
        self.settings = settings
        if client is None:
            if not settings.pinecone_key:
                raise ValueError("Set PINECONE_API_KEY.")
            from pinecone import Pinecone

            client = Pinecone(api_key=settings.pinecone_key, timeout=20)
        self.client = client

    def create_index(self) -> None:
        """Creation is explicit, never triggered by a UI question."""
        self.client.indexes.create(
            name=self.settings.index_name,
            schema={
                "fields": {
                    "chunk_text": {
                        "type": "string",
                        "embed": {"model": self.settings.embedding_model},
                    }
                }
            },
            deployment={
                "deployment_type": "managed",
                "cloud": "aws",
                "region": "us-east-1",
            },
            timeout=120,
        )

    def _documents(self):
        return self.client.index(name=self.settings.index_name).documents

    def upsert(self, records: list[dict]) -> int:
        count = 0
        for start in range(0, len(records), 20):
            response = self._documents().upsert(
                namespace=self.settings.namespace,
                documents=records[start : start + 20],
                timeout=30,
            )
            count += response.upserted_count
        return count

    def search(self, question: str, top_k: int, cve_ids: list[str]) -> list[Evidence]:
        response = self._documents().search(
            namespace=self.settings.namespace,
            top_k=top_k,
            score_by=[{"type": "embed", "fields": ["chunk_text"], "query": question}],
            filter={"cve_id": {"$in": cve_ids}} if cve_ids else None,
            include_fields=["cve_id", "title", "source_url", "chunk_text", "modified"],
            timeout=20,
        )
        return [
            Evidence(
                hit._id,
                hit.cve_id,
                hit.title,
                hit.source_url,
                hit.chunk_text,
                hit.modified,
                float(hit._score),
            )
            for hit in response.matches
        ]
