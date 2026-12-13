"""Vector store for RAG over MITRE ATT&CK techniques and past incidents.

Lite profile: hashed bag-of-ngrams embeddings in numpy (no model download, deterministic).
Full profile: pgvector with a real embedding model (see PgVectorStore).
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer


@dataclass
class Doc:
    id: str
    text: str
    meta: dict


class VectorStore:
    def __init__(self, n_features: int = 2**15) -> None:
        self.vec = HashingVectorizer(n_features=n_features, ngram_range=(1, 2), alternate_sign=False, norm="l2",
                                     token_pattern=r"(?u)\b[\w.]+\b")
        self.docs: list[Doc] = []
        self.matrix = None

    def embed(self, texts: list[str]):
        return self.vec.transform(texts)

    def add(self, docs: list[Doc]) -> None:
        self.docs.extend(docs)
        self.matrix = self.embed([d.text for d in self.docs])

    def search(self, query: str, k: int = 5, kind: str | None = None) -> list[tuple[Doc, float]]:
        if self.matrix is None:
            return []
        q = self.embed([query])
        sims = (self.matrix @ q.T).toarray().ravel()
        order = np.argsort(-sims)
        out = []
        for i in order:
            d = self.docs[i]
            if kind and d.meta.get("kind") != kind:
                continue
            out.append((d, float(sims[i])))
            if len(out) == k:
                break
        return out


def load_mitre(store: VectorStore, path: Path) -> int:
    techniques = json.loads(Path(path).read_text())
    docs = [
        Doc(id=t["id"], text=f'{t["id"]} {t["name"]} {t["tactic"]} {t["description"]} {" ".join(t.get("signals", []))}',
            meta={"kind": "mitre", **t})
        for t in techniques
    ]
    store.add(docs)
    return len(docs)


class PgVectorStore:  # pragma: no cover - needs Postgres with pgvector
    DDL = """
    CREATE EXTENSION IF NOT EXISTS vector;
    CREATE TABLE IF NOT EXISTS kb (id TEXT PRIMARY KEY, kind TEXT, text TEXT, meta JSONB, emb vector(384));
    CREATE INDEX IF NOT EXISTS kb_emb ON kb USING hnsw (emb vector_cosine_ops);
    """
    SEARCH = "SELECT id, text, meta, 1 - (emb <=> %s::vector) AS sim FROM kb WHERE kind = %s ORDER BY emb <=> %s::vector LIMIT %s"
