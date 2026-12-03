"""Simple local keyword retriever over Markdown documents in lab/kb_docs."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re


DEFAULT_KB_DIR = Path(__file__).resolve().parent / "kb_docs"
_WORD_RE = re.compile(r"[a-z0-9]+")


@dataclass(frozen=True)
class DocumentChunk:
    """Represents a single knowledge-base document."""

    name: str
    content: str


def _tokenize(text: str) -> set[str]:
    return set(_WORD_RE.findall(text.lower()))


class LocalKnowledgeBase:
    """Loads Markdown docs from disk and ranks them by token overlap."""

    def __init__(self, docs_dir: Path | None = None) -> None:
        self.docs_dir = docs_dir or DEFAULT_KB_DIR
        self.documents = self._load_documents()

    def _load_documents(self) -> list[DocumentChunk]:
        if not self.docs_dir.exists():
            return []
        docs: list[DocumentChunk] = []
        for path in sorted(self.docs_dir.glob("*.md")):
            docs.append(DocumentChunk(name=path.name, content=path.read_text(encoding="utf-8")))
        return docs

    def search(self, query: str, top_k: int = 2) -> list[DocumentChunk]:
        """Return up to top_k documents matching the query tokens."""
        query_tokens = _tokenize(query)
        if not query_tokens or not self.documents:
            return []

        scored: list[tuple[int, DocumentChunk]] = []
        for doc in self.documents:
            doc_tokens = _tokenize(f"{doc.name} {doc.content}")
            overlap = len(query_tokens & doc_tokens)
            if overlap > 0:
                scored.append((overlap, doc))

        scored.sort(key=lambda item: item[0], reverse=True)
        return [doc for _, doc in scored[:top_k]]
