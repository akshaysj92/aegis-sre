"""Hybrid BM25 + TF-IDF cosine similarity runbook retriever (local RAG).

Zero external vector DB required out of the box, deterministic ranking, and
verifiable document IDs for anti-hallucination citation checks.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,}")
_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "from",
        "into",
        "your",
        "when",
        "then",
        "than",
        "are",
        "was",
        "were",
        "have",
        "has",
        "not",
        "but",
        "all",
        "any",
        "can",
        "use",
        "run",
        "check",
    }
)


def _tokenize(text: str) -> list[str]:
    return [tok for tok in _TOKEN_RE.findall(text.lower()) if tok not in _STOPWORDS]


@dataclass(frozen=True)
class RunbookChunk:
    doc_id: str
    title: str
    path: str
    text: str
    tokens: list[str]
    tf: Counter[str]


@dataclass(frozen=True)
class RetrievedRunbook:
    doc_id: str
    title: str
    path: str
    score: float
    excerpt: str


class RunbookRAG:
    """Indexes Markdown runbooks and retrieves the most relevant playbooks via hybrid scoring."""

    def __init__(self, chunks: list[RunbookChunk]) -> None:
        self.chunks = chunks
        self._doc_count = len(chunks)
        self._avg_len = (
            sum(len(c.tokens) for c in chunks) / self._doc_count if self._doc_count else 1.0
        )
        df: Counter[str] = Counter()
        for chunk in chunks:
            for term in set(chunk.tokens):
                df[term] += 1
        self._idf: dict[str, float] = {
            term: math.log(1.0 + (self._doc_count - freq + 0.5) / (freq + 0.5))
            for term, freq in df.items()
        }

    @classmethod
    def from_directory(cls, runbooks_dir: Path | str) -> RunbookRAG:
        directory = Path(runbooks_dir)
        chunks: list[RunbookChunk] = []
        if directory.exists():
            for path in sorted(directory.glob("*.md")):
                text = path.read_text(encoding="utf-8")
                title = _extract_title(text, fallback=path.stem)
                tokens = _tokenize(f"{title} {path.stem.replace('-', ' ')} {text}")
                chunks.append(
                    RunbookChunk(
                        doc_id=f"rb-{path.stem}",
                        title=title,
                        path=str(path),
                        text=text,
                        tokens=tokens,
                        tf=Counter(tokens),
                    )
                )
        return cls(chunks)

    def retrieve(self, query: str, top_k: int = 3) -> list[RetrievedRunbook]:
        if not self.chunks:
            return []
        q_tokens = _tokenize(query)
        if not q_tokens:
            return []

        q_tf = Counter(q_tokens)
        scored: list[RetrievedRunbook] = []
        for chunk in self.chunks:
            bm25 = self._bm25_score(q_tokens, chunk)
            cosine = self._tfidf_cosine(q_tf, chunk)
            hybrid = round(0.65 * bm25 + 0.35 * (cosine * 10.0), 4)
            if hybrid > 0.0:
                scored.append(
                    RetrievedRunbook(
                        doc_id=chunk.doc_id,
                        title=chunk.title,
                        path=chunk.path,
                        score=hybrid,
                        excerpt=_build_excerpt(chunk.text, q_tokens),
                    )
                )
        scored.sort(key=lambda r: r.score, reverse=True)
        return scored[:top_k]

    def _bm25_score(self, q_tokens: list[str], chunk: RunbookChunk) -> float:
        k1 = 1.5
        b = 0.75
        dl = len(chunk.tokens) or 1
        score = 0.0
        for term in set(q_tokens):
            freq = chunk.tf.get(term, 0)
            if freq == 0:
                continue
            idf = self._idf.get(term, 0.0)
            denom = freq + k1 * (1.0 - b + b * (dl / self._avg_len))
            score += idf * ((freq * (k1 + 1.0)) / denom)
        return score

    def _tfidf_cosine(self, q_tf: Counter[str], chunk: RunbookChunk) -> float:
        dot = 0.0
        q_norm_sq = 0.0
        d_norm_sq = 0.0
        for term, count in q_tf.items():
            w = count * self._idf.get(term, 0.0)
            q_norm_sq += w * w
            d_count = chunk.tf.get(term, 0)
            if d_count:
                dot += w * (d_count * self._idf.get(term, 0.0))
        for term, count in chunk.tf.items():
            w = count * self._idf.get(term, 0.0)
            d_norm_sq += w * w
        if q_norm_sq == 0.0 or d_norm_sq == 0.0:
            return 0.0
        return dot / (math.sqrt(q_norm_sq) * math.sqrt(d_norm_sq))


def _extract_title(text: str, fallback: str) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("# "):
            return stripped[2:].strip()
    return fallback


def _build_excerpt(text: str, q_tokens: list[str], max_chars: int = 240) -> str:
    q_set = set(q_tokens)
    best_line = ""
    best_hits = -1
    for line in text.splitlines():
        cleaned = line.strip().lstrip("#-* ").strip()
        if len(cleaned) < 20:
            continue
        hits = sum(1 for tok in _tokenize(cleaned) if tok in q_set)
        if hits > best_hits:
            best_hits = hits
            best_line = cleaned
    if not best_line:
        best_line = text.strip().replace("\n", " ")
    return best_line[:max_chars] + ("..." if len(best_line) > max_chars else "")
