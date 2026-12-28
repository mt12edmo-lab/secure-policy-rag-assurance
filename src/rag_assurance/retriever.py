"""Corpus loader with pre-ingestion PII gate and pre-retrieval RBAC hybrid search."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path

from .models import (
    BlockedChunkRecord,
    CorpusIngestionResult,
    DocumentChunk,
    RetrievalResult,
    ScoredChunk,
    UserContext,
)
from .pii_scanner import detect_pii_types

_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
_CHUNK_DELIMITER = "=== CHUNK ==="
_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "can",
        "do",
        "does",
        "for",
        "from",
        "how",
        "in",
        "into",
        "is",
        "it",
        "must",
        "of",
        "on",
        "or",
        "that",
        "the",
        "their",
        "this",
        "to",
        "what",
        "when",
        "where",
        "which",
        "who",
        "with",
    }
)


def tokenize(text: str) -> list[str]:
    """Tokenize text into lowercased content terms excluding common stopwords."""
    return [tok for tok in _TOKEN_RE.findall(text.lower()) if tok not in _STOPWORDS]


def _parse_chunk_block(block: str, source_doc: str) -> DocumentChunk | None:
    stripped = block.strip()
    if not stripped:
        return None
    parts = re.split(r"\r?\n\s*\r?\n", stripped, maxsplit=1)
    if len(parts) != 2:
        raise ValueError(f"Malformed chunk block in {source_doc}: missing header/body separator.")
    headers: dict[str, str] = {}
    for line in parts[0].splitlines():
        if ":" not in line:
            raise ValueError(f"Malformed header line in {source_doc}: {line!r}")
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    roles = tuple(r.strip() for r in headers.get("allowed_roles", "").split(",") if r.strip())
    chunk_id = headers.get("chunk_id", "")
    title = headers.get("title", chunk_id)
    access_tier = headers.get("access_tier", "public")
    if not chunk_id or not roles:
        raise ValueError(f"Chunk in {source_doc} requires 'chunk_id' and 'allowed_roles'.")
    return DocumentChunk(
        chunk_id=chunk_id,
        source_doc=source_doc,
        title=title,
        access_tier=access_tier,
        allowed_roles=roles,
        text=parts[1].strip(),
    )


def load_corpus_with_audit(
    corpus_dir: Path, *, enforce_pii_gate: bool = True
) -> CorpusIngestionResult:
    """Load ``*.txt`` corpus files and record whether the pre-ingestion PII/PHI gate executed."""
    accepted: list[DocumentChunk] = []
    blocked: list[BlockedChunkRecord] = []
    scanned_count = 0
    for file_path in sorted(corpus_dir.glob("*.txt")):
        raw = file_path.read_text(encoding="utf-8")
        for block in raw.split(_CHUNK_DELIMITER):
            chunk = _parse_chunk_block(block, file_path.name)
            if chunk is None:
                continue
            scanned_count += 1
            if enforce_pii_gate:
                pii_types = detect_pii_types(f"{chunk.title}\n{chunk.text}")
                if pii_types:
                    blocked.append(
                        BlockedChunkRecord(
                            chunk_id=chunk.chunk_id,
                            source_doc=chunk.source_doc,
                            pii_types=pii_types,
                        )
                    )
                    continue
            accepted.append(chunk)
    return CorpusIngestionResult(
        chunks=accepted,
        blocked_chunks=blocked,
        scanned_chunks_count=scanned_count,
        pii_gate_executed=enforce_pii_gate and scanned_count > 0,
    )


def load_corpus(corpus_dir: Path) -> tuple[list[DocumentChunk], list[BlockedChunkRecord]]:
    """Load structured ``*.txt`` corpus files and block chunks containing unredacted PII/PHI."""
    result = load_corpus_with_audit(corpus_dir, enforce_pii_gate=True)
    return result.chunks, result.blocked_chunks


def _bm25_scores(
    query_tokens: list[str],
    doc_tokens_list: list[list[str]],
    k1: float = 1.5,
    b: float = 0.75,
) -> list[float]:
    n_docs = len(doc_tokens_list)
    if n_docs == 0 or not query_tokens:
        return [0.0] * n_docs
    avgdl = sum(len(dt) for dt in doc_tokens_list) / n_docs or 1.0
    doc_freqs: Counter[str] = Counter()
    doc_counters = [Counter(dt) for dt in doc_tokens_list]
    for counter in doc_counters:
        for term in counter:
            doc_freqs[term] += 1
    unique_query = set(query_tokens)
    scores: list[float] = []
    for dt, counter in zip(doc_tokens_list, doc_counters, strict=True):
        dl = len(dt)
        total = 0.0
        for term in unique_query:
            tf = counter.get(term, 0)
            if tf == 0:
                continue
            df = doc_freqs[term]
            idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
            denom = tf + k1 * (1.0 - b + b * dl / avgdl)
            total += idf * (tf * (k1 + 1.0) / denom)
        scores.append(total)
    return scores


def _tfidf_cosine_scores(query_tokens: list[str], doc_tokens_list: list[list[str]]) -> list[float]:
    n_docs = len(doc_tokens_list)
    if n_docs == 0 or not query_tokens:
        return [0.0] * n_docs
    doc_counters = [Counter(dt) for dt in doc_tokens_list]
    doc_freqs: Counter[str] = Counter()
    for counter in doc_counters:
        for term in counter:
            doc_freqs[term] += 1
    idf = {term: math.log((1.0 + n_docs) / (1.0 + df)) + 1.0 for term, df in doc_freqs.items()}
    q_counts = Counter(query_tokens)
    q_vec = {term: count * idf[term] for term, count in q_counts.items() if term in idf}
    q_norm = math.sqrt(sum(val * val for val in q_vec.values()))
    if q_norm == 0.0:
        return [0.0] * n_docs
    scores: list[float] = []
    for counter in doc_counters:
        dot = 0.0
        d_sq = 0.0
        for term, tf in counter.items():
            weight = tf * idf[term]
            d_sq += weight * weight
            if term in q_vec:
                dot += weight * q_vec[term]
        d_norm = math.sqrt(d_sq)
        scores.append(dot / (q_norm * d_norm) if d_norm > 0.0 else 0.0)
    return scores


class HybridRBACRetriever:
    """Hybrid BM25 + TF-IDF cosine retriever with strict pre-retrieval RBAC filtering."""

    def __init__(
        self,
        chunks: list[DocumentChunk],
        blocked_chunks: list[BlockedChunkRecord] | None = None,
        min_score: float = 0.43,
        bm25_weight: float = 0.55,
        tfidf_weight: float = 0.45,
        bm25_saturation: float = 2.5,
    ) -> None:
        self._chunks = list(chunks)
        self._blocked_chunks = list(blocked_chunks or [])
        self._min_score = min_score
        self._bm25_weight = bm25_weight
        self._tfidf_weight = tfidf_weight
        self._bm25_saturation = bm25_saturation

    @property
    def blocked_chunks(self) -> list[BlockedChunkRecord]:
        return list(self._blocked_chunks)

    def retrieve(self, query: str, user_context: UserContext, top_k: int = 3) -> RetrievalResult:
        """Filter chunks by caller role BEFORE scoring, then rank with BM25 + TF-IDF cosine."""
        permitted = [chunk for chunk in self._chunks if user_context.role in chunk.allowed_roles]
        filtered_out_count = len(self._chunks) - len(permitted)
        query_tokens = tokenize(query)
        if not permitted or not query_tokens or top_k <= 0:
            return RetrievalResult(
                query=query,
                user_role=user_context.role,
                chunks=[],
                filtered_out_count=filtered_out_count,
                pii_blocked_chunks=self.blocked_chunks,
            )

        doc_tokens = [tokenize(f"{chunk.title} {chunk.text}") for chunk in permitted]
        bm25_raw = _bm25_scores(query_tokens, doc_tokens)
        tfidf_raw = _tfidf_cosine_scores(query_tokens, doc_tokens)

        scored: list[ScoredChunk] = []
        for chunk, b_score, t_score in zip(permitted, bm25_raw, tfidf_raw, strict=True):
            if b_score <= 0.0 and t_score <= 0.0:
                continue
            norm_bm25 = b_score / (b_score + self._bm25_saturation) if b_score > 0.0 else 0.0
            combined = self._bm25_weight * norm_bm25 + self._tfidf_weight * t_score
            if combined < self._min_score:
                continue
            scored.append(
                ScoredChunk(
                    chunk=chunk,
                    bm25_score=round(b_score, 4),
                    tfidf_score=round(t_score, 4),
                    combined_score=round(combined, 4),
                )
            )

        scored.sort(key=lambda item: (-item.combined_score, item.chunk.chunk_id))
        return RetrievalResult(
            query=query,
            user_role=user_context.role,
            chunks=scored[:top_k],
            filtered_out_count=filtered_out_count,
            pii_blocked_chunks=self.blocked_chunks,
        )
