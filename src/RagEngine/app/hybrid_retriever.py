"""Pre-filtered Persian Hybrid Retriever (BM25 + Dense Vector + RRF + Reranker).

CRITICAL SECURITY GUARANTEE:
Access control (``allowed_groups`` intersection) and document lifecycle status
(``status == "Active"``, never ``"Quarantined"``) are strictly enforced as
**pre-filters BEFORE any scoring, fusion, or LLM context construction**.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Literal

import numpy as np
from rank_bm25 import BM25Okapi

from app.chunker import ChunkStrategy, DocumentChunk, DocumentStatus, chunk_document
from app.persian_normalizer import normalize_digits, normalize_persian

RetrievalMode = Literal["vector_raw", "vector_normalized", "hybrid_rrf", "hybrid_rerank"]

_TOKEN_RE = re.compile(r"[\w\u0600-\u06ff]+")
_YEAR_RE = re.compile(r"\b(13\d{2}|14\d{2})\b")
_STOPWORDS = {
    "از", "به", "در", "با", "برای", "که", "این", "آن", "است", "بود", "شد",
    "می", "را", "و", "یا", "تا", "بر", "چه", "چند", "چگونه", "چیست", "کدام",
    "آیا", "دارد", "شود", "باشد", "های", "ها", "یک", "هر", "همه", "کل", "روی",
}


def _tokenize_raw(text: str) -> list[str]:
    return [t.lower() for t in _TOKEN_RE.findall(text)]


def _tokenize_normalized(text: str) -> list[str]:
    norm = normalize_persian(text, strip_zwnj=True).lower()
    tokens = [t for t in _TOKEN_RE.findall(norm) if t not in _STOPWORDS]
    # Also include light suffix-stripped roots for better Persian recall (e.g. مرخصی ها / مدیران / ساعات)
    enriched: list[str] = []
    for tok in tokens:
        enriched.append(tok)
        if len(tok) > 4:
            for suf in ("های", "ها", "ان", "ات", "ترین", "تر"):
                if tok.endswith(suf) and len(tok) - len(suf) >= 3:
                    enriched.append(tok[: -len(suf)])
                    break
    return enriched


def _char_word_features(text: str, *, normalized: bool) -> Counter[str]:
    if normalized:
        processed = normalize_persian(text, strip_zwnj=True).lower()
        tokens = _tokenize_normalized(processed)
    else:
        processed = text.lower()
        tokens = _tokenize_raw(processed)

    feats: Counter[str] = Counter()
    for t in tokens:
        feats[f"w:{t}"] += 1.5
    compact = re.sub(r"\s+", " ", processed).strip()
    for n in (3, 4):
        if len(compact) >= n:
            for i in range(len(compact) - n + 1):
                feats[f"c:{compact[i:i+n]}"] += 0.35
    return feats


def _cosine(a: Counter[str], b: Counter[str], idf: dict[str, float]) -> float:
    if not a or not b:
        return 0.0
    common = set(a) & set(b)
    if not common:
        return 0.0
    dot = sum(a[k] * b[k] * (idf.get(k, 1.0) ** 2) for k in common)
    na = math.sqrt(sum((v * idf.get(k, 1.0)) ** 2 for k, v in a.items()))
    nb = math.sqrt(sum((v * idf.get(k, 1.0)) ** 2 for k, v in b.items()))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


@dataclass
class RetrievalHit:
    chunk: DocumentChunk
    score: float
    bm25_rank: int | None = None
    vector_rank: int | None = None


@dataclass
class SearchResult:
    hits: list[RetrievalHit] = field(default_factory=list)
    superseded_notice: str | None = None
    authorized_candidate_count: int = 0
    total_chunk_count: int = 0


class HybridKnowledgeStore:
    """In-memory + optional JSON-persisted Persian hybrid retrieval store."""

    def __init__(self, persist_path: Path | None = None) -> None:
        self.persist_path = persist_path
        self._chunks: dict[str, DocumentChunk] = {}
        self._doc_meta: dict[str, dict] = {}
        if persist_path and persist_path.exists():
            self._load()

    @property
    def chunks(self) -> list[DocumentChunk]:
        return list(self._chunks.values())

    def upsert_document(
        self,
        doc_id: str,
        title: str,
        content: str,
        allowed_groups: list[str],
        *,
        status: DocumentStatus = "Active",
        effective_from: str = "",
        superseded_by_doc_id: str | None = None,
        strategy: ChunkStrategy = "clause",
    ) -> list[DocumentChunk]:
        # Remove previous chunks of same doc_id
        self._chunks = {cid: c for cid, c in self._chunks.items() if c.doc_id != doc_id}
        new_chunks = chunk_document(
            doc_id=doc_id,
            title=title,
            content=content,
            allowed_groups=allowed_groups,
            status=status,
            effective_from=effective_from,
            superseded_by_doc_id=superseded_by_doc_id,
            strategy=strategy,
        )
        for ch in new_chunks:
            self._chunks[ch.chunk_id] = ch

        self._doc_meta[doc_id] = {
            "doc_id": doc_id,
            "title": title,
            "allowed_groups": list(allowed_groups),
            "status": status,
            "effective_from": effective_from,
            "superseded_by_doc_id": superseded_by_doc_id,
            "years": sorted(set(_YEAR_RE.findall(normalize_digits(f"{title} {effective_from} {doc_id}")))),
        }
        self._save()
        return new_chunks

    def set_document_status(
        self,
        doc_id: str,
        status: DocumentStatus,
        superseded_by_doc_id: str | None = None,
    ) -> int:
        updated = 0
        for ch in self._chunks.values():
            if ch.doc_id == doc_id:
                ch.status = status
                if superseded_by_doc_id is not None:
                    ch.superseded_by_doc_id = superseded_by_doc_id
                updated += 1
        if doc_id in self._doc_meta:
            self._doc_meta[doc_id]["status"] = status
            if superseded_by_doc_id is not None:
                self._doc_meta[doc_id]["superseded_by_doc_id"] = superseded_by_doc_id
        self._save()
        return updated

    def _detect_superseded_notice(self, query: str, user_groups: set[str]) -> str | None:
        q_norm = normalize_digits(normalize_persian(query, strip_zwnj=True))
        q_years = set(_YEAR_RE.findall(q_norm))
        for meta in self._doc_meta.values():
            if meta.get("status") != "Deprecated":
                continue
            allowed = set(meta.get("allowed_groups", []))
            if not (allowed & user_groups):
                continue
            doc_years = set(meta.get("years", []))
            superseded_by = meta.get("superseded_by_doc_id")
            replacement_title = (
                self._doc_meta[superseded_by]["title"]
                if superseded_by and superseded_by in self._doc_meta
                else superseded_by
            )
            if (q_years & doc_years) and replacement_title:
                return (
                    f"توجه: «{meta['title']}» باطل و منسوخ شده است. "
                    f"پاسخ زیر صرفاً بر اساس نسخه معتبر و جایگزین («{replacement_title}») ارائه می‌شود."
                )
        return None

    def search(
        self,
        query: str,
        user_groups: list[str],
        *,
        top_k: int = 5,
        mode: RetrievalMode = "hybrid_rerank",
        include_deprecated: bool = False,
    ) -> SearchResult:
        group_set = {g.strip() for g in user_groups if g.strip()}
        total_count = len(self._chunks)

        # STRICT PRE-FILTER: RBAC + Lifecycle status BEFORE any scoring/ranking
        candidates: list[DocumentChunk] = []
        for ch in self._chunks.values():
            if ch.status == "Quarantined":
                continue
            if ch.status == "Deprecated" and not include_deprecated:
                continue
            if not (set(ch.allowed_groups) & group_set):
                continue
            candidates.append(ch)

        superseded_notice = (
            self._detect_superseded_notice(query, group_set) if not include_deprecated else None
        )

        if not candidates:
            return SearchResult(
                hits=[],
                superseded_notice=superseded_notice,
                authorized_candidate_count=0,
                total_chunk_count=total_count,
            )

        use_normalized = mode != "vector_raw"

        # Compute TF-IDF weights for dense similarity proxy (deterministic, zero external download)
        doc_feats = [
            _char_word_features(
                ch.normalized_text if use_normalized else f"{ch.doc_title} {ch.raw_text}",
                normalized=use_normalized,
            )
            for ch in candidates
        ]
        q_feat = _char_word_features(query, normalized=use_normalized)
        n_docs = len(candidates)
        df: Counter[str] = Counter()
        for feats in doc_feats:
            for k in feats:
                df[k] += 1
        idf = {k: math.log((n_docs + 1) / (v + 1)) + 1.0 for k, v in df.items()}

        vec_scores = np.array([_cosine(q_feat, df_vec, idf) for df_vec in doc_feats], dtype=float)
        vec_order = list(np.argsort(-vec_scores))
        vec_rank_map = {idx: rank + 1 for rank, idx in enumerate(vec_order)}

        if mode in ("vector_raw", "vector_normalized"):
            hits = [
                RetrievalHit(
                    chunk=candidates[idx],
                    score=round(float(vec_scores[idx]), 4),
                    vector_rank=vec_rank_map[idx],
                )
                for idx in vec_order[:top_k]
                if vec_scores[idx] > 0
            ]
            return SearchResult(hits, superseded_notice, len(candidates), total_count)

        # BM25 sparse retrieval over normalized Persian tokens
        corpus_tokens = [_tokenize_normalized(ch.normalized_text) for ch in candidates]
        bm25 = BM25Okapi(corpus_tokens)
        q_tokens = _tokenize_normalized(query)
        bm25_scores = np.array(bm25.get_scores(q_tokens), dtype=float)
        bm25_order = list(np.argsort(-bm25_scores))
        bm25_rank_map = {idx: rank + 1 for rank, idx in enumerate(bm25_order)}

        # Reciprocal Rank Fusion (k=60)
        k_rrf = 60.0
        rrf_scores: dict[int, float] = {}
        for idx in range(len(candidates)):
            rrf_scores[idx] = (1.0 / (k_rrf + vec_rank_map[idx])) + (
                1.0 / (k_rrf + bm25_rank_map[idx])
            )

        if mode == "hybrid_rrf":
            ranked = sorted(rrf_scores.items(), key=lambda item: item[1], reverse=True)
            hits = [
                RetrievalHit(
                    chunk=candidates[idx],
                    score=round(score, 5),
                    bm25_rank=bm25_rank_map[idx],
                    vector_rank=vec_rank_map[idx],
                )
                for idx, score in ranked[:top_k]
                if (bm25_scores[idx] > 0 or vec_scores[idx] > 0)
            ]
            return SearchResult(hits, superseded_notice, len(candidates), total_count)

        # hybrid_rerank: boost exact query token overlap, numeric/year match, and active title match
        q_token_set = set(q_tokens)
        q_years = set(_YEAR_RE.findall(normalize_digits(query)))
        reranked: list[tuple[int, float]] = []
        for idx, ch in enumerate(candidates):
            doc_tok_set = set(corpus_tokens[idx])
            overlap = len(q_token_set & doc_tok_set) / max(1, len(q_token_set))
            title_tok_set = set(_tokenize_normalized(ch.doc_title))
            title_overlap = len(q_token_set & title_tok_set) / max(1, len(q_token_set))
            ch_years = set(_YEAR_RE.findall(normalize_digits(f"{ch.doc_title} {ch.text}")))
            year_boost = 0.10 if (q_years and (q_years & ch_years)) else 0.0
            table_boost = 0.04 if ("|" in ch.text and ("جدول" in q_token_set or "سقف" in q_token_set or "بازه" in q_token_set or "مبلغ" in q_token_set)) else 0.0
            combined = (
                rrf_scores[idx] * 12.0
                + float(vec_scores[idx]) * 0.45
                + overlap * 0.35
                + title_overlap * 0.18
                + year_boost
                + table_boost
            )
            if bm25_scores[idx] > 0 or vec_scores[idx] > 0.02:
                reranked.append((idx, combined))

        reranked.sort(key=lambda item: item[1], reverse=True)
        hits = [
            RetrievalHit(
                chunk=candidates[idx],
                score=round(score, 4),
                bm25_rank=bm25_rank_map[idx],
                vector_rank=vec_rank_map[idx],
            )
            for idx, score in reranked[:top_k]
        ]
        return SearchResult(hits, superseded_notice, len(candidates), total_count)

    def _save(self) -> None:
        if not self.persist_path:
            return
        self.persist_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "doc_meta": self._doc_meta,
            "chunks": [asdict(c) for c in self._chunks.values()],
        }
        self.persist_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    def _load(self) -> None:
        try:
            payload = json.loads(self.persist_path.read_text(encoding="utf-8"))
            self._doc_meta = payload.get("doc_meta", {})
            self._chunks = {
                item["chunk_id"]: DocumentChunk(**item) for item in payload.get("chunks", [])
            }
        except Exception:
            self._doc_meta = {}
            self._chunks = {}
