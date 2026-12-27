# ADR-003: Hybrid Persian Retrieval (BM25 + Dense RRF + Rerank) with Active-Version Filter

## Status
Accepted

## Context
Enterprise Persian PDFs/circulars frequently mix Arabic character variants (`ك`/`ي`), optional zero-width non-joiners (نیم‌فاصله), Persian/Arabic digits (`۰-۹`/`٠-٩`), structured tables, and rapidly superseded circulars (`۱۴۰۱` → `۱۴۰۴`).

## Decision
We combine structure-aware clause/table chunking, Persian normalization, sparse `BM25Okapi`, character+word dense cosine similarity, Reciprocal Rank Fusion (`k=60`), clause/table/year reranking, and strict `Active`-only lifecycle filtering.

## Measured Evidence (`eval/run_rag_eval.py`)
Without active-version filtering, improving lexical/hybrid matching *increased* obsolete-circular leakage from **33.3%** to **66.7%** because queries mentioning `۱۴۰۱` matched the deprecated document more strongly. Combining hybrid reranking with lifecycle filtering achieved **MRR 1.000**, **100.0% top-1 page citation accuracy**, and **0.0% superseded leak rate**.
