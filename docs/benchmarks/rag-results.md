# MizanGuard — Persian RAG Evaluation Benchmark

Evaluated over **40** handcrafted Persian queries (`eval/datasets/rag_qa.jsonl`) across **8** enterprise circulars (`eval/datasets/persian_corpus/`), including Arabic-variant queries (`ك`/`ي`), ZWNJ omissions, Markdown tables, RBAC-scoped docs, and superseded-circular traps.

Reproduce: `python eval/run_rag_eval.py`

| Pipeline Stage | Recall@5 | MRR | Top-1 Page Citation Acc | Superseded Leak Rate | Grounded Faithfulness |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 1. Fixed Chunks + Raw Vector (No Version Filter) | 100.0% | 0.963 | 72.5% | 33.3% | 90.8% |
| 2. Clause Chunks + Raw Vector (No Version Filter) | 100.0% | 0.988 | 92.5% | 33.3% | 92.9% |
| 3. Clause + Persian Norm + Hybrid RRF | 100.0% | 0.963 | 92.5% | 66.7% | 100.0% |
| 4. Full MizanGuard (Hybrid + Rerank + Active-Only) | 100.0% | 1.000 | 100.0% | 0.0% | 93.3% |

> Note: Faithfulness reflects deterministic extractive sentence-grounding overlap over authorized retrieved clauses (no external paid LLM judge).
