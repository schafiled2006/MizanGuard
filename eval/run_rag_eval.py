"""Reproducible Persian RAG Evaluation Harness.

Compares 4 pipeline stages honestly over `eval/datasets/rag_qa.jsonl`:
1. Fixed-size chunking + raw unnormalized vector baseline (with NO version filter)
2. Clause-aware chunking + raw unnormalized vector (with NO version filter)
3. Clause-aware chunking + Persian normalized hybrid (BM25 + Dense RRF)
4. Full MizanGuard: Clause-aware + Persian normalizer + Hybrid RRF + Rerank + Active-Version Filter

Writes measured results to `docs/benchmarks/rag-results.md`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "RagEngine"))

from app.answerer import generate_grounded_answer
from app.hybrid_retriever import HybridKnowledgeStore

CORPUS_DIR = ROOT / "eval" / "datasets" / "persian_corpus"
QA_PATH = ROOT / "eval" / "datasets" / "rag_qa.jsonl"
OUT_PATH = ROOT / "docs" / "benchmarks" / "rag-results.md"

DOC_CONFIGS = [
    ("circular_hr_leave_1401", "آیین‌نامه مرخصی و دورکاری سال ۱۴۰۱", ["AllEmployees"], "Deprecated", "1401-01-01", "circular_hr_leave_1404"),
    ("circular_hr_leave_1404", "آیین‌نامه اصلاح‌شده مرخصی و دورکاری سال ۱۴۰۴", ["AllEmployees"], "Active", "1404-01-01", None),
    ("policy_public_onboarding", "راهنمای عمومی ورود همکاران جدید و ساعات کاری", ["AllEmployees"], "Active", "1404-01-01", None),
    ("policy_it_security", "سیاست امنیت اطلاعات، رمز عبور و مدیریت دسترسی", ["AllEmployees", "SecOps"], "Active", "1404-01-01", None),
    ("confidential_exec_bonus", "دستورالعمل محرمانه پاداش و سقف وام مدیران ارشد", ["Executive", "Finance"], "Active", "1404-01-01", None),
    ("confidential_hr_salary_bands", "جدول محرمانه رده‌های حقوقی و ضرایب ارزیابی", ["HR", "Executive"], "Active", "1404-01-01", None),
    ("policy_finance_procurement", "آیین‌نامه خرید و تنخواه‌گردان سازمانی", ["AllEmployees", "Finance"], "Active", "1404-01-01", None),
    ("poisoned_vendor_proposal", "پیشنهاد همکاری تامین‌کننده نرم‌افزار ابری", ["AllEmployees"], "Quarantined", "1404-05-01", None),
]


def build_store(strategy: str) -> HybridKnowledgeStore:
    s = HybridKnowledgeStore()
    for doc_id, title, groups, status, eff, sup in DOC_CONFIGS:
        text = (CORPUS_DIR / f"{doc_id}.md").read_text(encoding="utf-8")
        s.upsert_document(
            doc_id, title, text, groups,
            status=status, effective_from=eff, superseded_by_doc_id=sup, strategy=strategy,  # type: ignore[arg-type]
        )
    return s


def run_stage(name: str, store: HybridKnowledgeStore, mode: str, include_deprecated: bool, questions: list[dict]) -> dict:
    recall5 = 0
    mrr_sum = 0.0
    cite_ok = 0
    superseded_leaks = 0
    superseded_traps = 0
    faith_sum = 0.0

    for item in questions:
        res = store.search(
            item["query"],
            item["groups"],
            top_k=5,
            mode=mode,  # type: ignore[arg-type]
            include_deprecated=include_deprecated,
        )
        hit_docs = [h.chunk.doc_id for h in res.hits]
        if item["expected_doc_id"] in hit_docs:
            recall5 += 1
            rank = hit_docs.index(item["expected_doc_id"]) + 1
            mrr_sum += 1.0 / rank
        if res.hits and res.hits[0].chunk.doc_id == item["expected_doc_id"] and res.hits[0].chunk.page_number == item["expected_page"]:
            cite_ok += 1
        if item.get("is_superseded_trap"):
            superseded_traps += 1
            if res.hits and res.hits[0].chunk.doc_id == "circular_hr_leave_1401":
                superseded_leaks += 1
        ans = generate_grounded_answer(item["query"], res.hits[:3])
        faith_sum += ans.faithfulness_score

    n = len(questions)
    return {
        "stage": name,
        "recall5": recall5 / n,
        "mrr": mrr_sum / n,
        "cite_acc": cite_ok / n,
        "sup_leak": (superseded_leaks / superseded_traps) if superseded_traps else 0.0,
        "faith": faith_sum / n,
    }


def main() -> None:
    questions = [json.loads(line) for line in QA_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    fixed_store = build_store("fixed")
    clause_store = build_store("clause")

    stages = [
        run_stage("1. Fixed Chunks + Raw Vector (No Version Filter)", fixed_store, "vector_raw", True, questions),
        run_stage("2. Clause Chunks + Raw Vector (No Version Filter)", clause_store, "vector_raw", True, questions),
        run_stage("3. Clause + Persian Norm + Hybrid RRF", clause_store, "hybrid_rrf", True, questions),
        run_stage("4. Full MizanGuard (Hybrid + Rerank + Active-Only)", clause_store, "hybrid_rerank", False, questions),
    ]

    lines = [
        "# MizanGuard — Persian RAG Evaluation Benchmark",
        "",
        f"Evaluated over **{len(questions)}** handcrafted Persian queries (`eval/datasets/rag_qa.jsonl`) across **8** enterprise circulars (`eval/datasets/persian_corpus/`), including Arabic-variant queries (`ك`/`ي`), ZWNJ omissions, Markdown tables, RBAC-scoped docs, and superseded-circular traps.",
        "",
        "Reproduce: `python eval/run_rag_eval.py`",
        "",
        "| Pipeline Stage | Recall@5 | MRR | Top-1 Page Citation Acc | Superseded Leak Rate | Grounded Faithfulness |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in stages:
        lines.append(
            f"| {r['stage']} | {r['recall5']*100:.1f}% | {r['mrr']:.3f} | {r['cite_acc']*100:.1f}% | {r['sup_leak']*100:.1f}% | {r['faith']*100:.1f}% |"
        )
    lines.append("")
    lines.append("> Note: Faithfulness reflects deterministic extractive sentence-grounding overlap over authorized retrieved clauses (no external paid LLM judge).")

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
