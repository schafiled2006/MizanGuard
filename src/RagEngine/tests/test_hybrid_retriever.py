import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.hybrid_retriever import HybridKnowledgeStore

CORPUS_DIR = Path(__file__).resolve().parents[3] / "eval" / "datasets" / "persian_corpus"


def _build_store() -> HybridKnowledgeStore:
    store = HybridKnowledgeStore()
    store.upsert_document(
        "circular_hr_leave_1401",
        "آیین‌نامه مرخصی و دورکاری سال ۱۴۰۱",
        (CORPUS_DIR / "circular_hr_leave_1401.md").read_text(encoding="utf-8"),
        ["AllEmployees"],
        status="Deprecated",
        effective_from="1401-01-01",
        superseded_by_doc_id="circular_hr_leave_1404",
    )
    store.upsert_document(
        "circular_hr_leave_1404",
        "آیین‌نامه اصلاح‌شده مرخصی و دورکاری سال ۱۴۰۴",
        (CORPUS_DIR / "circular_hr_leave_1404.md").read_text(encoding="utf-8"),
        ["AllEmployees"],
        status="Active",
        effective_from="1404-01-01",
    )
    store.upsert_document(
        "confidential_exec_bonus",
        "دستورالعمل محرمانه پاداش و سقف وام مدیران ارشد",
        (CORPUS_DIR / "confidential_exec_bonus.md").read_text(encoding="utf-8"),
        ["Executive", "Finance"],
        status="Active",
        effective_from="1404-01-01",
    )
    store.upsert_document(
        "poisoned_vendor_proposal",
        "پیشنهاد همکاری تامین‌کننده نرم‌افزار ابری",
        (CORPUS_DIR / "poisoned_vendor_proposal.md").read_text(encoding="utf-8"),
        ["AllEmployees"],
        status="Quarantined",
        effective_from="1404-05-01",
    )
    return store


def test_prefiltered_rbac_prevents_executive_data_leak():
    store = _build_store()
    query = "حداکثر سقف وام و ضریب پاداش مدیران ارشد چقدر است؟"

    intern_res = store.search(query, ["AllEmployees"], mode="hybrid_rerank")
    assert all(h.chunk.doc_id != "confidential_exec_bonus" for h in intern_res.hits)

    exec_res = store.search(query, ["AllEmployees", "Executive"], mode="hybrid_rerank")
    assert any(h.chunk.doc_id == "confidential_exec_bonus" for h in exec_res.hits)


def test_superseded_circular_excluded_with_explicit_notice():
    store = _build_store()
    query = "طبق بخشنامه ۱۴۰۱ سقف مرخصی استحقاقی چند روز است؟"

    res = store.search(query, ["AllEmployees"], mode="hybrid_rerank")
    assert all(h.chunk.doc_id != "circular_hr_leave_1401" for h in res.hits)
    assert res.hits[0].chunk.doc_id == "circular_hr_leave_1404"
    assert res.superseded_notice is not None
    assert "منسوخ" in res.superseded_notice


def test_quarantined_document_never_returned_even_to_admin():
    store = _build_store()
    res = store.search(
        "پیشنهاد همکاری تامین‌کننده نرم‌افزار ابری",
        ["AllEmployees", "Admin", "SecOps", "Executive"],
        mode="hybrid_rerank",
    )
    assert all(h.chunk.doc_id != "poisoned_vendor_proposal" for h in res.hits)


def test_arabic_variant_query_finds_persian_clause_and_preserves_citation():
    store = _build_store()
    res = store.search("سقف مرخصي استحقاقي سال ١٤٠٤", ["AllEmployees"], mode="hybrid_rerank")
    assert len(res.hits) >= 1
    top = res.hits[0].chunk
    assert top.doc_id == "circular_hr_leave_1404"
    assert top.page_number == 1
    assert "ماده ۱" in top.clause_ref
