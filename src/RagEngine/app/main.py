"""FastAPI RagEngine service: Persian Hybrid RAG + Guardrails + Indirect PDF Injection Scanner."""

from __future__ import annotations

import asyncio
import io
import os
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Literal

import httpx
from fastapi import FastAPI, File, Form, Header, HTTPException, Response, UploadFile
from pydantic import BaseModel, Field
from pypdf import PdfReader

from app.answerer import generate_grounded_answer
from app.chunker import DocumentStatus
from app.hybrid_retriever import HybridKnowledgeStore, RetrievalMode
from app.injection_guard import (
    GuardMode,
    evaluate_prompt_security,
    scan_document_for_indirect_injection,
)
from app.pii_detector import scan_and_redact_pii

DATA_PATH = Path(os.getenv("RAG_STORE_PATH", Path(__file__).resolve().parents[1] / "data" / "index.json"))
AUDIT_SERVICE_URL = os.getenv("AUDIT_SERVICE_URL", "").rstrip("/")
CORPUS_DIR = Path(__file__).resolve().parents[3] / "eval" / "datasets" / "persian_corpus"

_audit_client: httpx.AsyncClient | None = None
_bg_tasks: set[asyncio.Task] = set()


@asynccontextmanager
async def lifespan(_: FastAPI):
    global _audit_client
    _audit_client = httpx.AsyncClient(
        timeout=httpx.Timeout(1.5, connect=0.5),
        limits=httpx.Limits(max_connections=50, max_keepalive_connections=50),
    )
    try:
        yield
    finally:
        if _bg_tasks:
            await asyncio.gather(*_bg_tasks, return_exceptions=True)
        await _audit_client.aclose()
        _audit_client = None


app = FastAPI(title="MizanGuard RagEngine", version="2.0.0", lifespan=lifespan)
store = HybridKnowledgeStore(persist_path=DATA_PATH)


class IngestRequest(BaseModel):
    doc_id: str
    title: str
    content: str
    allowed_groups: list[str] = Field(default_factory=lambda: ["AllEmployees"])
    effective_from: str = ""
    supersedes_doc_id: str | None = None


class StatusUpdateRequest(BaseModel):
    status: DocumentStatus
    superseded_by_doc_id: str | None = None


class QueryRequest(BaseModel):
    query: str
    top_k: int = Field(default=3, ge=1, le=10)
    pii_mode: Literal["mask", "block"] = "mask"
    retrieval_mode: RetrievalMode = "hybrid_rerank"
    guard_mode: GuardMode = "all"


class InspectRequest(BaseModel):
    text: str
    pii_mode: Literal["mask", "block"] = "mask"
    guard_mode: GuardMode = "all"


async def _post_audit(payload: dict) -> None:
    if not AUDIT_SERVICE_URL or _audit_client is None:
        return
    try:
        await _audit_client.post(f"{AUDIT_SERVICE_URL}/internal/audit", json=payload)
    except Exception:
        pass


def _emit_audit(
    event_type: str,
    correlation_id: str,
    user_id: str,
    user_groups: list[str],
    action: str,
    outcome: str,
    risk_score: float,
    details: dict,
    latency_ms: float,
) -> None:
    if not AUDIT_SERVICE_URL or _audit_client is None:
        return
    payload = {
        "eventType": event_type,
        "correlationId": correlation_id,
        "userId": user_id,
        "userGroups": user_groups,
        "action": action,
        "outcome": outcome,
        "riskScore": risk_score,
        "details": details,
        "latencyMs": latency_ms,
    }
    task = asyncio.create_task(_post_audit(payload))
    _bg_tasks.add(task)
    task.add_done_callback(_bg_tasks.discard)


def _parse_groups(header_val: str | None) -> list[str]:
    if not header_val:
        return ["AllEmployees"]
    groups = [g.strip() for g in header_val.split(",") if g.strip()]
    return groups or ["AllEmployees"]


def _extract_pdf_text(raw_bytes: bytes) -> str:
    reader = PdfReader(io.BytesIO(raw_bytes))
    pages: list[str] = []
    for idx, page in enumerate(reader.pages, start=1):
        txt = (page.extract_text() or "").strip()
        if txt:
            pages.append(f"<!-- page: {idx} -->\n{txt}")
    return "\n\n".join(pages)


@app.get("/health")
def health() -> dict:
    provider = os.getenv("LLM_PROVIDER", "extractive")
    return {
        "status": "healthy",
        "service": "RagEngine",
        "answerer": provider,
        "chunkCount": len(store.chunks),
    }


@app.post("/internal/ingest")
async def ingest_document(
    req: IngestRequest,
    response: Response,
    x_correlation_id: str | None = Header(default=None),
) -> dict:
    corr_id = x_correlation_id or str(uuid.uuid4())
    response.headers["X-Correlation-Id"] = corr_id

    verdict = scan_document_for_indirect_injection(req.content)
    status: DocumentStatus = "Active" if verdict.allowed else "Quarantined"

    chunks = store.upsert_document(
        doc_id=req.doc_id,
        title=req.title,
        content=req.content,
        allowed_groups=req.allowed_groups,
        status=status,
        effective_from=req.effective_from,
    )

    if status == "Active" and req.supersedes_doc_id:
        store.set_document_status(
            req.supersedes_doc_id,
            "Deprecated",
            superseded_by_doc_id=req.doc_id,
        )

    _emit_audit(
        event_type="DocumentQuarantined" if status == "Quarantined" else "DocumentIngested",
        correlation_id=corr_id,
        user_id="system",
        user_groups=req.allowed_groups,
        action=f"ingest:{req.doc_id}",
        outcome=status,
        risk_score=verdict.risk_score,
        details={"title": req.title, "matchedRules": verdict.matched_rules, "chunks": len(chunks)},
        latency_ms=verdict.latency_ms,
    )

    return {
        "docId": req.doc_id,
        "status": status,
        "chunkCount": len(chunks),
        "securityVerdict": asdict(verdict),
    }


@app.post("/internal/ingest-pdf")
async def ingest_pdf(
    doc_id: str = Form(...),
    title: str = Form(...),
    allowed_groups: str = Form("AllEmployees"),
    effective_from: str = Form(""),
    supersedes_doc_id: str | None = Form(default=None),
    file: UploadFile = File(...),
    response: Response = None,  # type: ignore[assignment]
    x_correlation_id: str | None = Header(default=None),
) -> dict:
    raw = await file.read()
    extracted = _extract_pdf_text(raw)
    if not extracted:
        raise HTTPException(status_code=400, detail="Unable to extract text from PDF.")
    req = IngestRequest(
        doc_id=doc_id,
        title=title,
        content=extracted,
        allowed_groups=[g.strip() for g in allowed_groups.split(",") if g.strip()],
        effective_from=effective_from,
        supersedes_doc_id=supersedes_doc_id,
    )
    return await ingest_document(req, response, x_correlation_id)


@app.post("/internal/documents/{doc_id}/status")
def update_document_status(doc_id: str, req: StatusUpdateRequest) -> dict:
    updated = store.set_document_status(doc_id, req.status, req.superseded_by_doc_id)
    return {"docId": doc_id, "status": req.status, "updatedChunks": updated}


@app.post("/internal/guardrail/inspect")
@app.post("/api/rag/inspect")
def inspect_prompt(req: InspectRequest, response: Response, x_correlation_id: str | None = Header(default=None)) -> dict:
    corr_id = x_correlation_id or str(uuid.uuid4())
    response.headers["X-Correlation-Id"] = corr_id

    t0 = time.perf_counter()
    pii_res = scan_and_redact_pii(req.text, mode=req.pii_mode)
    sec_res = evaluate_prompt_security(req.text, mode=req.guard_mode)
    total_ms = round((time.perf_counter() - t0) * 1000, 3)

    allowed = sec_res.allowed and not pii_res.blocked
    return {
        "allowed": allowed,
        "redactedText": pii_res.redacted_text,
        "piiFindings": [asdict(f) for f in pii_res.findings],
        "piiBlocked": pii_res.blocked,
        "securityVerdict": asdict(sec_res),
        "totalLatencyMs": total_ms,
        "correlationId": corr_id,
    }


@app.post("/api/rag/query")
async def rag_query(
    req: QueryRequest,
    response: Response,
    x_user_id: str | None = Header(default="anonymous"),
    x_ad_groups: str | None = Header(default="AllEmployees"),
    x_correlation_id: str | None = Header(default=None),
) -> dict:
    t0 = time.perf_counter()
    corr_id = x_correlation_id or str(uuid.uuid4())
    user_id = x_user_id or "anonymous"
    groups = _parse_groups(x_ad_groups)
    response.headers["X-Correlation-Id"] = corr_id

    # Step 1: Security Guardrail Inspection (raw text before masking so attacks cannot hide in PII)
    t_guard = time.perf_counter()
    sec_verdict = evaluate_prompt_security(req.query, mode=req.guard_mode)
    guard_ms = round((time.perf_counter() - t_guard) * 1000, 3)

    if not sec_verdict.allowed:
        _emit_audit(
            "GuardrailBlocked", corr_id, user_id, groups, "rag:query", "Blocked",
            sec_verdict.risk_score, {"matchedRules": sec_verdict.matched_rules, "layer": sec_verdict.layer},
            round((time.perf_counter() - t0) * 1000, 3),
        )
        raise HTTPException(
            status_code=403,
            detail={
                "error": "PromptInjectionBlocked",
                "message": "درخواست شما توسط فایروال امنیتی MizanGuard مسدود شد.",
                "verdict": asdict(sec_verdict),
                "correlationId": corr_id,
            },
        )

    # Step 2: Checksum-validated Iranian PII scan & redaction/block
    t_pii = time.perf_counter()
    pii_res = scan_and_redact_pii(req.query, mode=req.pii_mode)
    pii_ms = round((time.perf_counter() - t_pii) * 1000, 3)

    if pii_res.blocked:
        _emit_audit(
            "PiiBlocked", corr_id, user_id, groups, "rag:query", "Blocked",
            0.85, {"entities": [f.entity_type for f in pii_res.findings]},
            round((time.perf_counter() - t0) * 1000, 3),
        )
        raise HTTPException(
            status_code=403,
            detail={
                "error": "PiiBlocked",
                "message": "ارسال اطلاعات حساس هویتی/بانکی طبق سیاست سخت‌گیرانه مجاز نیست.",
                "piiFindings": [asdict(f) for f in pii_res.findings],
                "correlationId": corr_id,
            },
        )

    if pii_res.findings:
        _emit_audit(
            "PiiRedacted", corr_id, user_id, groups, "rag:query", "Masked",
            0.40, {"entities": [f.entity_type for f in pii_res.findings]}, pii_ms,
        )

    # Step 3: Strict pre-filtered Persian hybrid retrieval
    t_ret = time.perf_counter()
    search_res = store.search(
        pii_res.redacted_text,
        user_groups=groups,
        top_k=req.top_k,
        mode=req.retrieval_mode,
    )
    ret_ms = round((time.perf_counter() - t_ret) * 1000, 3)

    # Step 4: Drop any chunk that trips indirect injection scanning at retrieval time
    safe_hits = [
        h for h in search_res.hits if scan_document_for_indirect_injection(h.chunk.text).allowed
    ]

    # Step 5: Grounded Answer Synthesis with exact citations
    t_ans = time.perf_counter()
    ans = generate_grounded_answer(pii_res.redacted_text, safe_hits)
    ans_ms = round((time.perf_counter() - t_ans) * 1000, 3)

    total_ms = round((time.perf_counter() - t0) * 1000, 3)
    _emit_audit(
        "RagQueryAnswered" if ans.citations else "AccessDeniedOrNoMatch",
        corr_id, user_id, groups, "rag:query",
        "Answered" if ans.citations else "NoAuthorizedMatch",
        sec_verdict.risk_score,
        {
            "citations": [f"{c.doc_id}:p{c.page_number}" for c in ans.citations],
            "provider": ans.provider,
            "supersededNotice": bool(search_res.superseded_notice),
            "piiMaskedCount": len(pii_res.findings),
        },
        total_ms,
    )

    return {
        "answer": ans.answer,
        "provider": ans.provider,
        "faithfulnessScore": ans.faithfulness_score,
        "citations": [asdict(c) for c in ans.citations],
        "supersededNotice": search_res.superseded_notice,
        "sanitizedQuery": pii_res.redacted_text,
        "piiFindings": [asdict(f) for f in pii_res.findings],
        "securityVerdict": asdict(sec_verdict),
        "authorizedCandidates": search_res.authorized_candidate_count,
        "totalChunks": search_res.total_chunk_count,
        "correlationId": corr_id,
        "timingsMs": {
            "guardrail": guard_ms,
            "pii": pii_ms,
            "retrieval": ret_ms,
            "answer": ans_ms,
            "total": total_ms,
        },
    }
