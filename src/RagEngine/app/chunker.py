"""Structure-aware Persian document chunker preserving page numbers, clauses, and tables."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from app.persian_normalizer import normalize_persian

DocumentStatus = Literal["Active", "Deprecated", "Quarantined"]
ChunkStrategy = Literal["fixed", "clause"]

_PAGE_MARKER_RE = re.compile(r"<!--\s*page:\s*(\d+)\s*-->", re.IGNORECASE)
_CLAUSE_HEADING_RE = re.compile(r"^(#{1,3})\s+(.+?)\s*$")
_CLAUSE_LABEL_RE = re.compile(r"(ماده\s*\d+|تبصره\s*\d+|بند\s*\d+)")


@dataclass
class DocumentChunk:
    chunk_id: str
    doc_id: str
    doc_title: str
    page_number: int
    clause_ref: str
    text: str
    normalized_text: str
    allowed_groups: list[str] = field(default_factory=list)
    status: DocumentStatus = "Active"
    superseded_by_doc_id: str | None = None
    effective_from: str = ""
    raw_text: str = ""


def _split_pages(content: str) -> list[tuple[int, str]]:
    """Split markdown/text by explicit page markers; defaults to page 1."""
    matches = list(_PAGE_MARKER_RE.finditer(content))
    if not matches:
        return [(1, content.strip())]

    pages: list[tuple[int, str]] = []
    for idx, match in enumerate(matches):
        page_num = int(match.group(1))
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(content)
        page_text = content[start:end].strip()
        if page_text:
            pages.append((page_num, page_text))
    return pages or [(1, content.strip())]


def _extract_clause_ref(heading_text: str, fallback: str) -> str:
    m = _CLAUSE_LABEL_RE.search(normalize_persian(heading_text))
    if m:
        return heading_text.strip()
    return fallback


def chunk_document(
    doc_id: str,
    title: str,
    content: str,
    allowed_groups: list[str],
    *,
    status: DocumentStatus = "Active",
    effective_from: str = "",
    superseded_by_doc_id: str | None = None,
    strategy: ChunkStrategy = "clause",
    fixed_chunk_size: int = 240,
) -> list[DocumentChunk]:
    """Chunk a Persian document using either naive fixed windows or clause/table-aware blocks."""
    chunks: list[DocumentChunk] = []
    norm_groups = [g.strip() for g in allowed_groups if g.strip()]

    if strategy == "fixed":
        plain = re.sub(r"\s+", " ", _PAGE_MARKER_RE.sub("", content)).strip()
        if not plain:
            return []
        stride = max(120, fixed_chunk_size - 40)
        idx = 0
        pos = 0
        while pos < len(plain):
            piece = plain[pos : pos + fixed_chunk_size].strip()
            if piece:
                chunks.append(
                    DocumentChunk(
                        chunk_id=f"{doc_id}:f{idx}",
                        doc_id=doc_id,
                        doc_title=title,
                        page_number=1,
                        clause_ref="قطعه ثابت",
                        text=piece,
                        raw_text=piece,
                        normalized_text=normalize_persian(f"{title} {piece}", strip_zwnj=True),
                        allowed_groups=list(norm_groups),
                        status=status,
                        superseded_by_doc_id=superseded_by_doc_id,
                        effective_from=effective_from,
                    )
                )
                idx += 1
            pos += stride
        return chunks

    # Structure-aware mode: keep each clause/heading + Markdown table intact
    chunk_index = 0
    for page_num, page_text in _split_pages(content):
        current_clause = f"صفحه {page_num}"
        buffer: list[str] = []

        def flush() -> None:
            nonlocal chunk_index
            body = "\n".join(buffer).strip()
            if not body:
                return
            # Skip standalone doc title lines with zero body
            if body.startswith("# ") and "\n" not in body:
                return
            chunks.append(
                DocumentChunk(
                    chunk_id=f"{doc_id}:p{page_num}:c{chunk_index}",
                    doc_id=doc_id,
                    doc_title=title,
                    page_number=page_num,
                    clause_ref=current_clause,
                    text=body,
                    raw_text=body,
                    normalized_text=normalize_persian(
                        f"{title} {current_clause} {body}", strip_zwnj=True
                    ),
                    allowed_groups=list(norm_groups),
                    status=status,
                    superseded_by_doc_id=superseded_by_doc_id,
                    effective_from=effective_from,
                )
            )
            chunk_index += 1

        for line in page_text.splitlines():
            heading = _CLAUSE_HEADING_RE.match(line)
            if heading:
                hashes, heading_title = heading.group(1), heading.group(2)
                if len(hashes) >= 2:
                    flush()
                    buffer = [heading_title]
                    current_clause = _extract_clause_ref(heading_title, current_clause)
                else:
                    # Top-level document title — flush any prior buffer and move on
                    flush()
                    buffer = []
                continue
            buffer.append(line)

        flush()

    return chunks
