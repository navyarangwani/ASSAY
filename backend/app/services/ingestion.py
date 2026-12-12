"""Policy upload validation, PyMuPDF text extraction, chunking, and atomic version ingestion."""

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pymupdf
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.models.app_models import Policy, PolicyClause, PolicyVersion
from backend.app.schemas.enums import ClauseCategory
from backend.app.services.storage import store_policy_bytes

MAX_POLICY_BYTES = 10 * 1024 * 1024  # 10 MB

_SECTION_RE = re.compile(r"^\s*(?:Section\s+)?(\d+(?:\.\d+)*)\b[:\-\s]*(.*)$", re.IGNORECASE)
_EXCEPTION_CUES = ("except", "exempt", "waiver", "unless", "notwithstanding")
_DEF_CUES = ("means ", "defined as", "refers to")
_MANUAL_CUES = ("physically inspect", "verbal confirmation", "wet signature", "manual walkthrough")
_AMBIGUOUS_CUES = ("significant", "timely", "appropriate", "reasonable", "adequate", "promptly")


@dataclass(frozen=True)
class ExtractedPage:
    page_number: int
    text: str


@dataclass(frozen=True)
class ChunkedClause:
    page_number: int
    section: str
    raw_text: str
    char_start: int
    char_end: int
    category: ClauseCategory


@dataclass(frozen=True)
class IngestionResult:
    policy_id: str
    policy_version_id: str
    version: int
    sha256: str
    storage_uri: str
    reused: bool
    pages: list[ExtractedPage]
    clauses: list[ChunkedClause]
    coverage_report: dict[str, int]


def extract_document_pages(filename: str, content: bytes) -> list[ExtractedPage]:
    """Extract clean text pages from PDF or UTF-8 text; reject encrypted, bad, or scan PDFs."""
    if not content or len(content) > MAX_POLICY_BYTES:
        raise ValueError("Policy file is empty or exceeds 10 MB limit.")

    lower = filename.lower()
    if lower.endswith(".pdf"):
        if not content.startswith(b"%PDF-"):
            raise ValueError("Invalid PDF signature.")
        doc: Any = None
        try:
            doc = pymupdf.open(stream=content, filetype="pdf")  # type: ignore[no-untyped-call]
            if doc.is_encrypted:
                raise ValueError("Encrypted PDFs are unsupported in V1.")
            pages = [
                ExtractedPage(page_number=idx + 1, text=page.get_text("text") or "")
                for idx, page in enumerate(doc)
            ]
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError(f"Corrupted or unreadable PDF document: {exc}") from exc
        finally:
            if doc is not None:
                doc.close()

        if not any(p.text.strip() for p in pages):
            raise ValueError("Image-only PDF detected; OCR is unsupported in V1.")
        return pages

    if lower.endswith((".txt", ".md")):
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Policy text must be valid UTF-8.") from exc
        if not text.strip():
            raise ValueError("Policy text is empty.")
        return [ExtractedPage(page_number=1, text=text)]

    raise ValueError("Unsupported policy format; upload digitally readable .pdf, .txt, or .md.")


def _classify_clause(text: str) -> ClauseCategory:
    low = text.lower()
    if any(cue in low for cue in _DEF_CUES):
        return ClauseCategory.DEFINITION
    if any(cue in low for cue in _MANUAL_CUES):
        return ClauseCategory.MANUAL_PROCEDURE
    if any(cue in low for cue in _AMBIGUOUS_CUES):
        return ClauseCategory.AMBIGUOUS
    if any(cue in low for cue in _EXCEPTION_CUES) and "must" not in low and "shall" not in low:
        return ClauseCategory.EXCEPTION
    if any(
        modal in low
        for modal in ("must", "shall", "required", "cannot", "prohibited", "not exceed")
    ):
        return ClauseCategory.TESTABLE_CONTROL
    return ClauseCategory.BACKGROUND


def chunk_pages_into_clauses(pages: list[ExtractedPage]) -> list[ChunkedClause]:
    """Chunk pages by sections/paragraphs with exact page-slice offsets for raw_text."""
    clauses: list[ChunkedClause] = []
    current_section = "1"
    for page in pages:
        offset = 0
        raw_blocks = re.split(
            r"\n\s*\n|(?=\n\s*(?:Section\s+)?\d+(?:\.\d+)*\b)", page.text, flags=re.IGNORECASE
        )
        for raw_block in raw_blocks:
            block = raw_block.strip()
            if not block:
                continue
            block_start = page.text.find(block, offset)
            block_end = block_start + len(block)
            offset = block_end

            lines = [ln.strip() for ln in block.splitlines() if ln.strip()]
            first_match = _SECTION_RE.match(lines[0])
            if first_match:
                current_section = first_match.group(1)
                first_nl = block.find("\n")
                body = block[first_nl + 1 :].strip() if first_nl != -1 and len(lines) > 1 else block
            else:
                body = block

            if body:
                body_start = page.text.find(body, block_start)
                if body_start == -1:
                    body_start = block_start
                    body = block
                body_end = body_start + len(body)
                clauses.append(
                    ChunkedClause(
                        page_number=page.page_number,
                        section=current_section,
                        raw_text=body,
                        char_start=body_start,
                        char_end=body_end,
                        category=_classify_clause(body),
                    )
                )
    return clauses


def ingest_policy_document(
    db: Session,
    *,
    workspace_id: str,
    title: str,
    filename: str,
    content: bytes,
    policy_id: str | None = None,
    auto_commit: bool = True,
    storage_root: Path | None = None,
) -> IngestionResult:
    """Validate, hash, store immutable bytes, extract, chunk, and persist a PolicyVersion."""
    digest = hashlib.sha256(content).hexdigest()
    pages = extract_document_pages(filename, content)
    clauses = chunk_pages_into_clauses(pages)

    policy: Policy | None = None
    if policy_id is not None:
        policy = db.execute(
            select(Policy).where(Policy.id == policy_id).with_for_update()
        ).scalar_one_or_none()
        if policy is None or policy.workspace_id != workspace_id:
            raise LookupError(f"Policy {policy_id} not found.")

        existing = (
            db.execute(
                select(PolicyVersion)
                .where(
                    PolicyVersion.policy_id == policy_id,
                    PolicyVersion.workspace_id == workspace_id,
                    PolicyVersion.sha256 == digest,
                )
                .order_by(PolicyVersion.version.desc())
            )
            .scalars()
            .first()
        )
        if existing is not None:
            saved_clauses = (
                db.execute(
                    select(PolicyClause).where(PolicyClause.policy_version_id == existing.id)
                )
                .scalars()
                .all()
            )
            chunk_list = [
                ChunkedClause(
                    page_number=c.page_number,
                    section=c.section,
                    raw_text=c.raw_text,
                    char_start=c.char_start,
                    char_end=c.char_end,
                    category=ClauseCategory(c.category),
                )
                for c in saved_clauses
            ]
            return IngestionResult(
                policy_id=existing.policy_id,
                policy_version_id=existing.id,
                version=existing.version,
                sha256=digest,
                storage_uri=existing.storage_uri,
                reused=True,
                pages=pages,
                clauses=chunk_list,
                coverage_report=_build_coverage(chunk_list),
            )
    else:
        policy = Policy(workspace_id=workspace_id, title=title)
        db.add(policy)
        db.flush()

    max_ver = db.execute(
        select(func.coalesce(func.max(PolicyVersion.version), 0)).where(
            PolicyVersion.policy_id == policy.id
        )
    ).scalar_one()
    next_version = int(max_ver) + 1

    storage_uri, _ = store_policy_bytes(
        workspace_id=workspace_id,
        digest=digest,
        filename=filename,
        content=content,
        root=storage_root,
    )

    pv = PolicyVersion(
        policy_id=policy.id,
        workspace_id=workspace_id,
        version=next_version,
        sha256=digest,
        storage_uri=storage_uri,
        page_count=len(pages),
    )
    db.add(pv)
    db.flush()

    for ch in clauses:
        db.add(
            PolicyClause(
                policy_version_id=pv.id,
                page_number=ch.page_number,
                section=ch.section,
                raw_text=ch.raw_text,
                char_start=ch.char_start,
                char_end=ch.char_end,
                category=ch.category.value,
            )
        )
    db.flush()
    if auto_commit:
        db.commit()

    return IngestionResult(
        policy_id=policy.id,
        policy_version_id=pv.id,
        version=next_version,
        sha256=digest,
        storage_uri=storage_uri,
        reused=False,
        pages=pages,
        clauses=clauses,
        coverage_report=_build_coverage(clauses),
    )


def _build_coverage(clauses: list[ChunkedClause]) -> dict[str, int]:
    counts: dict[str, int] = {cat.value: 0 for cat in ClauseCategory}
    for ch in clauses:
        counts[ch.category.value] += 1
    return counts
