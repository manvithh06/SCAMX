"""Scan endpoints."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.analyzers.ocr import ALLOWED_CONTENT_TYPES
from app.api.deps import read_limited_upload
from app.core.errors import NotFoundError, ValidationError
from app.core.rate_limit import scan_limit
from app.db.models import Scan, ScanFeedback, ScanIndicator, ExtractedIndicator
from app.db.session import get_db
from app.schemas.common import Page
from app.schemas.scans import (
    AiAnalysisOut,
    AiAnalysisResponse,
    EmailScanRequest,
    EvidenceOut,
    ExplanationOut,
    FeedbackRequest,
    IndicatorRef,
    OcrOut,
    ScanDetail,
    ScanSummary,
    ScreenshotScanResponse,
    TextScanRequest,
    TimelineEventOut,
    TimelineResponse,
    UrlScanRequest,
)
from app.core.config import get_settings
from app.services import ai_analysis, scan_service
from app.services.retention_service import delete_scans
from app.services.timeline_service import build_timeline

router = APIRouter(prefix="/scans", tags=["scans"])

_EML_TYPES = frozenset({"message/rfc822", "text/plain", "application/octet-stream"})


def _to_detail(db: Session, scan: Scan) -> ScanDetail:
    """Serialise a persisted scan into the full investigation report."""
    rows = db.execute(
        select(ScanIndicator, ExtractedIndicator)
        .join(ExtractedIndicator, ScanIndicator.indicator_id == ExtractedIndicator.id)
        .where(ScanIndicator.scan_id == scan.id)
    ).all()

    return ScanDetail(
        id=scan.id,
        created_at=scan.created_at,
        scan_type=scan.scan_type,  # type: ignore[arg-type]
        verdict=scan.verdict,  # type: ignore[arg-type]
        risk_score=scan.risk_score,
        model_confidence=scan.model_confidence,
        heuristic_only=scan.heuristic_only,
        scam_category=scan.scam_category,
        input_preview=scan.input_preview,
        is_demo=scan.is_demo,
        duration_ms=scan.duration_ms,
        model_name=scan.model_name,
        model_version=scan.model_version,
        engine_version=scan.engine_version,
        evidence=[
            EvidenceOut(
                code=e.code,
                label=e.label,
                detail=e.detail,
                kind=e.kind,  # type: ignore[arg-type]
                source=e.source,  # type: ignore[arg-type]
                severity=e.severity,  # type: ignore[arg-type]
                weight=e.weight,
            )
            for e in sorted(
                scan.evidence,
                key=lambda e: (
                    -{"high": 3, "medium": 2, "low": 1, "info": 0}.get(e.severity, 0),
                    -abs(e.weight),
                ),
            )
        ],
        explanation=ExplanationOut(**scan.explanation) if scan.explanation else None,
        analysis_detail=scan.analysis_detail,
        indicators=[
            IndicatorRef(
                id=ind.id,
                kind=ind.kind,
                value=ind.value,
                display_value=ind.display_value,
                relationship_type=link.relationship_type,
                evidence_note=link.evidence_note,
                occurrence_count=ind.occurrence_count,
                worst_verdict=ind.worst_verdict,
            )
            for link, ind in rows
        ],
    )


@router.post(
    "/url",
    dependencies=[Depends(scan_limit)],
    response_model=ScanDetail,
    summary="Scan a URL",
    description=(
        "Passive structural analysis of a URL and its domain. The page is never "
        "fetched: no HTTP request is made to the submitted address."
    ),
)
async def scan_url(
    payload: UrlScanRequest, db: Session = Depends(get_db)
) -> ScanDetail:
    outcome = await scan_service.scan_url(db, payload.url, is_demo=payload.is_demo)
    return _to_detail(db, outcome.scan)


@router.post(
    "/website",
    dependencies=[Depends(scan_limit)],
    response_model=ScanDetail,
    summary="Analyse a website's domain (passive)",
    description=(
        "Domain-level framing of the same passive analysis as /scans/url. SCAMX "
        "does not load the page, so it makes no claim about site content."
    ),
)
async def scan_website(
    payload: UrlScanRequest, db: Session = Depends(get_db)
) -> ScanDetail:
    outcome = await scan_service.scan_url(
        db, payload.url, is_demo=payload.is_demo, website_mode=True
    )
    return _to_detail(db, outcome.scan)


@router.post(
    "/sms",
    response_model=ScanDetail,
    summary="Scan an SMS or chat message",
    dependencies=[Depends(scan_limit)],
)
async def scan_sms(
    payload: TextScanRequest, db: Session = Depends(get_db)
) -> ScanDetail:
    outcome = await scan_service.scan_sms(db, payload.text, is_demo=payload.is_demo)
    return _to_detail(db, outcome.scan)


@router.post(
    "/email",
    dependencies=[Depends(scan_limit)],
    response_model=ScanDetail,
    summary="Scan a pasted email",
    description=(
        "Send the email as text. Pasting the full RFC 822 source (including "
        "headers) additionally enables sender-authenticity analysis: reply-to "
        "mismatch, display-name spoofing, claimed SPF/DKIM/DMARC results and "
        "link-text mismatches. A body-only paste still gets full text analysis. "
        "To upload a .eml file instead, use POST /scans/email/file."
    ),
)
async def scan_email(
    payload: EmailScanRequest, db: Session = Depends(get_db)
) -> ScanDetail:
    outcome = await scan_service.scan_email(db, payload.content, is_demo=payload.is_demo)
    return _to_detail(db, outcome.scan)


@router.post(
    "/email/file",
    dependencies=[Depends(scan_limit)],
    response_model=ScanDetail,
    summary="Scan an uploaded .eml file",
    description=(
        "Multipart upload of an .eml file. The file is parsed in memory; "
        "attachments are never decoded or executed, only their declared names "
        "and content types are reported."
    ),
)
async def scan_email_file(
    request: Request,
    db: Session = Depends(get_db),
    file: UploadFile = File(..., description="An .eml file."),
    is_demo: bool = Form(default=False),
) -> ScanDetail:
    raw = await read_limited_upload(request, file, _EML_TYPES)
    if not raw:
        raise ValidationError("The uploaded file was empty.")
    outcome = await scan_service.scan_email(db, raw, is_demo=is_demo)
    return _to_detail(db, outcome.scan)


@router.post(
    "/screenshot",
    dependencies=[Depends(scan_limit)],
    response_model=ScreenshotScanResponse,
    summary="OCR a screenshot and classify the extracted text",
    description=(
        "Upload a PNG, JPEG or WebP. The response always contains the OCR result. "
        "When text is found it is classified immediately; send the (optionally "
        "corrected) text back via `confirmed_text` to re-run the analysis on text "
        "you have verified. The image is not stored."
    ),
)
async def scan_screenshot(
    request: Request,
    db: Session = Depends(get_db),
    file: UploadFile = File(...),
    confirmed_text: str | None = Form(default=None),
    is_demo: bool = Form(default=False),
) -> ScreenshotScanResponse:
    image_bytes = await read_limited_upload(request, file, ALLOWED_CONTENT_TYPES)
    outcome, ocr = await scan_service.scan_screenshot(
        db,
        image_bytes,
        file.content_type,
        confirmed_text=(confirmed_text or None),
        is_demo=is_demo,
    )

    ocr_out = OcrOut(
        available=ocr.available,
        success=ocr.success,
        text=ocr.text,
        mean_confidence=ocr.mean_confidence,
        languages=list(ocr.languages),
        word_count=ocr.word_count,
        image_format=ocr.image_format,
        width=ocr.width,
        height=ocr.height,
        error=ocr.error,
        unavailable_reason=ocr.unavailable_reason,
        notes=ocr.notes,
    )

    if outcome is None:
        if not ocr.available:
            next_step = (
                "Text extraction is unavailable in this deployment. Paste the "
                "message text into the SMS scanner instead."
            )
        elif ocr.error:
            next_step = "Fix the image problem described in `ocr.error` and retry."
        else:
            next_step = (
                "No text was found in the image. Try a sharper screenshot, or "
                "paste the message into the SMS scanner."
            )
        return ScreenshotScanResponse(ocr=ocr_out, scan=None, next_step=next_step)

    return ScreenshotScanResponse(
        ocr=ocr_out,
        scan=_to_detail(db, outcome.scan),
        next_step=(
            "Review the extracted text. If OCR misread anything, resubmit with "
            "`confirmed_text` to re-analyse the corrected version."
        )
        if confirmed_text is None
        else None,
    )


@router.get("", response_model=Page[ScanSummary], summary="List scans")
async def list_scans(
    db: Session = Depends(get_db),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    scan_type: str | None = Query(default=None),
    verdict: str | None = Query(default=None),
    category: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=200),
    include_demo: bool = Query(default=True),
) -> Page[ScanSummary]:
    conditions = []
    if scan_type:
        conditions.append(Scan.scan_type == scan_type)
    if verdict:
        conditions.append(Scan.verdict == verdict)
    if category:
        conditions.append(Scan.scam_category == category)
    if not include_demo:
        conditions.append(Scan.is_demo.is_(False))
    if search:
        # Parameterised LIKE - never string-concatenated into SQL.
        conditions.append(Scan.input_preview.ilike(f"%{search}%"))

    total = (
        db.scalar(select(func.count()).select_from(Scan).where(*conditions)) or 0
    )
    rows = db.scalars(
        select(Scan)
        .where(*conditions)
        .order_by(Scan.created_at.desc())
        .limit(limit)
        .offset(offset)
    ).all()

    return Page[ScanSummary](
        items=[
            ScanSummary(
                id=s.id,
                created_at=s.created_at,
                scan_type=s.scan_type,  # type: ignore[arg-type]
                verdict=s.verdict,  # type: ignore[arg-type]
                risk_score=s.risk_score,
                model_confidence=s.model_confidence,
                heuristic_only=s.heuristic_only,
                scam_category=s.scam_category,
                input_preview=s.input_preview,
                is_demo=s.is_demo,
                duration_ms=s.duration_ms,
            )
            for s in rows
        ],
        total=total,
        limit=limit,
        offset=offset,
        has_more=offset + len(rows) < total,
    )


@router.get("/{scan_id}", response_model=ScanDetail, summary="Get one investigation")
async def get_scan(scan_id: uuid.UUID, db: Session = Depends(get_db)) -> ScanDetail:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise NotFoundError(f"No scan exists with id {scan_id}.")
    return _to_detail(db, scan)


@router.get(
    "/{scan_id}/timeline",
    response_model=TimelineResponse,
    summary="Chronological record around one investigation",
    description=(
        "Merges, in time order: earlier and later scans in this deployment that "
        "share a domain, link, phone number, address or message template with "
        "this scan; community reports filed and moderated on those indicators; "
        "this scan's own analysis; and feedback on it. Every event is a stored "
        "row. 'First seen' means first seen by this deployment."
    ),
)
async def get_scan_timeline(scan_id: uuid.UUID, db: Session = Depends(get_db)) -> TimelineResponse:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise NotFoundError(f"No scan exists with id {scan_id}.")
    events = build_timeline(db, scan)
    return TimelineResponse(
        scan_id=scan.id,
        events=[TimelineEventOut.model_validate(e, from_attributes=True) for e in events],
        note=(
            "Built only from this deployment's own records. No earlier event means "
            "this deployment had not seen these indicators before - not that they "
            "are new. Shared indicators show reuse, never common ownership."
        ),
    )


@router.post(
    "/{scan_id}/feedback",
    status_code=201,
    summary="Report whether a verdict was correct",
    description=(
        "Feedback is stored for error analysis. It does not retrain any model "
        "automatically and does not change the stored verdict."
    ),
)
async def submit_feedback(
    scan_id: uuid.UUID, payload: FeedbackRequest, db: Session = Depends(get_db)
) -> dict:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise NotFoundError(f"No scan exists with id {scan_id}.")
    db.add(
        ScanFeedback(scan_id=scan.id, verdict=payload.verdict, comment=payload.comment)
    )
    db.commit()
    return {
        "status": "recorded",
        "note": (
            "Thank you. This is stored for error analysis and does not alter the "
            "verdict or retrain a model automatically."
        ),
    }


@router.post(
    "/{scan_id}/ai-analysis",
    dependencies=[Depends(scan_limit)],
    response_model=AiAnalysisResponse,
    summary="AI analyst's written analysis of one investigation",
    description=(
        "Asks the configured LLM (Gemini, Claude or an OpenAI-compatible model) "
        "for a narrative analysis of this scan, grounded in SCAMX's own evidence. "
        "Cached on the scan; pass refresh=true to regenerate. Advisory only: it "
        "never changes the verdict or risk score. When no provider is configured "
        "or the call fails, returns available=false with the reason."
    ),
)
async def get_ai_analysis(
    scan_id: uuid.UUID,
    refresh: bool = Query(False, description="Regenerate even if a cached analysis exists."),
    db: Session = Depends(get_db),
) -> AiAnalysisResponse:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise NotFoundError(f"No scan exists with id {scan_id}.")
    settings = get_settings()
    meta = {
        "provider": settings.llm_provider if settings.llm_configured else None,
        "model": settings.resolved_llm_model if settings.llm_configured else None,
    }

    cached = (scan.explanation or {}).get("ai_analysis")
    if cached and not refresh:
        return AiAnalysisResponse(
            available=True, cached=True, analysis=AiAnalysisOut(**cached), **meta
        )

    try:
        analysis = await ai_analysis.generate(scan)
    except ai_analysis.AiAnalysisUnavailable as exc:
        return AiAnalysisResponse(available=False, reason=str(exc), **meta)

    # Reassign rather than mutate: SQLAlchemy only tracks a JSON column when
    # the attribute itself is replaced.
    explanation = dict(scan.explanation or {})
    explanation["ai_analysis"] = analysis.model_dump()
    scan.explanation = explanation
    db.commit()
    return AiAnalysisResponse(
        available=True, analysis=AiAnalysisOut(**analysis.model_dump()), **meta
    )


@router.delete(
    "/{scan_id}",
    status_code=204,
    # 204 forbids a body. Under `from __future__ import annotations` the
    # `-> None` return hint is the string "None", which FastAPI would otherwise
    # try to build a response model from; setting both explicitly stops that.
    response_model=None,
    response_class=Response,
    summary="Delete a scan and its derived data",
    description=(
        "Permanently removes the scan, its evidence, feedback and indicator "
        "links. Shared indicator nodes are kept while other scans reference "
        "them, with their counts and verdict hints recomputed from the scans "
        "that remain; indicators no other scan references are removed."
    ),
)
async def delete_scan(scan_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    if db.get(Scan, scan_id) is None:
        raise NotFoundError(f"No scan exists with id {scan_id}.")
    delete_scans(db, [scan_id])
