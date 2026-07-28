from __future__ import annotations

import asyncio
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response, JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.dependencies import get_current_user
from app.core.database import get_db
from app.models.user import User
from app.schemas.report import (
    ReportGenerateRequest,
    SavedReportResponse,
    ReportListResponse,
)
from app.services.report import ReportService

router = APIRouter(prefix="/reports", tags=["reports"])


@router.post("/from-analysis/{analysis_id}", response_model=SavedReportResponse, status_code=status.HTTP_201_CREATED)
async def generate_report(
    analysis_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
    include_ai: bool = Query(default=True),
):
    service = ReportService(db)
    report = await service.generate(
        analysis_id=analysis_id,
        user_id=current_user.id,
        include_ai=include_ai,
    )
    return report


@router.get("/{report_id}", response_model=SavedReportResponse)
async def get_report(
    report_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = ReportService(db)
    report = await service.get_report(report_id, current_user.id)
    return report


@router.get("/{report_id}/pdf")
async def export_report_pdf(
    report_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = ReportService(db)
    report = await service.get_report(report_id, current_user.id)

    html = service.build_pdf_html(report.report_data)

    try:
        from weasyprint import HTML
        loop = asyncio.get_running_loop()
        pdf_bytes = await loop.run_in_executor(None, lambda: HTML(string=html).write_pdf())
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="report-{report_id}.pdf"',
            },
        )
    except ImportError:
        return JSONResponse(
            status_code=503,
            content={"detail": "PDF generation is not available. Please install weasyprint."},
        )


@router.get("/{report_id}/json")
async def export_report_json(
    report_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = ReportService(db)
    report = await service.get_report(report_id, current_user.id)

    json_str = service.build_json_export(report.report_data)
    return Response(
        content=json_str,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="report-{report_id}.json"',
        },
    )


@router.get("/by-analysis/{analysis_id}", response_model=ReportListResponse)
async def list_reports_for_analysis(
    analysis_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = ReportService(db)
    items, total = await service.list_reports(analysis_id, current_user.id)
    return ReportListResponse(
        items=[SavedReportResponse(
            id=r.id,
            analysis_id=r.analysis_id,
            version=r.version,
            evidence_hash=r.evidence_hash,
            generated_at=r.generated_at,
            report_data=None,
        ) for r in items],
        total=total,
    )
