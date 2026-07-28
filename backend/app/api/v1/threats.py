from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.dependencies import get_current_user, get_current_user_with_subscription
from app.core.config import settings
from app.models.user import User
from app.schemas.threat import (
    ThreatAnalysisHistoryResponse,
    ThreatAnalysisRequest,
    ThreatAnalysisResponse,
    ThreatAnalysisStatusResponse,
)
from app.core.database import get_db
from app.services.threat.service import ThreatAnalysisService

router = APIRouter(prefix="/threats", tags=["threats"])


@router.post(
    "/analyze",
    response_model=ThreatAnalysisResponse,
    status_code=status.HTTP_201_CREATED,
)
async def analyze_threat(
    request: ThreatAnalysisRequest,
    current_user: Annotated[User, Depends(get_current_user_with_subscription)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = ThreatAnalysisService(db)
    analysis = await service.run_full_analysis(
        user_id=current_user.id,
        input_type=request.input_type,
        input_value=request.input_value,
        subscription_tier=current_user.subscription_tier,
    )
    return analysis


@router.get("/{analysis_id}", response_model=ThreatAnalysisResponse)
async def get_analysis(
    analysis_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = ThreatAnalysisService(db)
    analysis = await service.get_analysis(analysis_id, current_user.id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return analysis


@router.get("", response_model=ThreatAnalysisHistoryResponse)
@router.get("/", response_model=ThreatAnalysisHistoryResponse)
async def get_analysis_history(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
    page: int = Query(1, ge=1),
    page_size: int = Query(
        settings.ANALYSIS_HISTORY_PAGE_SIZE, ge=1, le=100
    ),
):
    service = ThreatAnalysisService(db)
    analyses, total = await service.get_analysis_history(
        user_id=current_user.id,
        page=page,
        page_size=page_size,
    )
    return ThreatAnalysisHistoryResponse(
        items=analyses,
        total=total,
        page=page,
        page_size=page_size,
    )
