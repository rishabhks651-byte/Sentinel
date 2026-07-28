from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.dependencies import get_current_user, get_current_user_with_subscription
from app.models.user import User
from app.schemas.ai_analysis import AIAnalysisResponse
from app.services.threat.ai_service import AIAnalysisService
from app.services.threat.service import ThreatAnalysisService

router = APIRouter(prefix="/threats/{analysis_id}/ai", tags=["ai-analysis"])


@router.post(
    "",
    response_model=AIAnalysisResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_ai_analysis(
    analysis_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user_with_subscription)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    threat_service = ThreatAnalysisService(db)
    analysis = await threat_service.get_analysis(analysis_id, current_user.id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Threat analysis not found")

    ai_service = AIAnalysisService(db)
    result = await ai_service.run_ai_analysis(
        user_id=current_user.id,
        threat_analysis_id=analysis_id,
        subscription_tier=current_user.subscription_tier,
    )
    return result


@router.get("", response_model=AIAnalysisResponse)
async def get_ai_analysis(
    analysis_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    ai_service = AIAnalysisService(db)
    result = await ai_service.get_ai_analysis_for_threat(
        threat_analysis_id=analysis_id,
        user_id=current_user.id,
    )
    if not result:
        raise HTTPException(status_code=404, detail="AI analysis not found")
    return result
