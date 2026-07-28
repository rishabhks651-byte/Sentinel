from __future__ import annotations

from typing import Annotated, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.dependencies import get_current_user_with_subscription
from app.core.database import get_db
from app.models.user import User
from app.schemas.dashboard import DashboardMetrics, DashboardTrends
from app.services.dashboard import DashboardService

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/metrics", response_model=DashboardMetrics)
async def get_dashboard_metrics(
    current_user: Annotated[User, Depends(get_current_user_with_subscription)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = DashboardService(db)
    metrics = await service.get_metrics(
        user_id=current_user.id,
        subscription_tier=current_user.subscription_tier,
    )
    return DashboardMetrics(**metrics)


@router.get("/trends", response_model=DashboardTrends)
async def get_dashboard_trends(
    current_user: Annotated[User, Depends(get_current_user_with_subscription)],
    db: Annotated[AsyncSession, Depends(get_db)],
    days: int = Query(default=30, ge=1, le=365),
):
    service = DashboardService(db)
    trends = await service.get_trends(
        user_id=current_user.id,
        days=days,
    )
    return DashboardTrends(**trends)
