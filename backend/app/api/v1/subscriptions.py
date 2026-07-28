from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.dependencies import get_current_user
from app.models.user import User
from app.schemas.subscription import (
    FeatureGateResponse,
    SubscriptionPlanResponse,
    SubscriptionResponse,
)
from app.services.subscription import SubscriptionService

router = APIRouter(prefix="/subscriptions", tags=["subscriptions"])


@router.get("/plans", response_model=list[SubscriptionPlanResponse])
async def list_plans(
    db: AsyncSession = Depends(get_db),
):
    sub_service = SubscriptionService(db)
    plans = await sub_service.get_active_plans()
    return plans


@router.get("/current", response_model=SubscriptionResponse)
async def get_current_subscription(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    sub_service = SubscriptionService(db)
    sub = await sub_service.get_or_create_subscription(current_user.id)
    plan = await sub_service.get_plan_for_subscription(sub)
    sub.plan = plan
    return sub


@router.get("/features/{feature_key}", response_model=FeatureGateResponse)
async def check_feature_access(
    feature_key: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    sub_service = SubscriptionService(db)
    result = await sub_service.check_feature_access(current_user.id, feature_key)
    return result
