from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Optional
from uuid import UUID

from pydantic import BaseModel


class SubscriptionPlanResponse(BaseModel):
    id: UUID
    name: str
    slug: str
    description: Optional[str]
    price_cents: int
    currency: str
    interval: str
    trial_days: int
    is_active: bool
    sort_order: int
    features: Optional[Dict[str, Any]]

    model_config = {"from_attributes": True}


class SubscriptionResponse(BaseModel):
    id: UUID
    user_id: UUID
    plan: SubscriptionPlanResponse
    status: str
    current_period_start: Optional[datetime]
    current_period_end: Optional[datetime]
    trial_end: Optional[datetime]
    canceled_at: Optional[datetime]
    ended_at: Optional[datetime]
    grace_period_end: Optional[datetime]
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class FeatureGateResponse(BaseModel):
    feature_key: str
    is_available: bool
    plan_required: Optional[str] = None
    current_plan: Optional[str] = None
