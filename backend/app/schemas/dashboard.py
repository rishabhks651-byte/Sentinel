from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel


class DashboardMetrics(BaseModel):
    total_analyses: int
    analyses_today: int
    analyses_this_week: int
    threats_detected: int
    high_risk_count: int
    medium_risk_count: int
    low_risk_count: int
    ai_analyses_count: int
    ai_usage_today: int
    investigations_count: int
    open_investigations: int
    unread_notifications: int
    analyses_remaining: int
    daily_limit: int
    subscription_tier: str
    provider_health: Optional[dict[str, Any]] = None


class TrendPoint(BaseModel):
    date: str
    count: int


class RiskDistribution(BaseModel):
    level: str
    count: int
    percentage: float


class TypeDistribution(BaseModel):
    input_type: str
    count: int


class DashboardTrends(BaseModel):
    analyses_per_day: list[TrendPoint]
    threats_per_day: list[TrendPoint]
    risk_distribution: list[RiskDistribution]
    type_distribution: list[TypeDistribution]
