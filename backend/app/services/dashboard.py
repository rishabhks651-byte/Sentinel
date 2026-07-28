from __future__ import annotations

import uuid
from datetime import date, datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import and_, case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.threat import ThreatAnalysis, UsageRecord
from app.models.ai_analysis import AIAnalysis
from app.models.investigation import Investigation
from app.models.notification import Notification
from app.models.user import User
from app.services.threat.service import DAILY_ANALYSIS_LIMITS
from app.services.threat.orchestrator import get_provider_health


class DashboardService:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def get_metrics(self, user_id: uuid.UUID, subscription_tier: str) -> dict[str, Any]:
        today = date.today()
        week_ago = today - timedelta(days=7)

        total_stmt = select(func.count()).where(ThreatAnalysis.user_id == user_id)
        total_result = await self.db.execute(total_stmt)
        total_analyses = total_result.scalar() or 0

        today_stmt = select(func.count()).where(
            and_(
                ThreatAnalysis.user_id == user_id,
                func.date(ThreatAnalysis.created_at) == today,
            )
        )
        today_result = await self.db.execute(today_stmt)
        analyses_today = today_result.scalar() or 0

        week_stmt = select(func.count()).where(
            and_(
                ThreatAnalysis.user_id == user_id,
                func.date(ThreatAnalysis.created_at) >= week_ago,
            )
        )
        week_result = await self.db.execute(week_stmt)
        analyses_this_week = week_result.scalar() or 0

        threats_stmt = select(func.count()).where(
            and_(
                ThreatAnalysis.user_id == user_id,
                ThreatAnalysis.risk_level.in_(["medium", "high", "critical"]),
            )
        )
        threats_result = await self.db.execute(threats_stmt)
        threats_detected = threats_result.scalar() or 0

        high_stmt = select(func.count()).where(
            and_(
                ThreatAnalysis.user_id == user_id,
                ThreatAnalysis.risk_level == "high",
            )
        )
        high_result = await self.db.execute(high_stmt)
        high_risk = high_result.scalar() or 0

        medium_stmt = select(func.count()).where(
            and_(
                ThreatAnalysis.user_id == user_id,
                ThreatAnalysis.risk_level == "medium",
            )
        )
        medium_result = await self.db.execute(medium_stmt)
        medium_risk = medium_result.scalar() or 0

        low_stmt = select(func.count()).where(
            and_(
                ThreatAnalysis.user_id == user_id,
                ThreatAnalysis.risk_level == "low",
            )
        )
        low_result = await self.db.execute(low_stmt)
        low_risk = low_result.scalar() or 0

        ai_count_stmt = select(func.count()).where(
            and_(
                AIAnalysis.user_id == user_id,
            )
        )
        ai_count_result = await self.db.execute(ai_count_stmt)
        ai_analyses_count = ai_count_result.scalar() or 0

        ai_today_stmt = select(func.count()).where(
            and_(
                AIAnalysis.user_id == user_id,
                func.date(AIAnalysis.created_at) == today,
            )
        )
        ai_today_result = await self.db.execute(ai_today_stmt)
        ai_usage_today = ai_today_result.scalar() or 0

        inv_stmt = select(func.count()).where(Investigation.user_id == user_id)
        inv_result = await self.db.execute(inv_stmt)
        investigations_count = inv_result.scalar() or 0

        open_inv_stmt = select(func.count()).where(
            and_(
                Investigation.user_id == user_id,
                Investigation.status == "open",
            )
        )
        open_inv_result = await self.db.execute(open_inv_stmt)
        open_investigations = open_inv_result.scalar() or 0

        notif_stmt = select(func.count()).where(
            and_(
                Notification.user_id == user_id,
                Notification.is_read == False,
            )
        )
        notif_result = await self.db.execute(notif_stmt)
        unread_notifications = notif_result.scalar() or 0

        daily_limit = DAILY_ANALYSIS_LIMITS.get(subscription_tier, 5)
        analyses_remaining = max(0, daily_limit - analyses_today)

        provider_health = get_provider_health()

        return {
            "total_analyses": total_analyses,
            "analyses_today": analyses_today,
            "analyses_this_week": analyses_this_week,
            "threats_detected": threats_detected,
            "high_risk_count": high_risk,
            "medium_risk_count": medium_risk,
            "low_risk_count": low_risk,
            "ai_analyses_count": ai_analyses_count,
            "ai_usage_today": ai_usage_today,
            "investigations_count": investigations_count,
            "open_investigations": open_investigations,
            "unread_notifications": unread_notifications,
            "analyses_remaining": analyses_remaining,
            "daily_limit": daily_limit,
            "subscription_tier": subscription_tier,
            "provider_health": provider_health,
        }

    async def get_trends(
        self,
        user_id: uuid.UUID,
        days: int = 30,
    ) -> dict[str, Any]:
        since = datetime.now(timezone.utc) - timedelta(days=days)
        since_date = since.date()

        analyses_per_day = await self._count_by_date(
            ThreatAnalysis, ThreatAnalysis.created_at, user_id, since_date
        )

        threats_per_day = await self._count_threats_by_date(user_id, since_date)

        risk_distribution = await self._risk_distribution(user_id)

        type_distribution = await self._type_distribution(user_id)

        return {
            "analyses_per_day": analyses_per_day,
            "threats_per_day": threats_per_day,
            "risk_distribution": risk_distribution,
            "type_distribution": type_distribution,
        }

    async def _count_by_date(
        self,
        model: Any,
        date_column: Any,
        user_id: uuid.UUID,
        since_date: date,
    ) -> list[dict[str, Any]]:
        stmt = select(
            func.date(date_column).label("date"),
            func.count().label("count"),
        ).where(
            and_(
                model.user_id == user_id,
                func.date(date_column) >= since_date,
            )
        ).group_by(func.date(date_column)).order_by(func.date(date_column))

        result = await self.db.execute(stmt)
        rows = result.all()
        return [{"date": str(row.date), "count": row.count} for row in rows]

    async def _count_threats_by_date(
        self,
        user_id: uuid.UUID,
        since_date: date,
    ) -> list[dict[str, Any]]:
        stmt = select(
            func.date(ThreatAnalysis.created_at).label("date"),
            func.count().label("count"),
        ).where(
            and_(
                ThreatAnalysis.user_id == user_id,
                ThreatAnalysis.risk_level.in_(["high", "critical", "medium"]),
                func.date(ThreatAnalysis.created_at) >= since_date,
            )
        ).group_by(func.date(ThreatAnalysis.created_at)).order_by(func.date(ThreatAnalysis.created_at))

        result = await self.db.execute(stmt)
        rows = result.all()
        return [{"date": str(row.date), "count": row.count} for row in rows]

    async def _risk_distribution(self, user_id: uuid.UUID) -> list[dict[str, Any]]:
        total_stmt = select(func.count()).where(ThreatAnalysis.user_id == user_id)
        total_result = await self.db.execute(total_stmt)
        total = total_result.scalar() or 1

        stmt = select(
            ThreatAnalysis.risk_level,
            func.count().label("count"),
        ).where(
            ThreatAnalysis.user_id == user_id,
            ThreatAnalysis.risk_level.isnot(None),
        ).group_by(ThreatAnalysis.risk_level)

        result = await self.db.execute(stmt)
        rows = result.all()
        return [
            {
                "level": row.risk_level or "unknown",
                "count": row.count,
                "percentage": round((row.count / total) * 100, 1),
            }
            for row in rows
        ]

    async def _type_distribution(self, user_id: uuid.UUID) -> list[dict[str, Any]]:
        stmt = select(
            ThreatAnalysis.input_type,
            func.count().label("count"),
        ).where(
            ThreatAnalysis.user_id == user_id,
        ).group_by(ThreatAnalysis.input_type)

        result = await self.db.execute(stmt)
        rows = result.all()
        return [
            {"input_type": row.input_type, "count": row.count}
            for row in rows
        ]
