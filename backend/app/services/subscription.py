from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.subscription import Subscription, SubscriptionPlan
from app.models.user import User
from app.services.audit import AuditService


class SubscriptionService:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.audit = AuditService(db)

    async def get_plan_by_slug(self, slug: str) -> Optional[SubscriptionPlan]:
        stmt = select(SubscriptionPlan).where(
            SubscriptionPlan.slug == slug,
            SubscriptionPlan.is_active == True,
        )
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def get_plan_by_id(self, plan_id: uuid.UUID) -> Optional[SubscriptionPlan]:
        return await self.db.get(SubscriptionPlan, plan_id)

    async def get_active_plans(self) -> list[SubscriptionPlan]:
        stmt = (
            select(SubscriptionPlan)
            .where(SubscriptionPlan.is_active == True)
            .order_by(SubscriptionPlan.sort_order)
        )
        result = await self.db.execute(stmt)
        return list(result.scalars().all())

    async def get_user_subscription(self, user_id: uuid.UUID) -> Optional[Subscription]:
        stmt = select(Subscription).where(Subscription.user_id == user_id)
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def get_or_create_subscription(self, user_id: uuid.UUID) -> Subscription:
        sub = await self.get_user_subscription(user_id)
        if sub:
            return sub

        free_plan = await self.get_plan_by_slug("free")
        if not free_plan:
            free_plan = await self._ensure_free_plan()

        sub = Subscription(
            user_id=user_id,
            plan_id=free_plan.id,
            status="active",
            is_active=True,
        )
        self.db.add(sub)
        await self.db.flush()
        return sub

    async def activate_subscription(
        self,
        user_id: uuid.UUID,
        plan_id: uuid.UUID,
        period_days: int = 30,
    ) -> Subscription:
        sub = await self.get_or_create_subscription(user_id)
        plan = await self.get_plan_by_id(plan_id)
        if not plan:
            raise ValueError("Plan not found")

        now = datetime.now(timezone.utc)
        sub.plan_id = plan_id
        sub.status = "active"
        sub.is_active = True
        sub.current_period_start = now
        sub.current_period_end = now + timedelta(days=period_days)
        sub.ended_at = None
        sub.canceled_at = None
        await self.db.flush()

        await self.audit.log(
            user_id=user_id,
            action="subscription.activated",
            resource="subscription",
            resource_id=str(sub.id),
            details={"plan_slug": plan.slug, "plan_id": str(plan_id), "period_days": period_days},
        )

        return sub

    async def check_feature_access(
        self, user_id: uuid.UUID, feature_key: str
    ) -> dict[str, Any]:
        user = await self.db.get(User, user_id)
        if not user:
            return {"feature_key": feature_key, "is_available": False, "error": "User not found"}

        sub = await self.get_or_create_subscription(user_id)
        plan = await self.get_plan_by_id(sub.plan_id)

        if not plan:
            return {"feature_key": feature_key, "is_available": False, "error": "No plan assigned"}

        if sub.status not in ("active", "trialing", "incomplete"):
            return {
                "feature_key": feature_key,
                "is_available": False,
                "plan_required": None,
                "current_plan": plan.slug,
                "reason": f"Subscription status is '{sub.status}'",
            }

        if sub.current_period_end and sub.current_period_end < datetime.now(timezone.utc):
            return {
                "feature_key": feature_key,
                "is_available": False,
                "plan_required": None,
                "current_plan": plan.slug,
                "reason": "Subscription period has ended",
            }

        if plan.features and isinstance(plan.features, dict):
            feature_config = plan.features.get(feature_key)
            if feature_config is not None:
                is_available = bool(feature_config)
                return {
                    "feature_key": feature_key,
                    "is_available": is_available,
                    "current_plan": plan.slug,
                }

        return {
            "feature_key": feature_key,
            "is_available": False,
            "current_plan": plan.slug,
            "reason": "Feature not found in plan",
        }

    async def get_plan_for_subscription(self, sub: Subscription) -> Optional[SubscriptionPlan]:
        return await self.get_plan_by_id(sub.plan_id)

    async def _ensure_free_plan(self) -> SubscriptionPlan:
        stmt = select(SubscriptionPlan).where(SubscriptionPlan.slug == "free")
        result = await self.db.execute(stmt)
        plan = result.scalar_one_or_none()
        if plan:
            return plan

        plan = SubscriptionPlan(
            name="Free",
            slug="free",
            description="Basic threat analysis for personal use",
            price_cents=0,
            currency="usd",
            interval="month",
            is_active=True,
            sort_order=0,
            features={
                "max_scans_per_day": 10,
                "url_analysis": True,
                "domain_analysis": True,
                "ip_analysis": True,
                "file_hash_analysis": True,
                "file_analysis": False,
                "ai_analysis": False,
                "api_access": False,
                "priority_support": False,
                "analysis_history_days": 7,
            },
        )
        self.db.add(plan)

        pro = SubscriptionPlan(
            name="Pro",
            slug="pro",
            description="Advanced threat analysis for professionals",
            price_cents=1999,
            currency="usd",
            interval="month",
            trial_days=14,
            is_active=True,
            sort_order=1,
            features={
                "max_scans_per_day": 200,
                "url_analysis": True,
                "domain_analysis": True,
                "ip_analysis": True,
                "file_hash_analysis": True,
                "file_analysis": True,
                "ai_analysis": True,
                "api_access": True,
                "priority_support": True,
                "analysis_history_days": 90,
            },
        )
        self.db.add(pro)

        await self.db.flush()
        return plan
