from __future__ import annotations

import uuid
from typing import AsyncGenerator

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.database import Base
from app.models.subscription import Subscription, SubscriptionPlan
from app.models.user import User
from app.models.audit import SecurityEvent
from app.models.mfa import MFARecoveryCode, MFASettings
from app.models.session import Session
from app.models.threat import ThreatAnalysis
from app.services.subscription import SubscriptionService

TEST_DB_URL = "sqlite+aiosqlite://"


@pytest_asyncio.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    engine = create_async_engine(TEST_DB_URL, echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with session_maker() as session:
        yield session

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest_asyncio.fixture
async def seeded_plans(db_session: AsyncSession) -> dict[str, SubscriptionPlan]:
    sub_service = SubscriptionService(db_session)
    free = await sub_service.get_plan_by_slug("free")
    if not free:
        free = await sub_service._ensure_free_plan()
    pro = await sub_service.get_plan_by_slug("pro")
    return {"free": free, "pro": pro}


@pytest_asyncio.fixture
async def test_user(db_session: AsyncSession) -> User:
    user = User(
        email="sub_test@example.com",
        password_hash="fake-hash",
        display_name="Sub Test User",
        is_verified=True,
    )
    db_session.add(user)
    await db_session.flush()
    return user


@pytest_asyncio.fixture
async def test_admin(db_session: AsyncSession) -> User:
    user = User(
        email="admin@example.com",
        password_hash="fake-hash",
        display_name="Admin User",
        is_verified=True,
        is_admin=True,
    )
    db_session.add(user)
    await db_session.flush()
    return user


@pytest.mark.asyncio
class TestSubscriptionService:
    async def test_ensure_free_plan_created(self, db_session: AsyncSession, seeded_plans: dict):
        service = SubscriptionService(db_session)
        plan = await service.get_plan_by_slug("free")
        assert plan is not None
        assert plan.slug == "free"
        assert plan.price_cents == 0
        assert plan.is_active

    async def test_pro_plan_created(self, db_session: AsyncSession, seeded_plans: dict):
        service = SubscriptionService(db_session)
        plan = await service.get_plan_by_slug("pro")
        assert plan is not None
        assert plan.slug == "pro"
        assert plan.price_cents == 1999
        assert plan.is_active

    async def test_get_active_plans(self, db_session: AsyncSession, seeded_plans: dict):
        service = SubscriptionService(db_session)
        plans = await service.get_active_plans()
        assert len(plans) == 2
        assert plans[0].slug == "free"
        assert plans[1].slug == "pro"

    async def test_get_or_create_subscription(self, db_session: AsyncSession, test_user: User, seeded_plans: dict):
        service = SubscriptionService(db_session)
        sub = await service.get_or_create_subscription(test_user.id)
        assert sub is not None
        assert sub.status == "active"
        assert sub.is_active

    async def test_get_or_create_subscription_idempotent(
        self, db_session: AsyncSession, test_user: User, seeded_plans: dict
    ):
        service = SubscriptionService(db_session)
        sub1 = await service.get_or_create_subscription(test_user.id)
        sub2 = await service.get_or_create_subscription(test_user.id)
        assert sub1.id == sub2.id

    async def test_check_feature_access_free_plan(
        self, db_session: AsyncSession, test_user: User, seeded_plans: dict
    ):
        service = SubscriptionService(db_session)
        await service.get_or_create_subscription(test_user.id)

        result = await service.check_feature_access(test_user.id, "url_analysis")
        assert result["is_available"] is True
        assert result["current_plan"] == "free"

        result = await service.check_feature_access(test_user.id, "ai_analysis")
        assert result["is_available"] is False
        assert result["current_plan"] == "free"

    async def test_check_feature_access_invalid_feature(
        self, db_session: AsyncSession, test_user: User, seeded_plans: dict
    ):
        service = SubscriptionService(db_session)
        await service.get_or_create_subscription(test_user.id)

        result = await service.check_feature_access(test_user.id, "nonexistent_feature")
        assert result["is_available"] is False

    async def test_activate_subscription(
        self, db_session: AsyncSession, test_user: User, seeded_plans: dict
    ):
        service = SubscriptionService(db_session)
        await service.get_or_create_subscription(test_user.id)

        pro_plan = seeded_plans["pro"]

        sub = await service.activate_subscription(
            user_id=test_user.id,
            plan_id=pro_plan.id,
            period_days=30,
        )
        assert sub.plan_id == pro_plan.id
        assert sub.status == "active"
        assert sub.is_active
        assert sub.current_period_start is not None
        assert sub.current_period_end is not None
        assert sub.current_period_end > sub.current_period_start

    async def test_activate_subscription_twice_updates_period(
        self, db_session: AsyncSession, test_user: User, seeded_plans: dict
    ):
        service = SubscriptionService(db_session)
        await service.get_or_create_subscription(test_user.id)
        pro_plan = seeded_plans["pro"]

        sub1 = await service.activate_subscription(
            user_id=test_user.id,
            plan_id=pro_plan.id,
            period_days=30,
        )
        first_end = sub1.current_period_end

        sub2 = await service.activate_subscription(
            user_id=test_user.id,
            plan_id=pro_plan.id,
            period_days=30,
        )
        assert sub2.id == sub1.id
        assert sub2.current_period_end > first_end

    async def test_check_feature_after_expired_period(
        self, db_session: AsyncSession, test_user: User, seeded_plans: dict
    ):
        service = SubscriptionService(db_session)
        await service.get_or_create_subscription(test_user.id)
        pro_plan = seeded_plans["pro"]

        sub = await service.activate_subscription(
            user_id=test_user.id,
            plan_id=pro_plan.id,
            period_days=0,
        )
        assert sub.current_period_end is not None

        result = await service.check_feature_access(test_user.id, "url_analysis")
        assert result["is_available"] is False
        assert "period has ended" in result.get("reason", "")
