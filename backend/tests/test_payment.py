from __future__ import annotations

import uuid
from typing import AsyncGenerator

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.database import Base
from app.models.subscription import PaymentRecord, PaymentStatus, SubscriptionPlan
from app.models.user import User
from app.models.audit import SecurityEvent
from app.models.mfa import MFARecoveryCode, MFASettings
from app.models.session import Session
from app.models.threat import ThreatAnalysis
from app.services.payment import PaymentService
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
async def test_user(db_session: AsyncSession) -> User:
    user = User(
        email="pay_test@example.com",
        password_hash="fake-hash",
        display_name="Pay Test User",
        is_verified=True,
    )
    db_session.add(user)
    await db_session.flush()
    return user


@pytest_asyncio.fixture
async def test_admin(db_session: AsyncSession) -> User:
    user = User(
        email="admin_pay@example.com",
        password_hash="fake-hash",
        display_name="Admin User",
        is_verified=True,
        is_admin=True,
    )
    db_session.add(user)
    await db_session.flush()
    return user


@pytest_asyncio.fixture
async def seeded_plans(db_session: AsyncSession) -> dict[str, SubscriptionPlan]:
    sub_service = SubscriptionService(db_session)
    free = await sub_service.get_plan_by_slug("free")
    if not free:
        free = await sub_service._ensure_free_plan()
    pro = await sub_service.get_plan_by_slug("pro")
    return {"free": free, "pro": pro}


@pytest.mark.asyncio
class TestPaymentService:
    async def test_create_payment(
        self, db_session: AsyncSession, test_user: User, seeded_plans: dict
    ):
        service = PaymentService(db_session)
        record = await service.create_payment(
            user_id=test_user.id,
            plan_slug="pro",
            utr="TESTUTR123456",
            payment_method="bank_transfer",
        )
        assert record is not None
        assert record.utr == "TESTUTR123456"
        assert record.status == PaymentStatus.UNDER_REVIEW.value
        assert record.amount_cents == 1999
        assert record.user_id == test_user.id
        assert record.expires_at is not None

    async def test_create_payment_duplicate_utr(
        self, db_session: AsyncSession, test_user: User, seeded_plans: dict
    ):
        service = PaymentService(db_session)
        await service.create_payment(
            user_id=test_user.id,
            plan_slug="pro",
            utr="DUPUTR123456",
        )
        with pytest.raises(ValueError, match="UTR already submitted"):
            await service.create_payment(
                user_id=test_user.id,
                plan_slug="pro",
                utr="DUPUTR123456",
            )

    async def test_create_payment_free_plan_fails(
        self, db_session: AsyncSession, test_user: User, seeded_plans: dict
    ):
        service = PaymentService(db_session)
        with pytest.raises(ValueError, match="Free plans cannot be paid for"):
            await service.create_payment(
                user_id=test_user.id,
                plan_slug="free",
                utr="FREEUTRFAIL",
            )

    async def test_get_user_payments(
        self, db_session: AsyncSession, test_user: User, seeded_plans: dict
    ):
        service = PaymentService(db_session)
        await service.create_payment(
            user_id=test_user.id, plan_slug="pro", utr="UTR_LIST_1"
        )
        await service.create_payment(
            user_id=test_user.id, plan_slug="pro", utr="UTR_LIST_2"
        )

        records, total = await service.get_user_payments(test_user.id)
        assert total == 2
        assert len(records) == 2

    async def test_get_pending_payments(
        self, db_session: AsyncSession, test_user: User, seeded_plans: dict
    ):
        service = PaymentService(db_session)
        await service.create_payment(
            user_id=test_user.id, plan_slug="pro", utr="PENDING_UTR"
        )
        pending = await service.get_pending_payments()
        assert len(pending) == 1
        assert pending[0].utr == "PENDING_UTR"

    async def test_verify_payment(
        self, db_session: AsyncSession, test_user: User, test_admin: User, seeded_plans: dict
    ):
        service = PaymentService(db_session)
        record = await service.create_payment(
            user_id=test_user.id, plan_slug="pro", utr="VERIFY_UTR"
        )

        verified = await service.verify_payment(
            payment_id=record.id,
            admin_user_id=test_admin.id,
            notes="Payment confirmed via bank statement",
        )
        assert verified.status == PaymentStatus.VERIFIED.value
        assert verified.verified_by == test_admin.id
        assert verified.verified_at is not None
        assert verified.verification_notes == "Payment confirmed via bank statement"

    async def test_verify_payment_activates_subscription(
        self, db_session: AsyncSession, test_user: User, test_admin: User, seeded_plans: dict
    ):
        payment_service = PaymentService(db_session)
        sub_service = SubscriptionService(db_session)

        record = await payment_service.create_payment(
            user_id=test_user.id, plan_slug="pro", utr="ACTIVATE_UTR"
        )
        await payment_service.verify_payment(
            payment_id=record.id,
            admin_user_id=test_admin.id,
        )

        sub = await sub_service.get_user_subscription(test_user.id)
        assert sub is not None
        assert sub.plan_id == seeded_plans["pro"].id
        assert sub.status == "active"
        assert sub.is_active

    async def test_reject_payment(
        self, db_session: AsyncSession, test_user: User, test_admin: User, seeded_plans: dict
    ):
        service = PaymentService(db_session)
        record = await service.create_payment(
            user_id=test_user.id, plan_slug="pro", utr="REJECT_UTR"
        )

        rejected = await service.reject_payment(
            payment_id=record.id,
            admin_user_id=test_admin.id,
            reason="UTR does not match any transaction",
        )
        assert rejected.status == PaymentStatus.REJECTED.value
        assert rejected.rejection_reason == "UTR does not match any transaction"
        assert rejected.verified_by == test_admin.id

    async def test_verify_already_verified_payment_fails(
        self, db_session: AsyncSession, test_user: User, test_admin: User, seeded_plans: dict
    ):
        service = PaymentService(db_session)
        record = await service.create_payment(
            user_id=test_user.id, plan_slug="pro", utr="ALREADY_VERIFIED"
        )
        await service.verify_payment(
            payment_id=record.id, admin_user_id=test_admin.id
        )

        with pytest.raises(ValueError, match="Cannot verify payment in status 'verified'"):
            await service.verify_payment(
                payment_id=record.id, admin_user_id=test_admin.id
            )

    async def test_verify_rejected_payment_fails(
        self, db_session: AsyncSession, test_user: User, test_admin: User, seeded_plans: dict
    ):
        service = PaymentService(db_session)
        record = await service.create_payment(
            user_id=test_user.id, plan_slug="pro", utr="REJECTED_THEN_VERIFY"
        )
        await service.reject_payment(
            payment_id=record.id, admin_user_id=test_admin.id, reason="Test reject"
        )

        with pytest.raises(ValueError, match="Cannot verify payment in status 'rejected'"):
            await service.verify_payment(
                payment_id=record.id, admin_user_id=test_admin.id
            )

    async def test_get_payment_by_utr(
        self, db_session: AsyncSession, test_user: User, seeded_plans: dict
    ):
        service = PaymentService(db_session)
        await service.create_payment(
            user_id=test_user.id, plan_slug="pro", utr="FIND_ME_UTR"
        )
        record = await service.get_payment_by_utr("FIND_ME_UTR")
        assert record is not None
        assert record.utr == "FIND_ME_UTR"

        not_found = await service.get_payment_by_utr("NONEXISTENT")
        assert not_found is None

    async def test_payment_status_transitions(
        self, db_session: AsyncSession, test_user: User, test_admin: User, seeded_plans: dict
    ):
        from app.models.subscription import is_valid_transition, PaymentStatus

        assert is_valid_transition(PaymentStatus.UNDER_REVIEW, PaymentStatus.VERIFIED) is True
        assert is_valid_transition(PaymentStatus.UNDER_REVIEW, PaymentStatus.REJECTED) is True
        assert is_valid_transition(PaymentStatus.VERIFIED, PaymentStatus.REJECTED) is False
        assert is_valid_transition(PaymentStatus.REJECTED, PaymentStatus.VERIFIED) is False
        assert is_valid_transition(PaymentStatus.PENDING, PaymentStatus.UNDER_REVIEW) is True
        assert is_valid_transition(PaymentStatus.PENDING, PaymentStatus.EXPIRED) is True
        assert is_valid_transition(PaymentStatus.PENDING, PaymentStatus.CANCELLED) is True
