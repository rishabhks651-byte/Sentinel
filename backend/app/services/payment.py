from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.subscription import (
    VALID_PAYMENT_TRANSITIONS,
    PaymentRecord,
    PaymentStatus,
    SubscriptionPlan,
)
from app.models.user import User
from app.services.audit import AuditService


class PaymentService:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.audit = AuditService(db)

    async def create_payment(
        self,
        user_id: uuid.UUID,
        plan_slug: str,
        utr: str,
        payment_method: str | None = None,
    ) -> PaymentRecord:
        stmt = select(SubscriptionPlan).where(
            SubscriptionPlan.slug == plan_slug,
            SubscriptionPlan.is_active == True,
        )
        result = await self.db.execute(stmt)
        plan = result.scalar_one_or_none()
        if not plan:
            raise ValueError(f"Plan '{plan_slug}' not found")
        if plan.price_cents <= 0:
            raise ValueError("Free plans cannot be paid for")

        existing = await self.get_payment_by_utr(utr)
        if existing:
            raise ValueError("UTR already submitted")

        expires_at = datetime.now(timezone.utc) + timedelta(hours=48)
        initial_status = PaymentStatus.UNDER_REVIEW.value

        record = PaymentRecord(
            user_id=user_id,
            plan_id=plan.id,
            amount_cents=plan.price_cents,
            currency=plan.currency,
            utr=utr,
            payment_method=payment_method,
            status=initial_status,
            expires_at=expires_at,
        )
        self.db.add(record)
        await self.db.flush()

        await self.audit.log(
            user_id=user_id,
            action="payment.submitted",
            resource="payment_record",
            resource_id=str(record.id),
            details={"utr": utr, "plan": plan_slug, "amount_cents": plan.price_cents},
        )

        return record

    async def get_payment_by_utr(self, utr: str) -> PaymentRecord | None:
        stmt = select(PaymentRecord).where(PaymentRecord.utr == utr)
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def get_payment_by_id(self, payment_id: uuid.UUID) -> PaymentRecord | None:
        return await self.db.get(PaymentRecord, payment_id)

    async def get_user_payments(
        self, user_id: uuid.UUID, limit: int = 20, offset: int = 0
    ) -> tuple[list[PaymentRecord], int]:
        count_stmt = (
            select(PaymentRecord)
            .where(PaymentRecord.user_id == user_id)
            .order_by(PaymentRecord.created_at.desc())
        )
        total_result = await self.db.execute(count_stmt)
        total = len(list(total_result.scalars().all()))

        stmt = (
            select(PaymentRecord)
            .where(PaymentRecord.user_id == user_id)
            .order_by(PaymentRecord.created_at.desc())
            .offset(offset)
            .limit(limit)
        )
        result = await self.db.execute(stmt)
        return list(result.scalars().all()), total

    async def get_pending_payments(self) -> list[PaymentRecord]:
        stmt = (
            select(PaymentRecord)
            .where(PaymentRecord.status.in_([PaymentStatus.PENDING.value, PaymentStatus.UNDER_REVIEW.value]))
            .order_by(PaymentRecord.submitted_at.asc())
        )
        result = await self.db.execute(stmt)
        return list(result.scalars().all())

    async def verify_payment(
        self, payment_id: uuid.UUID, admin_user_id: uuid.UUID, notes: str | None = None
    ) -> PaymentRecord:
        payment = await self.db.get(PaymentRecord, payment_id)
        if not payment:
            raise ValueError("Payment not found")

        from_status = PaymentStatus(payment.status)
        to_status = PaymentStatus.VERIFIED
        valid_transitions = VALID_PAYMENT_TRANSITIONS.get(from_status)
        if not valid_transitions or to_status not in valid_transitions:
            raise ValueError(
                f"Cannot verify payment in status '{payment.status}'. "
                f"Allowed: {[s.value for s in (valid_transitions or set())]}"
            )

        payment.status = to_status.value
        payment.verified_by = admin_user_id
        payment.verified_at = datetime.now(timezone.utc)
        if notes:
            payment.verification_notes = notes

        from app.services.subscription import SubscriptionService

        sub_service = SubscriptionService(self.db)
        await sub_service.activate_subscription(
            user_id=payment.user_id,
            plan_id=payment.plan_id,
        )
        await self.db.flush()

        await self.audit.log(
            user_id=admin_user_id,
            action="payment.verified",
            resource="payment_record",
            resource_id=str(payment.id),
            details={
                "utr": payment.utr,
                "user_id": str(payment.user_id),
                "plan_id": str(payment.plan_id),
                "notes": notes,
            },
        )

        return payment

    async def reject_payment(
        self, payment_id: uuid.UUID, admin_user_id: uuid.UUID, reason: str
    ) -> PaymentRecord:
        payment = await self.db.get(PaymentRecord, payment_id)
        if not payment:
            raise ValueError("Payment not found")

        from_status = PaymentStatus(payment.status)
        to_status = PaymentStatus.REJECTED
        valid_transitions = VALID_PAYMENT_TRANSITIONS.get(from_status)
        if not valid_transitions or to_status not in valid_transitions:
            raise ValueError(
                f"Cannot reject payment in status '{payment.status}'. "
                f"Allowed: {[s.value for s in (valid_transitions or set())]}"
            )

        payment.status = to_status.value
        payment.verified_by = admin_user_id
        payment.verified_at = datetime.now(timezone.utc)
        payment.rejection_reason = reason
        await self.db.flush()

        await self.audit.log(
            user_id=admin_user_id,
            action="payment.rejected",
            resource="payment_record",
            resource_id=str(payment.id),
            details={
                "utr": payment.utr,
                "user_id": str(payment.user_id),
                "reason": reason,
            },
        )

        return payment
