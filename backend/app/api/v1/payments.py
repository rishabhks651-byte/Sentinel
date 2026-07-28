from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import get_db
from app.core.ratelimit import limiter
from app.dependencies import get_current_admin_user, get_current_user
from app.models.user import User
from app.schemas.payment import (
    PaymentListResponse,
    PaymentRecordResponse,
    PaymentRejectRequest,
    PaymentStatusResponse,
    PaymentVerifyRequest,
    SubmitUTRRequest,
)
from app.services.payment import PaymentService

router = APIRouter(tags=["payments"])


@router.post("/payments/submit-utr", response_model=PaymentStatusResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit("5/minute")
async def submit_utr(
    body: SubmitUTRRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    service = PaymentService(db)
    try:
        record = await service.create_payment(
            user_id=current_user.id,
            plan_slug=body.plan_slug,
            utr=body.utr,
            payment_method=body.payment_method,
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    return PaymentStatusResponse(
        id=record.id,
        status=record.status,
        plan_slug=request.plan_slug,
        amount_cents=record.amount_cents,
        currency=record.currency,
        utr=record.utr,
        submitted_at=record.submitted_at,
        verified_at=record.verified_at,
        rejection_reason=record.rejection_reason,
    )


@router.get("/payments/history", response_model=PaymentListResponse)
async def get_payment_history(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):
    service = PaymentService(db)
    records, total = await service.get_user_payments(
        user_id=current_user.id, limit=limit, offset=offset
    )

    items = []
    for rec in records:
        plan = await rec.awaitable_attrs.plan
        items.append(
            PaymentRecordResponse(
                id=rec.id,
                plan_slug=plan.slug if plan else "unknown",
                plan_name=plan.name if plan else "Unknown",
                amount_cents=rec.amount_cents,
                currency=rec.currency,
                utr=rec.utr,
                payment_method=rec.payment_method,
                status=rec.status,
                rejection_reason=rec.rejection_reason,
                submitted_at=rec.submitted_at,
                verified_at=rec.verified_at,
                expires_at=rec.expires_at,
            )
        )

    return PaymentListResponse(payments=items, total=total)


@router.get("/payments/{payment_id}", response_model=PaymentRecordResponse)
async def get_payment_status(
    payment_id: UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    service = PaymentService(db)
    record = await service.get_payment_by_id(payment_id)
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Payment not found")
    if record.user_id != current_user.id and not current_user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")

    plan = await record.awaitable_attrs.plan
    return PaymentRecordResponse(
        id=record.id,
        plan_slug=plan.slug if plan else "unknown",
        plan_name=plan.name if plan else "Unknown",
        amount_cents=record.amount_cents,
        currency=record.currency,
        utr=record.utr,
        payment_method=record.payment_method,
        status=record.status,
        rejection_reason=record.rejection_reason,
        submitted_at=record.submitted_at,
        verified_at=record.verified_at,
        expires_at=record.expires_at,
    )


@router.get("/admin/payments/pending", response_model=PaymentListResponse)
async def list_pending_payments(
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    service = PaymentService(db)
    records = await service.get_pending_payments()

    items = []
    for rec in records:
        plan = await rec.awaitable_attrs.plan
        items.append(
            PaymentRecordResponse(
                id=rec.id,
                plan_slug=plan.slug if plan else "unknown",
                plan_name=plan.name if plan else "Unknown",
                amount_cents=rec.amount_cents,
                currency=rec.currency,
                utr=rec.utr,
                payment_method=rec.payment_method,
                status=rec.status,
                rejection_reason=rec.rejection_reason,
                submitted_at=rec.submitted_at,
                verified_at=rec.verified_at,
                expires_at=rec.expires_at,
            )
        )

    return PaymentListResponse(payments=items, total=len(items))


@router.post("/admin/payments/{payment_id}/verify", response_model=PaymentRecordResponse)
async def verify_payment(
    payment_id: UUID,
    request: PaymentVerifyRequest,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    service = PaymentService(db)
    try:
        record = await service.verify_payment(
            payment_id=payment_id,
            admin_user_id=current_user.id,
            notes=request.notes,
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    plan = await record.awaitable_attrs.plan
    return PaymentRecordResponse(
        id=record.id,
        plan_slug=plan.slug if plan else "unknown",
        plan_name=plan.name if plan else "Unknown",
        amount_cents=record.amount_cents,
        currency=record.currency,
        utr=record.utr,
        payment_method=record.payment_method,
        status=record.status,
        rejection_reason=record.rejection_reason,
        submitted_at=record.submitted_at,
        verified_at=record.verified_at,
        expires_at=record.expires_at,
    )


@router.post("/admin/payments/{payment_id}/reject", response_model=PaymentRecordResponse)
async def reject_payment(
    payment_id: UUID,
    request: PaymentRejectRequest,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    service = PaymentService(db)
    try:
        record = await service.reject_payment(
            payment_id=payment_id,
            admin_user_id=current_user.id,
            reason=request.reason,
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    plan = await record.awaitable_attrs.plan
    return PaymentRecordResponse(
        id=record.id,
        plan_slug=plan.slug if plan else "unknown",
        plan_name=plan.name if plan else "Unknown",
        amount_cents=record.amount_cents,
        currency=record.currency,
        utr=record.utr,
        payment_method=record.payment_method,
        status=record.status,
        rejection_reason=record.rejection_reason,
        submitted_at=record.submitted_at,
        verified_at=record.verified_at,
        expires_at=record.expires_at,
    )
