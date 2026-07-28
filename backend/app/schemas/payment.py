from __future__ import annotations

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, Field


class SubmitUTRRequest(BaseModel):
    plan_slug: str
    utr: str = Field(min_length=4, max_length=128)
    payment_method: Optional[str] = None


class PaymentRecordResponse(BaseModel):
    id: UUID
    plan_slug: str
    plan_name: str
    amount_cents: int
    currency: str
    utr: str
    payment_method: Optional[str]
    status: str
    rejection_reason: Optional[str]
    submitted_at: datetime
    verified_at: Optional[datetime]
    expires_at: Optional[datetime]

    model_config = {"from_attributes": True}


class PaymentVerifyRequest(BaseModel):
    notes: Optional[str] = None


class PaymentRejectRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


class PaymentStatusResponse(BaseModel):
    id: UUID
    status: str
    plan_slug: str
    amount_cents: int
    currency: str
    utr: str
    submitted_at: datetime
    verified_at: Optional[datetime]
    rejection_reason: Optional[str]


class PaymentListResponse(BaseModel):
    payments: list[PaymentRecordResponse]
    total: int
