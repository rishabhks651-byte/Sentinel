from __future__ import annotations

from datetime import datetime
from typing import List
from uuid import UUID

from pydantic import BaseModel, Field


class MFASetupResponse(BaseModel):
    secret: str
    qr_code_svg: str
    uri: str


class MFAEnableRequest(BaseModel):
    totp_code: str = Field(..., min_length=6, max_length=8)


class MFAVerifyRequest(BaseModel):
    totp_code: str = Field(..., min_length=6, max_length=8)


class MFADisableRequest(BaseModel):
    password: str
    totp_code: str = Field(..., min_length=6, max_length=8)


class MFARecoveryCodesResponse(BaseModel):
    codes: List[str]
    generated_at: datetime


class MFARecoveryCodeUseRequest(BaseModel):
    recovery_code: str


class MFAStatusResponse(BaseModel):
    is_enabled: bool
    verified_at: datetime | None
    recovery_codes_remaining: int


class SessionInfo(BaseModel):
    id: UUID
    device_name: str | None
    device_type: str | None
    ip_address: str | None
    is_active: bool
    last_used_at: datetime
    created_at: datetime

    model_config = {"from_attributes": True}
