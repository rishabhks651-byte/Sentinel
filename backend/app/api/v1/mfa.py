from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import get_db
from app.core.ratelimit import limiter
from app.dependencies import get_current_user
from app.models.user import User
from app.schemas.mfa import (
    MFADisableRequest,
    MFAEnableRequest,
    MFARecoveryCodesResponse,
    MFAStatusResponse,
    MFAVerifyRequest,
    SessionInfo,
)
from app.services.auth import AuthService
from app.services.mfa import MFAService

router = APIRouter(prefix="/mfa", tags=["multi-factor authentication"])


@router.get("/setup")
async def setup_mfa(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    mfa_service = MFAService(db)

    try:
        result = await mfa_service.setup(current_user.id)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(e))

    return result


@router.post("/enable")
@limiter.limit(settings.RATE_LIMIT_MFA)
async def enable_mfa(
    request_data: MFAEnableRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    mfa_service = MFAService(db)

    try:
        await mfa_service.enable(current_user.id, request_data.totp_code)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    return {"message": "MFA enabled successfully"}


@router.post("/verify")
async def verify_mfa(
    request_data: MFAVerifyRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    mfa_service = MFAService(db)

    valid = await mfa_service.verify(current_user.id, request_data.totp_code)
    if not valid:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid TOTP code")

    return {"message": "MFA verification successful", "valid": True}


@router.post("/disable")
@limiter.limit(settings.RATE_LIMIT_MFA)
async def disable_mfa(
    request_data: MFADisableRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    mfa_service = MFAService(db)

    try:
        await mfa_service.disable(current_user.id, request_data.password, request_data.totp_code)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    return {"message": "MFA disabled successfully"}


@router.get("/status", response_model=MFAStatusResponse)
async def get_mfa_status(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    mfa_service = MFAService(db)
    return await mfa_service.get_status(current_user.id)


@router.post("/recovery-codes", response_model=MFARecoveryCodesResponse)
async def generate_recovery_codes(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    mfa_service = MFAService(db)

    try:
        codes = await mfa_service.generate_recovery_codes(current_user.id)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    return {
        "codes": codes,
            "generated_at": datetime.now(timezone.utc),
    }
