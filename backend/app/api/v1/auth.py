from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import get_db
from app.core.ratelimit import limiter
from app.dependencies import get_current_user, get_request_ip, get_token_payload
from app.models.user import User
from app.core.security import create_access_token, get_token_jti
from app.schemas.auth import (
    ChangePasswordRequest,
    EmailVerificationRequest,
    LoginRequest,
    MFARecoveryCodeRequest,
    MFASessionVerifyRequest,
    PasswordResetConfirm,
    PasswordResetRequest,
    RefreshTokenRequest,
    RegisterRequest,
    SessionResponse,
    TokenResponse,
    UserResponse,
)
from app.schemas.mfa import MFAStatusResponse
from app.services.auth import AuthService
from app.services.mfa import MFAService
from app.services.audit import AuditService

router = APIRouter(prefix="/auth", tags=["authentication"])


@router.post("/register", status_code=status.HTTP_201_CREATED)
@limiter.limit(settings.RATE_LIMIT_AUTH)
async def register(
    request_data: RegisterRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)
    ip = await get_request_ip(request)

    try:
        user = await auth_service.register(
            email=request_data.email,
            password=request_data.password,
            display_name=request_data.display_name,
            ip_address=ip,
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(e))

    return {
        "id": str(user.id),
        "email": user.email,
        "display_name": user.display_name,
        "message": "Registration successful. Please verify your email.",
    }


@router.post("/login")
@limiter.limit(settings.RATE_LIMIT_AUTH)
async def login(
    request_data: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)
    mfa_service = MFAService(db)
    ip = await get_request_ip(request)

    try:
        user = await auth_service.authenticate(
            email=request_data.email,
            password=request_data.password,
            ip_address=ip,
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e))

    mfa_status = await mfa_service.get_status(user.id)

    if mfa_status["is_enabled"]:
        mfa_session_id = await mfa_service.create_mfa_session(
            user.id,
            ip_address=ip,
            user_agent=request.headers.get("user-agent"),
        )
        return {
            "access_token": None,
            "refresh_token": None,
            "token_type": "bearer",
            "expires_in": 0,
            "requires_mfa": True,
            "mfa_session_id": str(mfa_session_id),
        }

    device_info = {
        "ip_address": ip,
        "user_agent": request.headers.get("user-agent"),
        "device_name": request.headers.get("user-agent", "")[:256],
        "device_type": request.headers.get("sec-ch-ua-platform"),
    }

    access_token = create_access_token(str(user.id))
    access_jti = get_token_jti(access_token)
    refresh_token = await auth_service.create_session(user, device_info, access_jti=access_jti)

    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=15 * 60,
    )


@router.post("/mfa/verify")
@limiter.limit(settings.RATE_LIMIT_MFA)
async def verify_mfa(
    request_data: MFASessionVerifyRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    mfa_service = MFAService(db)
    auth_service = AuthService(db)

    import uuid
    try:
        session_id = uuid.UUID(request_data.mfa_session_id)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid session")

    user_id = await mfa_service.validate_mfa_and_verify(session_id, request_data.code)
    if user_id is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA code")

    user = await db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")

    ip = await get_request_ip(request)
    device_info = {
        "ip_address": ip,
        "user_agent": request.headers.get("user-agent"),
        "device_name": request.headers.get("user-agent", "")[:256],
        "device_type": request.headers.get("sec-ch-ua-platform"),
    }

    access_token = create_access_token(str(user.id))
    access_jti = get_token_jti(access_token)
    refresh_token = await auth_service.create_session(user, device_info, access_jti=access_jti)

    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=15 * 60,
    )


@router.post("/mfa/recovery")
@limiter.limit(settings.RATE_LIMIT_MFA)
async def verify_mfa_recovery(
    request_data: MFARecoveryCodeRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    mfa_service = MFAService(db)
    auth_service = AuthService(db)

    import uuid
    try:
        session_id = uuid.UUID(request_data.mfa_session_id)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid session")

    user_id = await mfa_service.validate_mfa_recovery(session_id, request_data.recovery_code)
    if user_id is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid recovery code")

    user = await db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")

    ip = await get_request_ip(request)
    device_info = {
        "ip_address": ip,
        "user_agent": request.headers.get("user-agent"),
        "device_name": request.headers.get("user-agent", "")[:256],
        "device_type": request.headers.get("sec-ch-ua-platform"),
    }

    access_token = create_access_token(str(user.id))
    access_jti = get_token_jti(access_token)
    refresh_token = await auth_service.create_session(user, device_info, access_jti=access_jti)

    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=15 * 60,
    )


@router.post("/refresh")
@limiter.limit(settings.RATE_LIMIT_AUTH)
async def refresh_token(
    request_data: RefreshTokenRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)

    try:
        access_token, new_refresh, user = await auth_service.refresh_session(
            request_data.refresh_token
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e))

    return TokenResponse(
        access_token=access_token,
        refresh_token=new_refresh,
        expires_in=15 * 60,
    )


@router.post("/logout")
@limiter.limit(settings.RATE_LIMIT_AUTH)
async def logout(
    request: Request,
    payload: dict = Depends(get_token_payload),
    db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)
    jti = payload.get("jti")
    user_id = uuid.UUID(payload["sub"])
    if jti:
        await auth_service.revoke_session_by_jti(jti, user_id)
    return {"message": "Logged out successfully"}


@router.post("/logout-all")
@limiter.limit(settings.RATE_LIMIT_AUTH)
async def logout_all(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)
    await auth_service.revoke_all_sessions(current_user.id)
    return {"message": "All sessions logged out"}


@router.get("/me", response_model=UserResponse)
async def get_me(current_user: User = Depends(get_current_user)):
    return current_user


@router.get("/sessions", response_model=list[SessionResponse])
async def get_sessions(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)
    sessions = await auth_service.get_user_sessions(current_user.id)
    return sessions


@router.post("/sessions/{session_id}/revoke")
async def revoke_session(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    import uuid
    auth_service = AuthService(db)
    await auth_service.revoke_session(uuid.UUID(session_id), current_user.id)
    return {"message": "Session revoked"}


@router.post("/verify-email")
async def verify_email(
    request_data: EmailVerificationRequest,
    db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)

    try:
        await auth_service.verify_email(request_data.token)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    return {"message": "Email verified successfully"}


@router.post("/forgot-password")
@limiter.limit(settings.RATE_LIMIT_AUTH)
async def forgot_password(
    request_data: PasswordResetRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)
    await auth_service.initiate_password_reset(request_data.email)
    return {"message": "Password reset email sent if account exists"}


@router.post("/reset-password")
@limiter.limit(settings.RATE_LIMIT_AUTH)
async def reset_password(
    request_data: PasswordResetConfirm,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)

    try:
        await auth_service.confirm_password_reset(
            request_data.token, request_data.new_password
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    return {"message": "Password reset successfully"}


@router.post("/change-password")
@limiter.limit(settings.RATE_LIMIT_AUTH)
async def change_password(
    request: Request,
    request_data: ChangePasswordRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)

    try:
        await auth_service.change_password(
            current_user.id, request_data.current_password, request_data.new_password
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    return {"message": "Password changed successfully"}
