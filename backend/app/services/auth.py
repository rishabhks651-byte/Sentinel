from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from jose import JWTError, jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    generate_secure_token_hex,
    hash_password_async,
    hash_recovery_code,
    verify_password_async,
)
from app.models.session import Session, TokenBlacklist
from app.models.user import User
from app.services.audit import AuditService

MAX_FAILED_LOGIN_ATTEMPTS = 5
ACCOUNT_LOCKOUT_MINUTES = 15


class AuthService:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.audit = AuditService(db)

    def _validate_password(self, password: str) -> None:
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters")
        if len(password) > 128:
            raise ValueError("Password must be at most 128 characters")

    async def register(
        self, email: str, password: str, display_name: str, ip_address: Optional[str] = None
    ) -> User:
        self._validate_password(password)
        existing = await self._get_user_by_email(email)
        if existing:
            raise ValueError("Email already registered")

        user = User(
            email=email,
            password_hash=await hash_password_async(password),
            display_name=display_name,
            email_verification_token=generate_secure_token_hex(32),
        )
        self.db.add(user)
        await self.db.flush()

        await self.audit.log(
            user_id=user.id,
            action="user.registered",
            resource="user",
            resource_id=str(user.id),
            ip_address=ip_address,
        )

        return user

    async def authenticate(
        self, email: str, password: str, ip_address: Optional[str] = None
    ) -> User:
        user = await self._get_user_by_email(email)

        if not user:
            await hash_password_async(generate_secure_token_hex(32))
            raise ValueError("Invalid email or password")

        if not user.is_active:
            user = None
            raise ValueError("Invalid email or password")

        if user.locked_until and user.locked_until > datetime.now(timezone.utc):
            user = None
            raise ValueError("Invalid email or password")

        if not await verify_password_async(password, user.password_hash):
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= MAX_FAILED_LOGIN_ATTEMPTS:
                user.locked_until = datetime.now(timezone.utc) + timedelta(
                    minutes=ACCOUNT_LOCKOUT_MINUTES
                )
            await self.db.flush()

            await self.audit.log(
                user_id=user.id,
                action="user.login_failed",
                resource="user",
                resource_id=str(user.id),
                ip_address=ip_address,
                details={"failed_attempts": user.failed_login_attempts},
            )
            raise ValueError("Invalid email or password")

        user.failed_login_attempts = 0
        user.locked_until = None
        user.last_login_at = datetime.now(timezone.utc)
        user.last_login_ip = ip_address
        await self.db.flush()

        await self.audit.log(
            user_id=user.id,
            action="user.login",
            resource="user",
            resource_id=str(user.id),
            ip_address=ip_address,
        )

        return user

    async def create_session(self, user: User, device_info: Optional[dict] = None, access_jti: Optional[str] = None) -> str:
        refresh_token = create_refresh_token(str(user.id))
        refresh_token_hash = await hash_password_async(refresh_token)

        session = Session(
            user_id=user.id,
            refresh_token_hash=refresh_token_hash,
            current_access_jti=access_jti,
            device_name=device_info.get("device_name") if device_info else None,
            device_type=device_info.get("device_type") if device_info else None,
            ip_address=device_info.get("ip_address") if device_info else None,
            user_agent=device_info.get("user_agent") if device_info else None,
            expires_at=datetime.now(timezone.utc)
            + timedelta(days=settings.JWT_REFRESH_TOKEN_EXPIRE_DAYS),
        )
        self.db.add(session)
        await self.db.flush()
        return refresh_token

    async def refresh_session(self, refresh_token: str) -> tuple[str, str, User]:
        payload = decode_token(refresh_token)
        if payload.get("type") != "refresh":
            raise ValueError("Invalid token type")

        user_id = payload.get("sub")
        if not user_id:
            raise ValueError("Invalid token payload")

        user = await self.db.get(User, uuid.UUID(user_id))
        if not user or not user.is_active:
            raise ValueError("User not found or inactive")

        stmt = select(Session).where(
            Session.user_id == user.id,
            Session.is_active == True,
        )
        result = await self.db.execute(stmt)
        sessions = result.scalars().all()

        valid_session = None
        for session in sessions:
            if await verify_password_async(refresh_token, session.refresh_token_hash):
                valid_session = session
                break

        if not valid_session:
            raise ValueError("Session not found or revoked")

        if valid_session.expires_at < datetime.now(timezone.utc):
            valid_session.is_active = False
            await self.db.flush()
            raise ValueError("Session expired")

        old_access_jti = valid_session.current_access_jti

        new_access = create_access_token(str(user.id))
        new_refresh = create_refresh_token(str(user.id))
        new_hash = await hash_password_async(new_refresh)

        new_access_jti = decode_token(new_access).get("jti")
        valid_session.refresh_token_hash = new_hash
        valid_session.current_access_jti = new_access_jti
        valid_session.last_used_at = datetime.now(timezone.utc)
        await self.db.flush()

        if old_access_jti:
            await self._blacklist_jti(old_access_jti, user.id)

        return new_access, new_refresh, user

    async def revoke_session(self, session_id: uuid.UUID, user_id: uuid.UUID) -> None:
        stmt = select(Session).where(
            Session.id == session_id,
            Session.user_id == user_id,
        )
        result = await self.db.execute(stmt)
        session = result.scalar_one_or_none()

        if session:
            session.is_active = False
            await self.db.flush()

    async def _blacklist_jti(self, jti: str, user_id: Optional[uuid.UUID] = None) -> None:
        existing = await self.db.execute(
            select(TokenBlacklist).where(TokenBlacklist.jti == jti)
        )
        if existing.scalar_one_or_none() is not None:
            return
        bl = TokenBlacklist(
            jti=jti,
            user_id=user_id,
            expires_at=datetime.now(timezone.utc) + timedelta(days=7),
        )
        self.db.add(bl)
        await self.db.flush()

    async def revoke_session_by_jti(self, access_jti: str, user_id: uuid.UUID) -> None:
        stmt = select(Session).where(
            Session.current_access_jti == access_jti,
            Session.user_id == user_id,
            Session.is_active == True,
        )
        result = await self.db.execute(stmt)
        session = result.scalar_one_or_none()
        if session:
            session.is_active = False
            await self._blacklist_jti(access_jti, user_id)
            await self.db.flush()

    async def revoke_all_sessions(self, user_id: uuid.UUID) -> None:
        stmt = select(Session).where(
            Session.user_id == user_id,
            Session.is_active == True,
        )
        result = await self.db.execute(stmt)
        sessions = result.scalars().all()

        for session in sessions:
            session.is_active = False
            if session.current_access_jti:
                await self._blacklist_jti(session.current_access_jti, user_id)
        await self.db.flush()

    async def get_user_sessions(self, user_id: uuid.UUID) -> list[Session]:
        stmt = select(Session).where(Session.user_id == user_id).order_by(Session.last_used_at.desc())
        result = await self.db.execute(stmt)
        return list(result.scalars().all())

    async def verify_email(self, token: str) -> User:
        stmt = select(User).where(User.email_verification_token == token)
        result = await self.db.execute(stmt)
        user = result.scalar_one_or_none()

        if not user:
            raise ValueError("Invalid verification token")

        user.is_verified = True
        user.email_verification_token = None
        await self.db.flush()
        return user

    async def initiate_password_reset(self, email: str) -> None:
        user = await self._get_user_by_email(email)
        if not user:
            return

        user.password_reset_token = generate_secure_token_hex(32)
        user.password_reset_sent_at = datetime.now(timezone.utc)
        await self.db.flush()

    async def confirm_password_reset(self, token: str, new_password: str) -> User:
        self._validate_password(new_password)
        stmt = select(User).where(User.password_reset_token == token)
        result = await self.db.execute(stmt)
        user = result.scalar_one_or_none()

        if not user:
            raise ValueError("Invalid or expired reset token")

        if user.password_reset_sent_at:
            sent_at = user.password_reset_sent_at
            if sent_at.tzinfo is None:
                sent_at = sent_at.replace(tzinfo=timezone.utc)
            expires = sent_at + timedelta(hours=1)
            if datetime.now(timezone.utc) > expires:
                raise ValueError("Reset token has expired")

        user.password_hash = await hash_password_async(new_password)
        user.password_reset_token = None
        user.password_reset_sent_at = None
        user.password_reset_at = datetime.now(timezone.utc)
        await self.db.flush()

        await self.revoke_all_sessions(user.id)
        return user

    async def change_password(
        self, user_id: uuid.UUID, current_password: str, new_password: str
    ) -> None:
        self._validate_password(new_password)
        user = await self.db.get(User, user_id)
        if not user:
            raise ValueError("User not found")

        if not await verify_password_async(current_password, user.password_hash):
            raise ValueError("Current password is incorrect")

        user.password_hash = await hash_password_async(new_password)
        user.password_reset_at = datetime.now(timezone.utc)
        await self.db.flush()

        await self.revoke_all_sessions(user_id)

    async def _get_user_by_email(self, email: str) -> Optional[User]:
        stmt = select(User).where(User.email == email)
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()
