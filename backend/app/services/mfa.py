from __future__ import annotations

import base64
import io
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

import pyotp
import qrcode
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import (
    constant_time_compare,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    generate_recovery_code,
    generate_secure_token_hex,
    hash_recovery_code,
    verify_password_async,
    verify_recovery_code,
)
from app.models.mfa import MFARecoveryCode, MFASession, MFASettings
from app.models.user import User
from app.services.audit import AuditService

TOTP_INTERVAL = 30


class MFAService:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.audit = AuditService(db)

    async def setup(self, user_id: uuid.UUID) -> dict:
        existing = await self._get_mfa_settings(user_id)
        if existing and existing.is_enabled:
            raise ValueError("MFA is already enabled")

        secret = pyotp.random_base32()
        totp = pyotp.TOTP(secret, interval=TOTP_INTERVAL)
        uri = totp.provisioning_uri(
            name=str(user_id),
            issuer_name=settings.MFA_ISSUER_NAME,
        )

        qr = qrcode.make(uri)
        buf = io.BytesIO()
        qr.save(buf, format="PNG")
        qr_b64 = base64.b64encode(buf.getvalue()).decode("utf-8")

        encrypted_secret = encrypt_aes_gcm(secret, settings.ENCRYPTION_KEY.get_secret_value())
        iv, _ = encrypted_secret.split(":", 1)

        if existing:
            existing.totp_secret = encrypted_secret
            existing.totp_iv = iv
            existing.verified_at = None
        else:
            mfa_settings = MFASettings(
                user_id=user_id,
                totp_secret=encrypted_secret,
                totp_iv=iv,
            )
            self.db.add(mfa_settings)

        await self.db.flush()
        return {"qr_code": qr_b64, "uri": uri}

    def _decrypt_secret(self, mfa: MFASettings) -> str:
        if not mfa.totp_secret:
            raise ValueError("No TOTP secret stored")
        return decrypt_aes_gcm(mfa.totp_secret, settings.ENCRYPTION_KEY.get_secret_value())

    async def enable(self, user_id: uuid.UUID, totp_code: str) -> None:
        mfa = await self._get_mfa_settings(user_id)
        if not mfa or not mfa.totp_secret:
            raise ValueError("MFA not initialized. Call setup first.")

        if mfa.is_enabled:
            raise ValueError("MFA is already enabled")

        secret = self._decrypt_secret(mfa)
        totp = pyotp.TOTP(secret, interval=TOTP_INTERVAL)
        if not totp.verify(totp_code, valid_window=settings.MFA_TOKEN_VALIDITY_WINDOW):
            raise ValueError("Invalid TOTP code")

        mfa.is_enabled = True
        mfa.verified_at = datetime.now(timezone.utc)
        await self.db.flush()

        await self.audit.log(
            user_id=user_id,
            action="mfa.enabled",
            resource="mfa_settings",
            resource_id=str(mfa.id),
        )

    async def verify(self, user_id: uuid.UUID, totp_code: str) -> bool:
        mfa = await self._get_mfa_settings(user_id)
        if not mfa or not mfa.is_enabled or not mfa.totp_secret:
            return False

        try:
            secret = self._decrypt_secret(mfa)
        except ValueError:
            return False

        totp = pyotp.TOTP(secret, interval=TOTP_INTERVAL)
        return totp.verify(totp_code, valid_window=settings.MFA_TOKEN_VALIDITY_WINDOW)

    async def create_mfa_session(
        self, user_id: uuid.UUID, ip_address: Optional[str] = None, user_agent: Optional[str] = None
    ) -> uuid.UUID:
        session = MFASession(
            user_id=user_id,
            ip_address=ip_address,
            user_agent=user_agent,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=settings.MFA_SESSION_TTL_MINUTES),
        )
        self.db.add(session)
        await self.db.flush()
        return session.id

    async def validate_mfa_session(self, session_id: uuid.UUID, user_id: uuid.UUID) -> bool:
        session = await self.db.get(MFASession, session_id)
        if not session:
            return False
        if session.is_consumed:
            return False
        if session.expires_at < datetime.now(timezone.utc):
            return False
        if session.user_id != user_id:
            return False
        session.is_consumed = True
        await self.db.flush()
        return True

    async def validate_mfa_and_verify(
        self, session_id: uuid.UUID, totp_code: str
    ) -> Optional[uuid.UUID]:
        session = await self.db.get(MFASession, session_id)
        if not session or session.is_consumed or session.expires_at < datetime.now(timezone.utc):
            return None

        mfa = await self._get_mfa_settings(session.user_id)
        if not mfa or not mfa.is_enabled or not mfa.totp_secret:
            return None

        try:
            secret = self._decrypt_secret(mfa)
        except ValueError:
            return None

        totp = pyotp.TOTP(secret, interval=TOTP_INTERVAL)
        if not totp.verify(totp_code, valid_window=settings.MFA_TOKEN_VALIDITY_WINDOW):
            return None

        session.is_consumed = True
        await self.db.flush()
        return session.user_id

    async def validate_mfa_recovery(
        self, session_id: uuid.UUID, recovery_code: str
    ) -> Optional[uuid.UUID]:
        session = await self.db.get(MFASession, session_id)
        if not session or session.is_consumed or session.expires_at < datetime.now(timezone.utc):
            return None

        valid = await self.verify_with_recovery_code(session.user_id, recovery_code)
        if not valid:
            return None

        session.is_consumed = True
        await self.db.flush()
        return session.user_id

    async def disable(self, user_id: uuid.UUID, password: str, totp_code: str) -> None:
        user = await self.db.get(User, user_id)
        if not user:
            raise ValueError("User not found")

        if not await verify_password_async(password, user.password_hash):
            raise ValueError("Invalid password")

        mfa = await self._get_mfa_settings(user_id)
        if not mfa or not mfa.is_enabled:
            raise ValueError("MFA is not enabled")

        secret = self._decrypt_secret(mfa)
        totp = pyotp.TOTP(secret, interval=TOTP_INTERVAL)
        if not totp.verify(totp_code, valid_window=settings.MFA_TOKEN_VALIDITY_WINDOW):
            raise ValueError("Invalid TOTP code")

        mfa.is_enabled = False
        mfa.totp_secret = None
        mfa.totp_iv = None
        mfa.verified_at = None

        stmt = select(MFARecoveryCode).where(
            MFARecoveryCode.user_id == user_id,
            MFARecoveryCode.is_used == False,
        )
        result = await self.db.execute(stmt)
        for code in result.scalars().all():
            await self.db.delete(code)

        await self.db.flush()

        await self.audit.log(
            user_id=user_id,
            action="mfa.disabled",
            resource="mfa_settings",
            resource_id=str(mfa.id),
        )

    async def generate_recovery_codes(self, user_id: uuid.UUID) -> list[str]:
        mfa = await self._get_mfa_settings(user_id)
        if not mfa or not mfa.is_enabled:
            raise ValueError("MFA must be enabled to generate recovery codes")

        stmt = select(MFARecoveryCode).where(
            MFARecoveryCode.user_id == user_id,
        )
        result = await self.db.execute(stmt)
        for code in result.scalars().all():
            await self.db.delete(code)
        await self.db.flush()

        codes = []
        for _ in range(settings.MFA_RECOVERY_CODES_COUNT):
            plain_code = generate_recovery_code()
            codes.append(plain_code)
            recovery_code = MFARecoveryCode(
                user_id=user_id,
                code_hash=hash_recovery_code(plain_code),
            )
            self.db.add(recovery_code)

        await self.db.flush()

        await self.audit.log(
            user_id=user_id,
            action="mfa.recovery_codes_generated",
            resource="mfa_recovery_codes",
            resource_id=str(user_id),
        )

        return codes

    async def verify_with_recovery_code(self, user_id: uuid.UUID, recovery_code: str) -> bool:
        stmt = select(MFARecoveryCode).where(
            MFARecoveryCode.user_id == user_id,
            MFARecoveryCode.is_used == False,
        )
        result = await self.db.execute(stmt)
        codes = result.scalars().all()

        for code in codes:
            if verify_recovery_code(recovery_code, code.code_hash):
                code.is_used = True
                code.used_at = datetime.now(timezone.utc)
                await self.db.flush()

                await self.audit.log(
                    user_id=user_id,
                    action="mfa.recovery_code_used",
                    resource="mfa_recovery_codes",
                    resource_id=str(code.id),
                )
                return True

        return False

    async def get_status(self, user_id: uuid.UUID) -> dict:
        mfa = await self._get_mfa_settings(user_id)

        if not mfa or not mfa.is_enabled:
            return {
                "is_enabled": False,
                "verified_at": None,
                "recovery_codes_remaining": 0,
            }

        stmt = select(MFARecoveryCode).where(
            MFARecoveryCode.user_id == user_id,
            MFARecoveryCode.is_used == False,
        )
        result = await self.db.execute(stmt)
        remaining = len(result.scalars().all())

        return {
            "is_enabled": True,
            "verified_at": mfa.verified_at,
            "recovery_codes_remaining": remaining,
        }

    async def get_recovery_codes_remaining(self, user_id: uuid.UUID) -> int:
        stmt = select(MFARecoveryCode).where(
            MFARecoveryCode.user_id == user_id,
            MFARecoveryCode.is_used == False,
        )
        result = await self.db.execute(stmt)
        return len(result.scalars().all())

    async def _get_mfa_settings(self, user_id: uuid.UUID) -> Optional[MFASettings]:
        stmt = select(MFASettings).where(MFASettings.user_id == user_id)
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()
