from __future__ import annotations

import uuid
from typing import AsyncGenerator

import pyotp
import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.core.database import Base
from app.core.security import decrypt_aes_gcm, hash_recovery_code, verify_recovery_code, generate_recovery_code
from app.models.session import Session
from app.models.threat import ThreatAnalysis
from app.models.subscription import Subscription, SubscriptionPlan
from app.models.mfa import MFARecoveryCode, MFASettings
from app.models.user import User
from app.services.mfa import MFAService

TEST_DB_URL = "sqlite+aiosqlite://"

TOTP_INTERVAL = 30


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
        email="mfa_test@example.com",
        password_hash="fake-hash",
        display_name="MFA Test User",
        is_verified=True,
    )
    db_session.add(user)
    await db_session.flush()
    return user


@pytest.mark.asyncio
class TestMFAService:
    async def test_setup_mfa(self, db_session: AsyncSession, test_user: User):
        service = MFAService(db_session)
        result = await service.setup(test_user.id)

        assert "qr_code" in result
        assert "uri" in result

    async def _generate_totp_code_for_user(self, db_session: AsyncSession, user_id: uuid.UUID) -> str:
        stmt = select(MFASettings).where(MFASettings.user_id == user_id)
        result = await db_session.execute(stmt)
        mfa = result.scalar_one_or_none()
        assert mfa is not None
        secret = decrypt_aes_gcm(mfa.totp_secret, settings.ENCRYPTION_KEY.get_secret_value())
        totp = pyotp.TOTP(secret, interval=TOTP_INTERVAL)
        return totp.now()

    async def test_enable_mfa_valid_code(self, db_session: AsyncSession, test_user: User):
        service = MFAService(db_session)
        await service.setup(test_user.id)

        code = await self._generate_totp_code_for_user(db_session, test_user.id)
        await service.enable(test_user.id, code)

        status = await service.get_status(test_user.id)
        assert status["is_enabled"] is True

    async def test_enable_mfa_invalid_code(self, db_session: AsyncSession, test_user: User):
        service = MFAService(db_session)
        await service.setup(test_user.id)

        with pytest.raises(ValueError, match="Invalid TOTP code"):
            await service.enable(test_user.id, "000000")

    async def test_verify_mfa_valid(self, db_session: AsyncSession, test_user: User):
        service = MFAService(db_session)
        await service.setup(test_user.id)

        code = await self._generate_totp_code_for_user(db_session, test_user.id)
        await service.enable(test_user.id, code)

        new_code = await self._generate_totp_code_for_user(db_session, test_user.id)
        valid = await service.verify(test_user.id, new_code)
        assert valid is True

    async def test_verify_mfa_disabled(self, db_session: AsyncSession, test_user: User):
        service = MFAService(db_session)
        valid = await service.verify(test_user.id, "123456")
        assert valid is False

    async def test_disable_mfa(self, db_session: AsyncSession, test_user: User):
        from app.core.security import hash_password
        test_user.password_hash = hash_password("TestP@ss1")
        await db_session.flush()

        service = MFAService(db_session)
        await service.setup(test_user.id)

        code = await self._generate_totp_code_for_user(db_session, test_user.id)
        await service.enable(test_user.id, code)

        new_code = await self._generate_totp_code_for_user(db_session, test_user.id)
        await service.disable(test_user.id, "TestP@ss1", new_code)

        status = await service.get_status(test_user.id)
        assert status["is_enabled"] is False

    async def test_disable_mfa_wrong_password(self, db_session: AsyncSession, test_user: User):
        from app.core.security import hash_password
        test_user.password_hash = hash_password("TestP@ss1")
        await db_session.flush()

        service = MFAService(db_session)
        await service.setup(test_user.id)

        code = await self._generate_totp_code_for_user(db_session, test_user.id)
        await service.enable(test_user.id, code)

        new_code = await self._generate_totp_code_for_user(db_session, test_user.id)
        with pytest.raises(ValueError, match="Invalid password"):
            await service.disable(test_user.id, "WrongP@ss1", new_code)

    async def test_recovery_codes_generation(self, db_session: AsyncSession, test_user: User):
        service = MFAService(db_session)
        await service.setup(test_user.id)

        code = await self._generate_totp_code_for_user(db_session, test_user.id)
        await service.enable(test_user.id, code)

        codes = await service.generate_recovery_codes(test_user.id)
        assert len(codes) == settings.MFA_RECOVERY_CODES_COUNT

        status = await service.get_status(test_user.id)
        assert status["recovery_codes_remaining"] == settings.MFA_RECOVERY_CODES_COUNT

    async def test_verify_recovery_code(self, db_session: AsyncSession, test_user: User):
        service = MFAService(db_session)
        await service.setup(test_user.id)

        code = await self._generate_totp_code_for_user(db_session, test_user.id)
        await service.enable(test_user.id, code)

        codes = await service.generate_recovery_codes(test_user.id)

        valid = await service.verify_with_recovery_code(test_user.id, codes[0])
        assert valid is True

        status = await service.get_status(test_user.id)
        assert status["recovery_codes_remaining"] == settings.MFA_RECOVERY_CODES_COUNT - 1

    async def test_verify_recovery_code_invalid(self, db_session: AsyncSession, test_user: User):
        service = MFAService(db_session)
        valid = await service.verify_with_recovery_code(test_user.id, "invalid-code")
        assert valid is False

    async def test_recovery_code_reuse_blocked(self, db_session: AsyncSession, test_user: User):
        service = MFAService(db_session)
        await service.setup(test_user.id)

        code = await self._generate_totp_code_for_user(db_session, test_user.id)
        await service.enable(test_user.id, code)

        codes = await service.generate_recovery_codes(test_user.id)

        valid1 = await service.verify_with_recovery_code(test_user.id, codes[0])
        assert valid1 is True

        valid2 = await service.verify_with_recovery_code(test_user.id, codes[0])
        assert valid2 is False


class TestRecoveryCodeHashing:
    def test_hash_and_verify(self):
        code = generate_recovery_code()
        hashed = hash_recovery_code(code)
        assert hashed != code
        assert verify_recovery_code(code, hashed)

    def test_wrong_code(self):
        code = generate_recovery_code()
        hashed = hash_recovery_code(code)
        assert not verify_recovery_code("wrong-code", hashed)

    def test_different_hashes(self):
        code1 = generate_recovery_code()
        code2 = generate_recovery_code()
        hash1 = hash_recovery_code(code1)
        hash2 = hash_recovery_code(code2)
        assert hash1 != hash2
