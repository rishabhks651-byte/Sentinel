from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import AsyncGenerator

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.security import hash_password, verify_password, create_access_token, decode_token
from app.models.user import User
from app.models.session import Session
from app.models.mfa import MFASettings, MFARecoveryCode
from app.models.subscription import Subscription, SubscriptionPlan
from app.models.threat import ThreatAnalysis
from app.models.audit import AuditLog
from app.services.auth import AuthService

from app.core.database import Base

# Use aiosqlite for testing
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


@pytest.mark.asyncio
class TestAuthService:
    async def test_register_user(self, db_session: AsyncSession):
        service = AuthService(db_session)
        user = await service.register(
            email="test@example.com",
            password="SecureP@ss1",
            display_name="Test User",
        )
        assert user.email == "test@example.com"
        assert user.display_name == "Test User"
        assert user.email_verification_token is not None
        assert not user.is_verified

    async def test_register_duplicate_email(self, db_session: AsyncSession):
        service = AuthService(db_session)
        await service.register(
            email="test@example.com",
            password="SecureP@ss1",
            display_name="Test User",
        )
        with pytest.raises(ValueError, match="Email already registered"):
            await service.register(
                email="test@example.com",
                password="SecureP@ss1",
                display_name="Test User 2",
            )

    async def test_authenticate_valid(self, db_session: AsyncSession):
        service = AuthService(db_session)
        await service.register(
            email="test@example.com",
            password="SecureP@ss1",
            display_name="Test User",
        )
        user = await service.authenticate(
            email="test@example.com",
            password="SecureP@ss1",
        )
        assert user.email == "test@example.com"
        assert user.failed_login_attempts == 0

    async def test_authenticate_invalid_password(self, db_session: AsyncSession):
        service = AuthService(db_session)
        await service.register(
            email="test@example.com",
            password="SecureP@ss1",
            display_name="Test User",
        )
        with pytest.raises(ValueError, match="Invalid email or password"):
            await service.authenticate(
                email="test@example.com",
                password="WrongP@ss1",
            )

    async def test_authenticate_nonexistent(self, db_session: AsyncSession):
        service = AuthService(db_session)
        with pytest.raises(ValueError, match="Invalid email or password"):
            await service.authenticate(
                email="nonexistent@example.com",
                password="SecureP@ss1",
            )

    async def test_account_lockout(self, db_session: AsyncSession):
        service = AuthService(db_session)
        await service.register(
            email="test@example.com",
            password="SecureP@ss1",
            display_name="Test User",
        )

        for _ in range(5):
            with pytest.raises(ValueError, match="Invalid email or password"):
                await service.authenticate(
                    email="test@example.com",
                    password="WrongP@ss1",
                )

        user = await service._get_user_by_email("test@example.com")
        assert user.failed_login_attempts >= 5
        assert user.locked_until is not None

    async def test_verify_email(self, db_session: AsyncSession):
        service = AuthService(db_session)
        user = await service.register(
            email="test@example.com",
            password="SecureP@ss1",
            display_name="Test User",
        )

        token = user.email_verification_token
        verified = await service.verify_email(token)
        assert verified.is_verified
        assert verified.email_verification_token is None

    async def test_verify_email_invalid_token(self, db_session: AsyncSession):
        service = AuthService(db_session)
        with pytest.raises(ValueError, match="Invalid verification token"):
            await service.verify_email("invalid-token")

    async def test_password_reset_flow(self, db_session: AsyncSession):
        service = AuthService(db_session)
        await service.register(
            email="test@example.com",
            password="SecureP@ss1",
            display_name="Test User",
        )

        await service.initiate_password_reset("test@example.com")
        user = await service._get_user_by_email("test@example.com")
        assert user.password_reset_token is not None

        new_password = "NewSecureP@ss2"
        result = await service.confirm_password_reset(
            user.password_reset_token, new_password
        )
        assert result.password_reset_at is not None

        auth_user = await service.authenticate(
            email="test@example.com",
            password=new_password,
        )
        assert auth_user.email == "test@example.com"

    async def test_change_password(self, db_session: AsyncSession):
        service = AuthService(db_session)
        user = await service.register(
            email="test@example.com",
            password="SecureP@ss1",
            display_name="Test User",
        )

        await service.change_password(
            user.id, "SecureP@ss1", "NewSecureP@ss2"
        )

        auth_user = await service.authenticate(
            email="test@example.com",
            password="NewSecureP@ss2",
        )
        assert auth_user.email == "test@example.com"

    async def test_change_password_wrong_current(self, db_session: AsyncSession):
        service = AuthService(db_session)
        user = await service.register(
            email="test@example.com",
            password="SecureP@ss1",
            display_name="Test User",
        )

        with pytest.raises(ValueError, match="Current password is incorrect"):
            await service.change_password(
                user.id, "WrongP@ss1", "NewSecureP@ss2"
            )

    async def test_create_session(self, db_session: AsyncSession):
        service = AuthService(db_session)
        user = await service.register(
            email="test@example.com",
            password="SecureP@ss1",
            display_name="Test User",
        )

        refresh = await service.create_session(user, {"ip_address": "127.0.0.1"})
        assert refresh is not None

        sessions = await service.get_user_sessions(user.id)
        assert len(sessions) == 1
        assert sessions[0].ip_address == "127.0.0.1"

    async def test_revoke_session(self, db_session: AsyncSession):
        service = AuthService(db_session)
        user = await service.register(
            email="test@example.com",
            password="SecureP@ss1",
            display_name="Test User",
        )

        await service.create_session(user, {"ip_address": "127.0.0.1"})
        sessions = await service.get_user_sessions(user.id)
        assert len(sessions) == 1

        await service.revoke_session(sessions[0].id, user.id)
        sessions = await service.get_user_sessions(user.id)
        assert not sessions[0].is_active

    async def test_revoke_all_sessions(self, db_session: AsyncSession):
        service = AuthService(db_session)
        user = await service.register(
            email="test@example.com",
            password="SecureP@ss1",
            display_name="Test User",
        )

        await service.create_session(user, {"ip_address": "127.0.0.1"})
        await service.create_session(user, {"ip_address": "192.168.1.1"})

        await service.revoke_all_sessions(user.id)

        sessions = await service.get_user_sessions(user.id)
        for s in sessions:
            assert not s.is_active
