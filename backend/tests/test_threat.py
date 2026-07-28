from __future__ import annotations

import json
import uuid
from typing import AsyncGenerator, AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.database import Base, get_db
from app.core.security import create_access_token
from app.models.threat import ThreatAnalysis, UsageRecord
from app.models.user import User
from app.models.subscription import Subscription, SubscriptionPlan
from app.models.audit import AuditLog
from app.models.mfa import MFARecoveryCode, MFASettings
from app.models.session import Session
from app.main import app as sentinel_app

from app.services.threat.scoring import (
    calculate_risk_score,
    calculate_confidence,
    compute_risk_level,
)
from app.services.threat.network import (
    is_private_ip,
    is_cloud_metadata_ip,
    validate_no_ssrf,
)
from app.services.threat.service import ThreatAnalysisService
from app.services.subscription import SubscriptionService

TEST_DB_URL = "sqlite+aiosqlite://"


@pytest_asyncio.fixture
async def engine():
    engine = create_async_engine(TEST_DB_URL, echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest_asyncio.fixture
async def session_maker(engine):
    return async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


@pytest_asyncio.fixture
async def db_session(session_maker) -> AsyncIterator[AsyncSession]:
    async with session_maker() as session:
        yield session


@pytest_asyncio.fixture
async def override_get_db(session_maker):
    async def _override():
        async with session_maker() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise
            finally:
                await session.close()
    sentinel_app.dependency_overrides[get_db] = _override
    yield
    sentinel_app.dependency_overrides.pop(get_db, None)


@pytest_asyncio.fixture
async def test_user(db_session: AsyncSession) -> User:
    user = User(
        email="threat_test@example.com",
        password_hash="fake-hash",
        display_name="Threat Test User",
        is_verified=True,
    )
    db_session.add(user)
    await db_session.commit()
    return user


@pytest_asyncio.fixture
async def second_user(db_session: AsyncSession) -> User:
    user = User(
        email="threat_second@example.com",
        password_hash="fake-hash-2",
        display_name="Second User",
        is_verified=True,
    )
    db_session.add(user)
    await db_session.commit()
    return user


@pytest_asyncio.fixture
async def auth_headers(test_user: User) -> dict:
    token = create_access_token(subject=str(test_user.id))
    return {"Authorization": f"Bearer {token}"}


@pytest_asyncio.fixture
async def second_auth_headers(second_user: User) -> dict:
    token = create_access_token(subject=str(second_user.id))
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.asyncio
class TestThreatAPI:
    async def test_analyze_url_unauthenticated(self, override_get_db):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/threats/analyze",
                json={"input_type": "url", "input_value": "https://example.com"},
            )
            assert resp.status_code == 401

    async def test_analyze_url_success(self, override_get_db, test_user, auth_headers):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/threats/analyze",
                json={"input_type": "url", "input_value": "https://example.com"},
                headers=auth_headers,
            )
            assert resp.status_code == 201
            data = resp.json()
            assert data["input_type"] == "url"
            assert data["analysis_status"] in ("completed", "running")
            assert data["is_completed"] is True

    async def test_analyze_domain(self, override_get_db, test_user, auth_headers):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/threats/analyze",
                json={"input_type": "domain", "input_value": "example.com"},
                headers=auth_headers,
            )
            assert resp.status_code == 201
            data = resp.json()
            assert data["input_type"] == "domain"
            assert data["normalized_input"] == "example.com"
            assert data["risk_score"] is not None
            assert data["risk_level"] is not None
            assert data["confidence"] is not None

    async def test_analyze_ip(self, override_get_db, test_user, auth_headers):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/threats/analyze",
                json={"input_type": "ip", "input_value": "8.8.8.8"},
                headers=auth_headers,
            )
            assert resp.status_code == 201
            data = resp.json()
            assert data["input_type"] == "ip"
            assert data["analysis_status"] == "completed"

    async def test_analyze_hash(self, override_get_db, test_user, auth_headers):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/threats/analyze",
                json={
                    "input_type": "hash",
                    "input_value": "d41d8cd98f00b204e9800998ecf8427e",
                },
                headers=auth_headers,
            )
            assert resp.status_code == 201
            data = resp.json()
            assert data["input_type"] == "hash"
            assert data["analysis_status"] == "completed"

    async def test_analyze_invalid_input_type(self, override_get_db, test_user, auth_headers):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/threats/analyze",
                json={"input_type": "invalid", "input_value": "test"},
                headers=auth_headers,
            )
            assert resp.status_code == 422

    async def test_analyze_private_ip_ssrf_blocked(self, override_get_db, test_user, auth_headers):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/threats/analyze",
                json={"input_type": "ip", "input_value": "127.0.0.1"},
                headers=auth_headers,
            )
            assert resp.status_code == 201
            data = resp.json()
            assert data["risk_level"] in ("high", "medium")
            assert data["risk_score"] is not None

    async def test_get_analysis_by_id(self, override_get_db, test_user, auth_headers):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            create_resp = await client.post(
                "/api/v1/threats/analyze",
                json={"input_type": "domain", "input_value": "example.org"},
                headers=auth_headers,
            )
            assert create_resp.status_code == 201
            aid = create_resp.json()["id"]

            get_resp = await client.get(
                f"/api/v1/threats/{aid}",
                headers=auth_headers,
            )
            assert get_resp.status_code == 200
            data = get_resp.json()
            assert data["id"] == aid
            assert data["input_type"] == "domain"

    async def test_get_analysis_not_found(self, override_get_db, test_user, auth_headers):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get(
                f"/api/v1/threats/{uuid.uuid4()}",
                headers=auth_headers,
            )
            assert resp.status_code == 404

    async def test_get_analysis_history(self, override_get_db, test_user, auth_headers):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            for val in ["example1.com", "example2.com"]:
                await client.post(
                    "/api/v1/threats/analyze",
                    json={"input_type": "domain", "input_value": val},
                    headers=auth_headers,
                )

            resp = await client.get(
                "/api/v1/threats/",
                headers=auth_headers,
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["total"] >= 2
            assert len(data["items"]) >= 2

    async def test_get_analysis_history_pagination(self, override_get_db, test_user, auth_headers):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            for val in [f"page-test-{i}.com" for i in range(5)]:
                await client.post(
                    "/api/v1/threats/analyze",
                    json={"input_type": "domain", "input_value": val},
                    headers=auth_headers,
                )

            resp = await client.get(
                "/api/v1/threats/?page=1&page_size=2",
                headers=auth_headers,
            )
            assert resp.status_code == 200
            data = resp.json()
            assert len(data["items"]) == 2
            assert data["page"] == 1
            assert data["page_size"] == 2

    async def test_usage_records_created(self, override_get_db, db_session, test_user, auth_headers):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/threats/analyze",
                json={"input_type": "domain", "input_value": "usage-test.example"},
                headers=auth_headers,
            )
            assert resp.status_code == 201

            stmt = select(UsageRecord).where(
                UsageRecord.user_id == test_user.id
            )
            result = await db_session.execute(stmt)
            records = result.scalars().all()
            assert len(records) >= 1

    async def test_analyze_invalid_hash(self, override_get_db, test_user, auth_headers):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/threats/analyze",
                json={"input_type": "hash", "input_value": "not-a-valid-hash"},
                headers=auth_headers,
            )
            assert resp.status_code == 201
            data = resp.json()
            assert data["analysis_status"] == "completed"
            assert data["risk_level"] in ("low", "none")

    async def test_user_cannot_see_other_users_analysis(self, override_get_db, test_user, auth_headers, second_user, second_auth_headers):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/threats/analyze",
                json={"input_type": "domain", "input_value": "user1.example"},
                headers=auth_headers,
            )
            assert resp.status_code == 201
            aid = resp.json()["id"]

            resp2 = await client.get(
                f"/api/v1/threats/{aid}",
                headers=second_auth_headers,
            )
            assert resp2.status_code == 404

    async def test_analysis_provider_results_structure(self, override_get_db, test_user, auth_headers):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/threats/analyze",
                json={"input_type": "domain", "input_value": "example.com"},
                headers=auth_headers,
            )
            assert resp.status_code == 201
            data = resp.json()
            if data["provider_results"]:
                dns_result = data["provider_results"].get("dns", {})
                assert "status" in dns_result
                assert dns_result["status"] in ("success", "error", "unavailable")

    async def test_analysis_evidence_structure(self, override_get_db, test_user, auth_headers):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/threats/analyze",
                json={"input_type": "domain", "input_value": "example.net"},
                headers=auth_headers,
            )
            assert resp.status_code == 201
            data = resp.json()
            if data["evidence"]:
                assert "domain" in data["evidence"] or "hostname" in data["evidence"]

    async def test_analysis_isolation_between_users(self, override_get_db, test_user, auth_headers, second_user, second_auth_headers):
        transport = ASGITransport(app=sentinel_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            await client.post(
                "/api/v1/threats/analyze",
                json={"input_type": "domain", "input_value": "isolated1.example"},
                headers=auth_headers,
            )
            await client.post(
                "/api/v1/threats/analyze",
                json={"input_type": "domain", "input_value": "isolated2.example"},
                headers=second_auth_headers,
            )

            resp1 = await client.get("/api/v1/threats/", headers=auth_headers)
            assert resp1.status_code == 200, f"Expected 200, got {resp1.status_code}: {resp1.text}"
            data1 = resp1.json()
            resp2 = await client.get("/api/v1/threats/", headers=second_auth_headers)
            assert resp2.status_code == 200, f"Expected 200, got {resp2.status_code}: {resp2.text}"
            data2 = resp2.json()

            user1_vals = {i["input_value"] for i in data1["items"]}
            user2_vals = {i["input_value"] for i in data2["items"]}
            assert "isolated1.example" in user1_vals
            assert "isolated2.example" in user2_vals
            assert "isolated1.example" not in user2_vals
            assert "isolated2.example" not in user1_vals


@pytest.mark.asyncio
class TestScoring:
    async def test_empty_indicators(self):
        assert calculate_risk_score([]) == 0

    async def test_single_indicator(self):
        indicators = [{"type": "dns_no_resolution", "severity": "high", "description": "test"}]
        score = calculate_risk_score(indicators)
        assert 0 < score <= 100

    async def test_multiple_indicators_increase_score(self):
        single = [{"type": "dns_no_resolution", "severity": "high", "description": "test"}]
        multi = [
            {"type": "dns_no_resolution", "severity": "high", "description": "test"},
            {"type": "tls_invalid", "severity": "high", "description": "test"},
        ]
        assert calculate_risk_score(multi) > calculate_risk_score(single)

    async def test_max_score_capped(self):
        high_score = calculate_risk_score([
            {"type": "virustotal_malicious", "severity": "high", "description": "test"},
            {"type": "dns_no_resolution", "severity": "high", "description": "test"},
            {"type": "abuseipdb_score", "severity": "high", "description": "test"},
            {"type": "tls_invalid", "severity": "high", "description": "test"},
        ])
        assert high_score <= 100

    async def test_confidence_empty(self):
        assert calculate_confidence({}) == "low"

    async def test_confidence_high(self):
        results = {
            "dns": {"status": "success", "data": {"ip_count": 2}},
            "http": {"status": "success", "data": {"status_code": 200}},
        }
        assert calculate_confidence(results) == "high"

    async def test_confidence_medium(self):
        results = {
            "dns": {"status": "success", "data": {"ip_count": 2}},
            "vt": {"status": "error", "error": "timeout"},
        }
        assert calculate_confidence(results) == "medium"

    async def test_confidence_low(self):
        assert calculate_confidence({"dns": {"status": "error", "error": "timeout"}}) == "low"

    async def test_risk_levels(self):
        assert compute_risk_level(0) == "none"
        assert compute_risk_level(20) == "low"
        assert compute_risk_level(50) == "medium"
        assert compute_risk_level(80) == "high"


@pytest.mark.asyncio
class TestNetworkSecurity:
    async def test_is_private_ip(self):
        assert is_private_ip("127.0.0.1") is True
        assert is_private_ip("10.0.0.1") is True
        assert is_private_ip("192.168.1.1") is True
        assert is_private_ip("172.16.0.1") is True
        assert is_private_ip("8.8.8.8") is False
        assert is_private_ip("::1") is True

    async def test_is_cloud_metadata_ip(self):
        assert is_cloud_metadata_ip("169.254.169.254") is True
        assert is_cloud_metadata_ip("8.8.8.8") is False

    async def test_validate_no_ssrf(self):
        assert validate_no_ssrf("127.0.0.1") is not None
        assert validate_no_ssrf("169.254.169.254") is not None
        assert validate_no_ssrf("8.8.8.8") is None
        assert validate_no_ssrf("example.com") is None


@pytest.mark.asyncio
class TestUsageLimits:
    async def test_get_daily_usage(self, session_maker, test_user):
        async with session_maker() as db_session:
            service = ThreatAnalysisService(db_session)
            used = await service.get_daily_usage(test_user.id)
            assert isinstance(used, int)

    async def test_check_usage_limit(self, session_maker, test_user):
        async with session_maker() as db_session:
            service = ThreatAnalysisService(db_session)
            allowed, used, limit = await service.check_usage_limit(test_user.id, "free")
            assert isinstance(allowed, bool)
            assert isinstance(used, int)
            assert limit == 5

    async def test_usage_limit_free_tier(self, session_maker, test_user):
        async with session_maker() as db_session:
            service = ThreatAnalysisService(db_session)
            allowed, used, limit = await service.check_usage_limit(test_user.id, "free")
            assert limit == 5

    async def test_usage_limit_pro_tier(self, session_maker, test_user):
        async with session_maker() as db_session:
            service = ThreatAnalysisService(db_session)
            allowed, used, limit = await service.check_usage_limit(test_user.id, "pro")
            assert limit == 500
