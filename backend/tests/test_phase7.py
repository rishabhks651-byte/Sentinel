from __future__ import annotations

import json
import uuid
from typing import AsyncIterator
from datetime import datetime, timezone, timedelta

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.database import Base, get_db
from app.core.security import create_access_token
from app.main import app as sentinel_app

from app.models.user import User
from app.models.subscription import Subscription, SubscriptionPlan
from app.models.threat import ThreatAnalysis
from app.models.ai_analysis import AIAnalysis
from app.models.investigation import (
    Investigation,
    InvestigationNote,
    InvestigationAnalysis,
    InvestigationStatus,
    InvestigationPriority,
)
from app.models.notification import Notification
from app.models.report import SavedReport

from app.services.investigation import InvestigationService
from app.services.notification import NotificationService
from app.services.report import ReportService
from app.services.dashboard import DashboardService

pytestmark = pytest.mark.asyncio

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
async def test_user(db_session: AsyncSession) -> User:
    user = User(
        id=uuid.uuid4(),
        email="test@example.com",
        password_hash="dummy_hash",
        display_name="Test User",
        is_active=True,
        is_verified=True,
    )
    db_session.add(user)
    await db_session.flush()

    plan = SubscriptionPlan(
        id=uuid.uuid4(),
        name="Free",
        slug="free",
        description="Free plan",
        price_cents=0,
        currency="usd",
        interval="month",
        is_active=True,
        sort_order=0,
        features={
            "max_scans_per_day": 10,
            "url_analysis": True,
            "domain_analysis": True,
            "ip_analysis": True,
            "file_hash_analysis": True,
            "ai_analysis": True,
            "analysis_history_days": 7,
        },
    )
    db_session.add(plan)
    await db_session.flush()

    sub = Subscription(
        id=uuid.uuid4(),
        user_id=user.id,
        plan_id=plan.id,
        status="active",
        is_active=True,
    )
    db_session.add(sub)
    await db_session.flush()

    return user


@pytest_asyncio.fixture
async def second_user(db_session: AsyncSession) -> User:
    user = User(
        id=uuid.uuid4(),
        email="other@example.com",
        password_hash="dummy_hash",
        display_name="Other User",
        is_active=True,
        is_verified=True,
    )
    db_session.add(user)
    await db_session.flush()
    return user


@pytest_asyncio.fixture
async def test_analysis(db_session: AsyncSession, test_user: User) -> ThreatAnalysis:
    analysis = ThreatAnalysis(
        id=uuid.uuid4(),
        user_id=test_user.id,
        input_type="url",
        input_value="https://example.com",
        normalized_input="https://example.com",
        risk_score=0,
        risk_level="low",
        confidence="low",
        analysis_status="completed",
        is_completed=True,
        summary="Test analysis",
        evidence={
            "normalized_evidence": [
                {
                    "type": "no_detection",
                    "source": "virustotal",
                    "severity": "low",
                    "confidence": 0.5,
                    "explanation": "No detections",
                }
            ],
            "provider_agreement": {"agreement": "agree_benign", "malicious_sources": 0, "benign_sources": 1},
            "conflicts": [],
        },
        provider_results={
            "virustotal": {"source": "virustotal", "status": "no_data", "data": {}, "confidence_contribution": 0.5},
            "dns": {"source": "dns", "status": "success", "data": {"ip_addresses": ["1.2.3.4"], "risk_flags": []}, "confidence_contribution": 0.7},
        },
        duration_ms=100,
        analyzed_at=datetime.now(timezone.utc),
    )
    db_session.add(analysis)
    await db_session.flush()
    return analysis


# ===========================================================
# INVESTIGATION TESTS
# ===========================================================

async def test_create_basic(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(
        user_id=test_user.id,
        title="Test Investigation",
        description="A test investigation",
        priority="high",
    )
    assert inv.id is not None
    assert inv.title == "Test Investigation"
    assert inv.description == "A test investigation"
    assert inv.status == InvestigationStatus.OPEN.value
    assert inv.priority == "high"
    assert inv.user_id == test_user.id
    assert inv.tags == []


async def test_create_with_tags(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(
        user_id=test_user.id,
        title="Tagged Investigation",
        tags=["phishing", "malware", "incident-2026"],
    )
    assert inv.tags == ["phishing", "malware", "incident-2026"]


async def test_create_defaults(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(
        user_id=test_user.id,
        title="Default Investigation",
    )
    assert inv.status == "open"
    assert inv.priority == "medium"
    assert inv.tags == []


async def test_get_by_owner(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="My Investigation")
    fetched = await service.get(inv.id, test_user.id)
    assert fetched.id == inv.id
    assert fetched.title == "My Investigation"


async def test_get_by_other_user_fails(db_session: AsyncSession, test_user: User, second_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Private Investigation")
    with pytest.raises(Exception):
        await service.get(inv.id, second_user.id)


async def test_get_nonexistent_fails(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    with pytest.raises(Exception):
        await service.get(uuid.uuid4(), test_user.id)


async def test_update_title(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Original Title")
    updated = await service.update(inv.id, test_user.id, {"title": "Updated Title"})
    assert updated.title == "Updated Title"


async def test_update_status(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Status Test")
    updated = await service.update(inv.id, test_user.id, {"status": "resolved"})
    assert updated.status == "resolved"


async def test_update_tags(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Tag Update")
    updated = await service.update(inv.id, test_user.id, {"tags": ["new-tag"]})
    assert updated.tags == ["new-tag"]


async def test_update_other_user_fails(db_session: AsyncSession, test_user: User, second_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Private")
    with pytest.raises(Exception):
        await service.update(inv.id, second_user.id, {"title": "Hacked"})


async def test_delete_investigation(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="To Delete")
    await service.delete(inv.id, test_user.id)
    with pytest.raises(Exception):
        await service.get(inv.id, test_user.id)


async def test_delete_cascades_notes(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Cascade Test")
    await service.add_note(inv.id, test_user.id, "Test note")
    await service.delete(inv.id, test_user.id)
    with pytest.raises(Exception):
        await service.get(inv.id, test_user.id)


async def test_search_by_title(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    await service.create(user_id=test_user.id, title="Phishing Investigation")
    await service.create(user_id=test_user.id, title="Malware Analysis")
    items, total = await service.search(user_id=test_user.id, title="Phishing")
    assert total == 1
    assert items[0].title == "Phishing Investigation"


async def test_search_by_status(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    await service.create(user_id=test_user.id, title="Open Case")
    inv2 = await service.create(user_id=test_user.id, title="Resolved Case")
    await service.update(inv2.id, test_user.id, {"status": "resolved"})
    items, total = await service.search(user_id=test_user.id, status="resolved")
    assert total == 1
    assert items[0].title == "Resolved Case"


async def test_search_by_priority(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    await service.create(user_id=test_user.id, title="Critical Issue", priority="critical")
    await service.create(user_id=test_user.id, title="Low Priority", priority="low")
    items, total = await service.search(user_id=test_user.id, priority="critical")
    assert total == 1


async def test_search_pagination(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    for i in range(5):
        await service.create(user_id=test_user.id, title=f"Case {i}")
    items, total = await service.search(user_id=test_user.id, page=1, page_size=2)
    assert total == 5
    assert len(items) == 2


async def test_search_other_user_isolation(db_session: AsyncSession, test_user: User, second_user: User):
    service = InvestigationService(db_session)
    await service.create(user_id=test_user.id, title="User 1 Case")
    await service.create(user_id=second_user.id, title="User 2 Case")
    items, total = await service.search(user_id=test_user.id)
    assert total == 1
    assert items[0].title == "User 1 Case"


# ===========================================================
# INVESTIGATION NOTE TESTS
# ===========================================================

async def test_add_note(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Note Test")
    note = await service.add_note(inv.id, test_user.id, "This is a user note")
    assert note.content == "This is a user note"
    assert note.author_id == test_user.id
    assert note.investigation_id == inv.id


async def test_update_note(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Note Update Test")
    note = await service.add_note(inv.id, test_user.id, "Original")
    updated = await service.update_note(inv.id, note.id, test_user.id, "Updated content")
    assert updated.content == "Updated content"


async def test_delete_note(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Note Delete Test")
    note = await service.add_note(inv.id, test_user.id, "To delete")
    await service.delete_note(inv.id, note.id, test_user.id)
    with pytest.raises(Exception):
        await service.update_note(inv.id, note.id, test_user.id, "Should fail")


async def test_note_user_isolation(db_session: AsyncSession, test_user: User, second_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Isolation Test")
    note = await service.add_note(inv.id, test_user.id, "My note")
    with pytest.raises(Exception):
        await service.update_note(inv.id, note.id, second_user.id, "Should fail")


# ===========================================================
# TAG TESTS
# ===========================================================

async def test_add_tag(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Tag Test")
    updated = await service.add_tag(inv.id, test_user.id, "phishing")
    assert "phishing" in (updated.tags or [])


async def test_add_tag_normalizes(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Normalize Test")
    updated = await service.add_tag(inv.id, test_user.id, "Phishing Campaign ")
    assert "phishing-campaign" in (updated.tags or [])


async def test_remove_tag(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Remove Tag", tags=["alpha", "beta"])
    updated = await service.remove_tag(inv.id, test_user.id, "alpha")
    assert updated.tags == ["beta"]


async def test_duplicate_tag_not_added(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Dedup", tags=["same"])
    updated = await service.add_tag(inv.id, test_user.id, "same")
    assert updated.tags == ["same"]


# ===========================================================
# ANALYSIS ASSOCIATION TESTS
# ===========================================================

async def test_associate_analysis(db_session: AsyncSession, test_user: User, test_analysis: ThreatAnalysis):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Analysis Assoc")
    link = await service.associate_analysis(inv.id, test_user.id, test_analysis.id, "Primary finding")
    assert link.analysis_id == test_analysis.id
    assert link.label == "Primary finding"


async def test_duplicate_association_fails(db_session: AsyncSession, test_user: User, test_analysis: ThreatAnalysis):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Dup Assoc")
    await service.associate_analysis(inv.id, test_user.id, test_analysis.id)
    with pytest.raises(ValueError, match="already associated"):
        await service.associate_analysis(inv.id, test_user.id, test_analysis.id)


async def test_unauthorized_association_fails(db_session: AsyncSession, test_user: User, second_user: User, test_analysis: ThreatAnalysis):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Private Inv")
    with pytest.raises(Exception):
        await service.associate_analysis(inv.id, second_user.id, test_analysis.id)


async def test_nonexistent_analysis_fails(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Bad Analysis")
    with pytest.raises(Exception):
        await service.associate_analysis(inv.id, test_user.id, uuid.uuid4())


async def test_remove_analysis(db_session: AsyncSession, test_user: User, test_analysis: ThreatAnalysis):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Remove Assoc")
    await service.associate_analysis(inv.id, test_user.id, test_analysis.id)
    await service.remove_analysis(inv.id, test_analysis.id, test_user.id)
    detailed = await service.get(inv.id, test_user.id)
    assert len(detailed.analyses or []) == 0


# ===========================================================
# NOTIFICATION TESTS
# ===========================================================

async def test_create_notification(db_session: AsyncSession, test_user: User):
    service = NotificationService(db_session)
    notif = await service.create(
        user_id=test_user.id,
        type="ANALYSIS_COMPLETED",
        title="Analysis Complete",
        message="Your URL analysis has completed",
        related_resource_id=str(uuid.uuid4()),
        related_resource_type="analysis",
    )
    assert notif.type == "ANALYSIS_COMPLETED"
    assert notif.title == "Analysis Complete"
    assert notif.is_read is False
    assert notif.related_resource_type == "analysis"


async def test_list_notifications(db_session: AsyncSession, test_user: User):
    service = NotificationService(db_session)
    await service.create(user_id=test_user.id, type="TEST", title="Notif 1")
    await service.create(user_id=test_user.id, type="TEST", title="Notif 2")
    items, total, unread = await service.list(test_user.id)
    assert total == 2
    assert unread == 2


async def test_unread_only(db_session: AsyncSession, test_user: User):
    service = NotificationService(db_session)
    n1 = await service.create(user_id=test_user.id, type="TEST", title="Unread")
    await service.mark_read(n1.id, test_user.id)
    await service.create(user_id=test_user.id, type="TEST", title="Also Unread")
    items, total, unread = await service.list(test_user.id, unread_only=True)
    assert total == 1


async def test_notification_user_isolation(db_session: AsyncSession, test_user: User, second_user: User):
    service = NotificationService(db_session)
    await service.create(user_id=test_user.id, type="TEST", title="User 1 Notif")
    await service.create(user_id=second_user.id, type="TEST", title="User 2 Notif")
    items, total, _ = await service.list(test_user.id)
    assert total == 1


async def test_notification_pagination(db_session: AsyncSession, test_user: User):
    service = NotificationService(db_session)
    for i in range(5):
        await service.create(user_id=test_user.id, type="TEST", title=f"Notif {i}")
    items, total, _ = await service.list(test_user.id, page=1, page_size=2)
    assert total == 5
    assert len(items) == 2


async def test_mark_read(db_session: AsyncSession, test_user: User):
    service = NotificationService(db_session)
    notif = await service.create(user_id=test_user.id, type="TEST", title="Unread")
    assert notif.is_read is False
    marked = await service.mark_read(notif.id, test_user.id)
    assert marked.is_read is True


async def test_mark_all_read(db_session: AsyncSession, test_user: User):
    service = NotificationService(db_session)
    await service.create(user_id=test_user.id, type="TEST", title="A")
    await service.create(user_id=test_user.id, type="TEST", title="B")
    count = await service.mark_all_read(test_user.id)
    assert count == 2
    unread = await service.get_unread_count(test_user.id)
    assert unread == 0


async def test_unread_count(db_session: AsyncSession, test_user: User):
    service = NotificationService(db_session)
    await service.create(user_id=test_user.id, type="TEST", title="N1")
    await service.create(user_id=test_user.id, type="TEST", title="N2")
    count = await service.get_unread_count(test_user.id)
    assert count == 2


# ===========================================================
# REPORT TESTS
# ===========================================================

async def test_generate_report(db_session: AsyncSession, test_user: User, test_analysis: ThreatAnalysis):
    service = ReportService(db_session)
    report = await service.generate(
        analysis_id=test_analysis.id,
        user_id=test_user.id,
        include_ai=False,
    )
    assert report.analysis_id == test_analysis.id
    assert report.user_id == test_user.id
    assert report.version == 1
    assert report.evidence_hash is not None
    assert report.report_data is not None


async def test_report_data_content(db_session: AsyncSession, test_user: User, test_analysis: ThreatAnalysis):
    service = ReportService(db_session)
    report = await service.generate(analysis_id=test_analysis.id, user_id=test_user.id)
    data = report.report_data
    assert data["executive_summary"]["target"] == "https://example.com"
    assert data["executive_summary"]["risk_score"] == 0
    assert data["executive_summary"]["risk_level"] == "low"
    assert data["target_information"]["input_type"] == "url"
    assert len(data["evidence"]) > 0
    assert len(data["provider_results"]) > 0


async def test_report_versioning(db_session: AsyncSession, test_user: User, test_analysis: ThreatAnalysis):
    service = ReportService(db_session)
    r1 = await service.generate(analysis_id=test_analysis.id, user_id=test_user.id)
    assert r1.version == 1
    r2 = await service.generate(analysis_id=test_analysis.id, user_id=test_user.id)
    assert r2.version == 2


async def test_report_integrity(db_session: AsyncSession, test_user: User, test_analysis: ThreatAnalysis):
    from app.services.threat.ai_evidence import compute_evidence_hash
    expected_hash = compute_evidence_hash(test_analysis)
    service = ReportService(db_session)
    report = await service.generate(analysis_id=test_analysis.id, user_id=test_user.id)
    assert report.evidence_hash == expected_hash


async def test_get_report(db_session: AsyncSession, test_user: User, test_analysis: ThreatAnalysis):
    service = ReportService(db_session)
    report = await service.generate(analysis_id=test_analysis.id, user_id=test_user.id)
    fetched = await service.get_report(report.id, test_user.id)
    assert fetched.id == report.id


async def test_get_report_unauthorized(db_session: AsyncSession, test_user: User, second_user: User, test_analysis: ThreatAnalysis):
    service = ReportService(db_session)
    report = await service.generate(analysis_id=test_analysis.id, user_id=test_user.id)
    with pytest.raises(Exception):
        await service.get_report(report.id, second_user.id)


async def test_list_reports(db_session: AsyncSession, test_user: User, test_analysis: ThreatAnalysis):
    service = ReportService(db_session)
    await service.generate(analysis_id=test_analysis.id, user_id=test_user.id)
    await service.generate(analysis_id=test_analysis.id, user_id=test_user.id)
    items, total = await service.list_reports(test_analysis.id, test_user.id)
    assert total == 2


async def test_build_pdf_html(db_session: AsyncSession, test_user: User, test_analysis: ThreatAnalysis):
    service = ReportService(db_session)
    report = await service.generate(analysis_id=test_analysis.id, user_id=test_user.id)
    html = service.build_pdf_html(report.report_data)
    assert "<!DOCTYPE html>" in html
    assert "Sentinel Threat Report" in html
    assert "Executive Summary" in html
    assert "Evidence" in html
    assert "Disclaimer" in html


async def test_build_json_export(db_session: AsyncSession, test_user: User, test_analysis: ThreatAnalysis):
    service = ReportService(db_session)
    report = await service.generate(analysis_id=test_analysis.id, user_id=test_user.id)
    json_str = service.build_json_export(report.report_data)
    parsed = json.loads(json_str)
    assert "executive_summary" in parsed
    assert "evidence" in parsed
    assert "provider_results" in parsed
    assert "generator" in parsed
    assert "Sentinel" in parsed["generator"]


async def test_json_no_secrets(db_session: AsyncSession, test_user: User, test_analysis: ThreatAnalysis):
    service = ReportService(db_session)
    report = await service.generate(analysis_id=test_analysis.id, user_id=test_user.id)
    json_str = service.build_json_export(report.report_data)
    assert "api_key" not in json_str.lower()
    assert "password" not in json_str.lower()
    assert "secret" not in json_str.lower()


# ===========================================================
# DASHBOARD TESTS
# ===========================================================

async def test_empty_metrics(db_session: AsyncSession, test_user: User):
    service = DashboardService(db_session)
    metrics = await service.get_metrics(test_user.id, "free")
    assert metrics["total_analyses"] == 0
    assert metrics["analyses_today"] == 0
    assert metrics["threats_detected"] == 0
    assert metrics["investigations_count"] == 0
    assert metrics["unread_notifications"] == 0
    assert metrics["subscription_tier"] == "free"


async def test_metrics_with_data(db_session: AsyncSession, test_user: User, test_analysis: ThreatAnalysis):
    inv_service = InvestigationService(db_session)
    notif_service = NotificationService(db_session)
    await inv_service.create(user_id=test_user.id, title="My Investigation")
    await notif_service.create(user_id=test_user.id, type="TEST", title="Notification")

    dash_service = DashboardService(db_session)
    metrics = await dash_service.get_metrics(test_user.id, "free")

    assert metrics["total_analyses"] > 0
    assert metrics["investigations_count"] == 1
    assert metrics["unread_notifications"] == 1
    assert metrics["daily_limit"] == 5


async def test_metrics_user_isolation(db_session: AsyncSession, test_user: User, second_user: User, test_analysis: ThreatAnalysis):
    dash_service = DashboardService(db_session)
    metrics_user1 = await dash_service.get_metrics(test_user.id, "free")
    metrics_user2 = await dash_service.get_metrics(second_user.id, "free")
    assert metrics_user1["total_analyses"] > 0
    assert metrics_user2["total_analyses"] == 0


async def test_trends_empty(db_session: AsyncSession, test_user: User):
    service = DashboardService(db_session)
    trends = await service.get_trends(test_user.id, days=30)
    assert trends["analyses_per_day"] == []
    assert trends["threats_per_day"] == []
    assert trends["risk_distribution"] == []
    assert trends["type_distribution"] == []


async def test_trends_with_data(db_session: AsyncSession, test_user: User, test_analysis: ThreatAnalysis):
    service = DashboardService(db_session)
    trends = await service.get_trends(test_user.id, days=30)
    assert len(trends["type_distribution"]) > 0
    assert trends["type_distribution"][0]["input_type"] == "url"


async def test_risk_distribution(db_session: AsyncSession, test_user: User, test_analysis: ThreatAnalysis):
    service = DashboardService(db_session)
    trends = await service.get_trends(test_user.id, days=30)
    risk_levels = [r["level"] for r in trends["risk_distribution"]]
    assert "low" in risk_levels


# ===========================================================
# IDOR / SECURITY TESTS
# ===========================================================

async def test_investigation_idor(db_session: AsyncSession, test_user: User, second_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Secret Investigation")
    with pytest.raises(Exception):
        await service.get(inv.id, second_user.id)
    with pytest.raises(Exception):
        await service.update(inv.id, second_user.id, {"title": "Hacked"})
    with pytest.raises(Exception):
        await service.delete(inv.id, second_user.id)


async def test_note_idor(db_session: AsyncSession, test_user: User, second_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Secret")
    note = await service.add_note(inv.id, test_user.id, "Private note")
    with pytest.raises(Exception):
        await service.update_note(inv.id, note.id, second_user.id, "Hacked")
    with pytest.raises(Exception):
        await service.delete_note(inv.id, note.id, second_user.id)


async def test_notification_idor(db_session: AsyncSession, test_user: User, second_user: User):
    service = NotificationService(db_session)
    notif = await service.create(user_id=test_user.id, type="SECRET", title="Private")
    with pytest.raises(Exception):
        await service.mark_read(notif.id, second_user.id)


async def test_report_idor(db_session: AsyncSession, test_user: User, second_user: User, test_analysis: ThreatAnalysis):
    service = ReportService(db_session)
    report = await service.generate(analysis_id=test_analysis.id, user_id=test_user.id)
    with pytest.raises(Exception):
        await service.get_report(report.id, second_user.id)


# ===========================================================
# SUBSCRIPTION ENTITLEMENT TESTS
# ===========================================================

async def test_daily_analysis_limit(db_session: AsyncSession, test_user: User):
    from app.services.threat.service import ThreatAnalysisService, DAILY_ANALYSIS_LIMITS
    service = ThreatAnalysisService(db_session)
    allowed, used, limit = await service.check_usage_limit(test_user.id, "free")
    assert allowed is True
    assert limit == DAILY_ANALYSIS_LIMITS["free"]


async def test_investigation_no_plan_restriction(db_session: AsyncSession, test_user: User):
    service = InvestigationService(db_session)
    inv = await service.create(user_id=test_user.id, title="Free User Investigation")
    assert inv is not None


async def test_report_generation_basic(db_session: AsyncSession, test_user: User, test_analysis: ThreatAnalysis):
    service = ReportService(db_session)
    report = await service.generate(analysis_id=test_analysis.id, user_id=test_user.id)
    assert report is not None


# ===========================================================
# API ENDPOINT TESTS
# ===========================================================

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
async def client(override_get_db, test_user: User):
    token = create_access_token(subject=str(test_user.id), extra_claims={"type": "access"})
    transport = ASGITransport(app=sentinel_app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        ac.headers["Authorization"] = f"Bearer {token}"
        yield ac


@pytest.fixture
def anyio_backend():
    return "asyncio"


async def test_create_investigation_api(client: AsyncClient):
    resp = await client.post("/api/v1/investigations", json={
        "title": "API Test Investigation",
        "priority": "high",
    })
    assert resp.status_code == 201
    data = resp.json()
    assert data["title"] == "API Test Investigation"
    assert data["priority"] == "high"
    assert data["status"] == "open"


async def test_list_investigations_api(client: AsyncClient):
    await client.post("/api/v1/investigations", json={"title": "Case 1"})
    resp = await client.get("/api/v1/investigations")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] >= 1
    assert len(data["items"]) >= 1


async def test_get_investigation_api(client: AsyncClient):
    create_resp = await client.post("/api/v1/investigations", json={"title": "Get Test"})
    inv_id = create_resp.json()["id"]
    resp = await client.get(f"/api/v1/investigations/{inv_id}")
    assert resp.status_code == 200
    assert resp.json()["title"] == "Get Test"


async def test_update_investigation_api(client: AsyncClient):
    create_resp = await client.post("/api/v1/investigations", json={"title": "Update Me"})
    inv_id = create_resp.json()["id"]
    resp = await client.put(f"/api/v1/investigations/{inv_id}", json={"status": "resolved"})
    assert resp.status_code == 200
    assert resp.json()["status"] == "resolved"


async def test_delete_investigation_api(client: AsyncClient):
    create_resp = await client.post("/api/v1/investigations", json={"title": "Delete Me"})
    inv_id = create_resp.json()["id"]
    resp = await client.delete(f"/api/v1/investigations/{inv_id}")
    assert resp.status_code == 204
    get_resp = await client.get(f"/api/v1/investigations/{inv_id}")
    assert get_resp.status_code == 404


async def test_add_note_api(client: AsyncClient):
    create_resp = await client.post("/api/v1/investigations", json={"title": "Note Test"})
    inv_id = create_resp.json()["id"]
    resp = await client.post(f"/api/v1/investigations/{inv_id}/notes", json={"content": "Test note"})
    assert resp.status_code == 201
    assert resp.json()["content"] == "Test note"


async def test_add_tag_api(client: AsyncClient):
    create_resp = await client.post("/api/v1/investigations", json={"title": "Tag Test"})
    inv_id = create_resp.json()["id"]
    resp = await client.post(f"/api/v1/investigations/{inv_id}/tags", json={"tag": "phishing"})
    assert resp.status_code == 200
    assert "phishing" in resp.json()["tags"]


async def test_list_with_filters_api(client: AsyncClient):
    await client.post("/api/v1/investigations", json={"title": "High Priority Case", "priority": "high"})
    await client.post("/api/v1/investigations", json={"title": "Low Priority Case", "priority": "low"})
    resp = await client.get("/api/v1/investigations?priority=high")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] >= 1
    for item in data["items"]:
        assert item["priority"] == "high"


async def test_list_notifications_api(client: AsyncClient):
    resp = await client.get("/api/v1/notifications")
    assert resp.status_code == 200
    data = resp.json()
    assert "items" in data
    assert "unread_count" in data


async def test_unread_count_api(client: AsyncClient):
    resp = await client.get("/api/v1/notifications/unread-count")
    assert resp.status_code == 200
    data = resp.json()
    assert "count" in data


async def test_mark_read_api(client: AsyncClient):
    resp = await client.get("/api/v1/notifications")
    items = resp.json()["items"]
    if items:
        notif_id = items[0]["id"]
        mark_resp = await client.put(f"/api/v1/notifications/{notif_id}/read")
        assert mark_resp.status_code == 200
        assert mark_resp.json()["is_read"] is True


async def test_mark_all_read_api(client: AsyncClient):
    resp = await client.put("/api/v1/notifications/read-all")
    assert resp.status_code == 200
    assert "marked_read" in resp.json()


async def test_generate_report_api(client: AsyncClient):
    analysis_resp = await client.post("/api/v1/threats/analyze", json={
        "input_type": "url",
        "input_value": "https://example.com",
    })
    assert analysis_resp.status_code == 201
    analysis_id = analysis_resp.json()["id"]

    resp = await client.post(f"/api/v1/reports/from-analysis/{analysis_id}")
    assert resp.status_code == 201
    data = resp.json()
    assert data["analysis_id"] == analysis_id
    assert data["version"] == 1


async def test_list_reports_api(client: AsyncClient):
    analysis_resp = await client.post("/api/v1/threats/analyze", json={
        "input_type": "url",
        "input_value": "https://example.com",
    })
    analysis_id = analysis_resp.json()["id"]
    await client.post(f"/api/v1/reports/from-analysis/{analysis_id}")
    resp = await client.get(f"/api/v1/reports/by-analysis/{analysis_id}")
    assert resp.status_code == 200
    assert resp.json()["total"] >= 1


async def test_get_metrics_api(client: AsyncClient):
    resp = await client.get("/api/v1/dashboard/metrics")
    assert resp.status_code == 200
    data = resp.json()
    assert "total_analyses" in data
    assert "analyses_today" in data
    assert "subscription_tier" in data


async def test_get_trends_api(client: AsyncClient):
    resp = await client.get("/api/v1/dashboard/trends?days=7")
    assert resp.status_code == 200
    data = resp.json()
    assert "analyses_per_day" in data
    assert "risk_distribution" in data
    assert "type_distribution" in data
