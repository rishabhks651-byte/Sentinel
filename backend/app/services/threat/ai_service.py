from __future__ import annotations

import time
import uuid
from datetime import date, datetime, timezone
from typing import Any, Optional

from sqlalchemy import select, func, and_
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.ai_analysis import AIAnalysis
from app.models.threat import ThreatAnalysis, UsageRecord
from app.schemas.ai_analysis import AIAnalysisOutput
from app.services.threat.ai_provider import get_ai_provider
from app.services.threat.ai_evidence import (
    build_evidence_text,
    compute_evidence_hash,
    get_system_prompt,
)
from app.services.threat.ai_validation import (
    validate_and_parse_output,
    sanitize_evidence_text,
    AIValidationError,
)

AI_DAILY_LIMITS = {
    "free": settings.AI_DAILY_LIMIT_FREE,
    "basic": settings.AI_DAILY_LIMIT_BASIC,
    "pro": settings.AI_DAILY_LIMIT_PRO,
    "enterprise": settings.AI_DAILY_LIMIT_ENTERPRISE,
}


class AIAnalysisService:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def get_daily_ai_usage(self, user_id: uuid.UUID) -> int:
        today = date.today()
        stmt = select(func.count()).where(
            and_(
                AIAnalysis.user_id == user_id,
                func.date(AIAnalysis.created_at) == today,
            )
        )
        result = await self.db.execute(stmt)
        return result.scalar() or 0

    async def check_ai_usage_limit(
        self, user_id: uuid.UUID, subscription_tier: str
    ) -> tuple[bool, int, int]:
        used = await self.get_daily_ai_usage(user_id)
        limit = AI_DAILY_LIMITS.get(subscription_tier, 0)
        return used < limit, used, limit

    async def check_feature_access(
        self, user_id: uuid.UUID, subscription_tier: str
    ) -> tuple[bool, Optional[str]]:
        limit = AI_DAILY_LIMITS.get(subscription_tier, 0)
        if limit <= 0:
            return False, f"AI analysis is not available on your {subscription_tier} plan"
        return True, None

    async def get_existing_ai_analysis(
        self, threat_analysis_id: uuid.UUID, evidence_hash: str
    ) -> Optional[AIAnalysis]:
        provider = get_ai_provider()
        stmt = select(AIAnalysis).where(
            and_(
                AIAnalysis.threat_analysis_id == threat_analysis_id,
                AIAnalysis.evidence_hash == evidence_hash,
                AIAnalysis.prompt_version == settings.AI_PROMPT_VERSION,
                AIAnalysis.schema_version == settings.AI_SCHEMA_VERSION,
                AIAnalysis.status == "completed",
                AIAnalysis.provider == provider.name,
                AIAnalysis.model == provider.model,
            )
        )
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def clear_stale_ai_analysis(
        self, threat_analysis_id: uuid.UUID
    ) -> None:
        stmt = select(AIAnalysis).where(
            AIAnalysis.threat_analysis_id == threat_analysis_id
        )
        result = await self.db.execute(stmt)
        for existing in result.scalars().all():
            await self.db.delete(existing)
        await self.db.flush()

    async def run_ai_analysis(
        self,
        user_id: uuid.UUID,
        threat_analysis_id: uuid.UUID,
        subscription_tier: str,
    ) -> AIAnalysis:
        allowed, reason = await self.check_feature_access(
            user_id, subscription_tier
        )
        if not allowed:
            return await self._create_error_analysis(
                user_id=user_id,
                threat_analysis_id=threat_analysis_id,
                error_message=reason or "Feature not available",
                error_category="entitlement",
            )

        allowed, used, limit = await self.check_ai_usage_limit(
            user_id, subscription_tier
        )
        if not allowed:
            return await self._create_error_analysis(
                user_id=user_id,
                threat_analysis_id=threat_analysis_id,
                error_message=f"Daily AI analysis limit of {limit} reached",
                error_category="usage_limit",
            )

        analysis = await self.db.get(ThreatAnalysis, threat_analysis_id)
        if not analysis:
            return await self._create_error_analysis(
                user_id=user_id,
                threat_analysis_id=threat_analysis_id,
                error_message="Threat analysis not found",
                error_category="not_found",
            )

        if analysis.user_id != user_id:
            return await self._create_error_analysis(
                user_id=user_id,
                threat_analysis_id=threat_analysis_id,
                error_message="Threat analysis not found",
                error_category="not_found",
            )

        if analysis.analysis_status != "completed":
            return await self._create_error_analysis(
                user_id=user_id,
                threat_analysis_id=threat_analysis_id,
                error_message="Threat analysis is not yet complete",
                error_category="incomplete",
            )

        evidence_hash = compute_evidence_hash(analysis)

        existing = await self.get_existing_ai_analysis(
            threat_analysis_id, evidence_hash
        )
        if existing:
            return existing

        await self.clear_stale_ai_analysis(threat_analysis_id)

        evidence_text = build_evidence_text(analysis)
        sanitized = sanitize_evidence_text(evidence_text)
        system_prompt = get_system_prompt()

        provider = get_ai_provider()

        start_time = time.monotonic()
        provider_result = await provider.analyze(system_prompt, sanitized)
        duration_ms = int((time.monotonic() - start_time) * 1000)

        if provider_result.error:
            cat = provider_result.error_category or "provider_error"
            return await self._store_ai_analysis(
                user_id=user_id,
                threat_analysis_id=threat_analysis_id,
                provider=provider.name,
                model=provider_result.model or provider.model,
                evidence_hash=evidence_hash,
                status="error",
                error_message=provider_result.error,
                error_category=cat,
                duration_ms=duration_ms,
                token_usage=provider_result.token_usage,
            )

        try:
            validated = validate_and_parse_output(provider_result.content)
        except AIValidationError as e:
            return await self._store_ai_analysis(
                user_id=user_id,
                threat_analysis_id=threat_analysis_id,
                provider=provider.name,
                model=provider_result.model or provider.model,
                evidence_hash=evidence_hash,
                status="error",
                error_message=e.message,
                error_category=e.category,
                duration_ms=duration_ms,
                output_raw=provider_result.content,
                token_usage=provider_result.token_usage,
            )

        return await self._store_ai_analysis(
            user_id=user_id,
            threat_analysis_id=threat_analysis_id,
            provider=provider.name,
            model=provider_result.model or provider.model,
            evidence_hash=evidence_hash,
            status="completed",
            duration_ms=duration_ms,
            output_raw=provider_result.content,
            token_usage=provider_result.token_usage,
            validated=validated,
        )

    async def get_ai_analysis(
        self, ai_analysis_id: uuid.UUID, user_id: uuid.UUID
    ) -> Optional[AIAnalysis]:
        stmt = select(AIAnalysis).where(
            and_(
                AIAnalysis.id == ai_analysis_id,
                AIAnalysis.user_id == user_id,
            )
        )
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def get_ai_analysis_for_threat(
        self, threat_analysis_id: uuid.UUID, user_id: uuid.UUID
    ) -> Optional[AIAnalysis]:
        stmt = select(AIAnalysis).where(
            and_(
                AIAnalysis.threat_analysis_id == threat_analysis_id,
                AIAnalysis.user_id == user_id,
            )
        ).order_by(AIAnalysis.created_at.desc()).limit(1)
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def _store_ai_analysis(
        self,
        user_id: uuid.UUID,
        threat_analysis_id: uuid.UUID,
        provider: str,
        model: str,
        evidence_hash: str,
        status: str,
        duration_ms: Optional[int] = None,
        error_message: Optional[str] = None,
        error_category: Optional[str] = None,
        output_raw: Optional[str] = None,
        token_usage: Optional[dict[str, Any]] = None,
        validated: Optional[AIAnalysisOutput] = None,
    ) -> AIAnalysis:
        record = AIAnalysis(
            user_id=user_id,
            threat_analysis_id=threat_analysis_id,
            provider=provider,
            model=model,
            prompt_version=settings.AI_PROMPT_VERSION,
            schema_version=settings.AI_SCHEMA_VERSION,
            evidence_hash=evidence_hash,
            status=status,
            summary=validated.summary if validated else None,
            risk_explanation=validated.risk_explanation if validated else None,
            key_findings=validated.key_findings if validated else None,
            uncertainties=validated.uncertainties if validated else None,
            recommended_actions=validated.recommended_actions if validated else None,
            evidence_references=validated.evidence_references if validated else None,
            confidence_explanation=validated.confidence_explanation if validated else None,
            output_raw=output_raw,
            token_usage=token_usage,
            duration_ms=duration_ms,
            error_message=error_message,
            error_category=error_category,
        )
        self.db.add(record)
        await self.db.flush()
        return record

    async def _create_error_analysis(
        self,
        user_id: uuid.UUID,
        threat_analysis_id: uuid.UUID,
        error_message: str,
        error_category: str,
    ) -> AIAnalysis:
        return await self._store_ai_analysis(
            user_id=user_id,
            threat_analysis_id=threat_analysis_id,
            provider=settings.AI_PROVIDER,
            model=settings.AI_MODEL,
            evidence_hash="",
            status="error",
            error_message=error_message,
            error_category=error_category,
        )
