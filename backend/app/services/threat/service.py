from __future__ import annotations

import time
import uuid
from datetime import date, datetime, timezone
from typing import Any, Optional

from sqlalchemy import select, func, and_
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.threat import ThreatAnalysis, UsageRecord
from app.services.threat.analyzers import get_analyzer
from app.services.threat.scoring import (
    calculate_risk_score,
    calculate_confidence,
    compute_risk_level,
)

DAILY_ANALYSIS_LIMITS = {
    "free": 5,
    "basic": 50,
    "pro": 500,
    "enterprise": 5000,
}


class ThreatAnalysisService:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def get_daily_usage(self, user_id: uuid.UUID) -> int:
        today = date.today()
        stmt = select(func.count()).where(
            and_(
                UsageRecord.user_id == user_id,
                func.date(UsageRecord.created_at) == today,
            )
        )
        result = await self.db.execute(stmt)
        return result.scalar() or 0

    async def check_usage_limit(
        self, user_id: uuid.UUID, subscription_tier: str
    ) -> tuple[bool, int, int]:
        used = await self.get_daily_usage(user_id)
        limit = DAILY_ANALYSIS_LIMITS.get(subscription_tier, 5)
        return used < limit, used, limit

    async def record_usage(
        self, user_id: uuid.UUID, input_type: str, analysis_id: uuid.UUID
    ) -> UsageRecord:
        record = UsageRecord(
            user_id=user_id,
            input_type=input_type,
            analysis_id=analysis_id,
        )
        self.db.add(record)
        await self.db.flush()
        return record

    async def start_analysis(
        self,
        user_id: uuid.UUID,
        input_type: str,
        input_value: str,
    ) -> ThreatAnalysis:
        analysis = ThreatAnalysis(
            user_id=user_id,
            input_type=input_type,
            input_value=input_value,
            analysis_status="queued",
        )
        self.db.add(analysis)
        await self.db.flush()
        return analysis

    async def run_analysis(
        self,
        analysis: ThreatAnalysis,
    ) -> ThreatAnalysis:
        start_time = time.monotonic()
        analysis.analysis_status = "running"
        await self.db.flush()

        try:
            analyzer = get_analyzer(analysis.input_type)
            result = await analyzer.analyze(analysis.input_value)

            analysis.normalized_input = result.normalized_input
            analysis.summary = result.summary
            analysis.evidence = result.evidence

            provider_dict: dict[str, Any] = {}
            for name, pr in result.provider_results.items():
                if hasattr(pr, "__dict__"):
                    prd = pr.__dict__.copy()
                    if isinstance(prd.get("data"), dict):
                        prd["data"] = prd["data"]
                    provider_dict[name] = prd
                else:
                    provider_dict[name] = pr
            analysis.provider_results = provider_dict

            analysis.sources_checked = result.sources_checked

            analysis.risk_score = calculate_risk_score(result.risk_indicators)
            analysis.risk_level = compute_risk_level(analysis.risk_score)
            analysis.confidence = calculate_confidence(provider_dict)

            analysis.analysis_status = "completed"
            analysis.is_completed = True
        except ValueError as e:
            analysis.analysis_status = "completed"
            analysis.is_completed = True
            analysis.error_message = str(e)
            analysis.summary = f"Analysis not supported: {e}"
            analysis.risk_score = 0
            analysis.risk_level = "none"
            analysis.confidence = "low"
        except Exception as e:
            analysis.analysis_status = "error"
            analysis.error_message = str(e)[:500]
            analysis.summary = f"Analysis failed: {str(e)[:200]}"
            analysis.risk_score = 0
            analysis.risk_level = "unknown"
            analysis.confidence = "low"

        analysis.duration_ms = int((time.monotonic() - start_time) * 1000)
        analysis.analyzed_at = datetime.now(timezone.utc)
        await self.db.flush()
        return analysis

    async def run_full_analysis(
        self,
        user_id: uuid.UUID,
        input_type: str,
        input_value: str,
        subscription_tier: str,
    ) -> ThreatAnalysis:
        allowed, used, limit = await self.check_usage_limit(
            user_id, subscription_tier
        )
        if not allowed:
            analysis = ThreatAnalysis(
                user_id=user_id,
                input_type=input_type,
                input_value=input_value,
                analysis_status="error",
                is_completed=True,
                error_message=f"Daily limit of {limit} analyses reached",
                summary="Daily usage limit exceeded",
                risk_score=0,
                risk_level="none",
                confidence="low",
            )
            self.db.add(analysis)
            await self.db.flush()
            return analysis

        analysis = await self.start_analysis(user_id, input_type, input_value)
        await self.record_usage(user_id, input_type, analysis.id)
        analysis = await self.run_analysis(analysis)
        return analysis

    async def get_analysis(
        self, analysis_id: uuid.UUID, user_id: uuid.UUID
    ) -> Optional[ThreatAnalysis]:
        stmt = select(ThreatAnalysis).where(
            and_(
                ThreatAnalysis.id == analysis_id,
                ThreatAnalysis.user_id == user_id,
            )
        )
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def get_analysis_history(
        self,
        user_id: uuid.UUID,
        page: int = 1,
        page_size: int = 20,
    ) -> tuple[list[ThreatAnalysis], int]:
        offset = (page - 1) * page_size

        count_stmt = select(func.count()).where(
            ThreatAnalysis.user_id == user_id
        )
        count_result = await self.db.execute(count_stmt)
        total = count_result.scalar() or 0

        stmt = (
            select(ThreatAnalysis)
            .where(ThreatAnalysis.user_id == user_id)
            .order_by(ThreatAnalysis.created_at.desc())
            .offset(offset)
            .limit(page_size)
        )
        result = await self.db.execute(stmt)
        analyses = list(result.scalars().all())
        return analyses, total
