from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


class ThreatAnalysisRequest(BaseModel):
    input_type: str = Field(..., pattern="^(url|domain|ip|hash)$")
    input_value: str = Field(..., min_length=1, max_length=2048)


class ThreatSourceResult(BaseModel):
    source: str
    status: str
    data: dict[str, Any] = Field(default_factory=dict)
    error: Optional[str] = None


class ThreatAnalysisResponse(BaseModel):
    id: uuid.UUID
    input_type: str
    input_value: str
    normalized_input: Optional[str] = None
    risk_score: Optional[int] = None
    risk_level: Optional[str] = None
    confidence: Optional[str] = None
    analysis_status: str
    summary: Optional[str] = None
    evidence: Optional[dict[str, Any]] = None
    provider_results: Optional[dict[str, Any]] = None
    sources_checked: Optional[list[str]] = None
    is_completed: bool
    error_message: Optional[str] = None
    duration_ms: Optional[int] = None
    analyzed_at: Optional[datetime] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ThreatAnalysisHistoryResponse(BaseModel):
    items: list[ThreatAnalysisResponse]
    total: int
    page: int
    page_size: int

    model_config = ConfigDict(from_attributes=True)


class ThreatAnalysisStatusResponse(BaseModel):
    id: uuid.UUID
    analysis_status: str
    is_completed: bool
    risk_score: Optional[int] = None
    risk_level: Optional[str] = None
    error_message: Optional[str] = None
    created_at: datetime
