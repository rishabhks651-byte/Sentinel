from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


class AIAnalysisOutput(BaseModel):
    summary: str = Field(..., max_length=2000)
    risk_explanation: str = Field(..., max_length=4000)
    key_findings: list[str] = Field(..., max_length=20)
    uncertainties: list[str] = Field(default_factory=list, max_length=10)
    recommended_actions: list[str] = Field(..., max_length=10)
    confidence_explanation: str = Field(..., max_length=2000)
    evidence_references: list[str] = Field(default_factory=list, max_length=20)


class AIAnalysisResponse(BaseModel):
    id: uuid.UUID
    threat_analysis_id: uuid.UUID
    provider: str
    model: str
    prompt_version: str
    schema_version: str
    status: str
    summary: Optional[str] = None
    risk_explanation: Optional[str] = None
    key_findings: Optional[list[str]] = None
    uncertainties: Optional[list[str]] = None
    recommended_actions: Optional[list[str]] = None
    evidence_references: Optional[list[str]] = None
    confidence_explanation: Optional[str] = None
    token_usage: Optional[dict[str, Any]] = None
    duration_ms: Optional[int] = None
    error_message: Optional[str] = None
    error_category: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AIAnalysisRequest(BaseModel):
    pass
