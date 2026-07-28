from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


class ReportGenerateRequest(BaseModel):
    include_ai: bool = True


class ReportMetadata(BaseModel):
    report_id: uuid.UUID
    analysis_id: uuid.UUID
    version: int
    evidence_hash: str
    generated_at: datetime


class ExecutiveSummary(BaseModel):
    target: str
    analysis_type: str
    risk_level: str
    risk_score: int
    confidence: str
    completeness: str


class TargetInfo(BaseModel):
    normalized_target: str
    input_type: str
    analysis_timestamp: datetime
    analysis_status: str


class EvidenceItem(BaseModel):
    evidence_type: str
    severity: str
    confidence: float
    source: str
    explanation: str
    observed_at: Optional[str] = None


class ProviderResultItem(BaseModel):
    provider_name: str
    status: str
    result_summary: str
    freshness: str = "unknown"


class ConflictItem(BaseModel):
    type: str
    malicious_sources: list[str]
    benign_sources: list[str]
    description: str


class AIInterpretation(BaseModel):
    summary: Optional[str] = None
    risk_explanation: Optional[str] = None
    key_findings: Optional[list[str]] = None
    recommended_actions: Optional[list[str]] = None
    confidence_explanation: Optional[str] = None
    provider: Optional[str] = None
    model: Optional[str] = None
    analyzed_at: Optional[str] = None
    evidence_basis: Optional[str] = None


class Recommendation(BaseModel):
    action: str
    priority: str
    category: str


class ReportData(BaseModel):
    executive_summary: ExecutiveSummary
    target_information: TargetInfo
    evidence: list[EvidenceItem]
    provider_results: list[ProviderResultItem]
    conflicts: list[ConflictItem]
    ai_interpretation: Optional[AIInterpretation] = None
    recommendations: list[Recommendation]
    report_metadata: ReportMetadata


class SavedReportResponse(BaseModel):
    id: uuid.UUID
    analysis_id: uuid.UUID
    version: int
    evidence_hash: str
    generated_at: datetime
    report_data: Optional[dict[str, Any]] = None

    model_config = ConfigDict(from_attributes=True)


class ReportListResponse(BaseModel):
    items: list[SavedReportResponse]
    total: int

    model_config = ConfigDict(from_attributes=True)
