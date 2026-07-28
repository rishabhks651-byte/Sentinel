from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


class InvestigationCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=256)
    description: Optional[str] = None
    status: str = "open"
    priority: str = "medium"
    tags: Optional[list[str]] = None


class InvestigationUpdate(BaseModel):
    title: Optional[str] = Field(None, min_length=1, max_length=256)
    description: Optional[str] = None
    status: Optional[str] = None
    priority: Optional[str] = None
    tags: Optional[list[str]] = None


class InvestigationNoteCreate(BaseModel):
    content: str = Field(..., min_length=1, max_length=10000)


class InvestigationNoteUpdate(BaseModel):
    content: str = Field(..., min_length=1, max_length=10000)


class InvestigationNoteResponse(BaseModel):
    id: uuid.UUID
    investigation_id: uuid.UUID
    author_id: uuid.UUID
    content: str
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class InvestigationAnalysisAdd(BaseModel):
    analysis_id: uuid.UUID
    label: Optional[str] = Field(None, max_length=128)


class InvestigationAnalysisResponse(BaseModel):
    investigation_id: uuid.UUID
    analysis_id: uuid.UUID
    added_at: datetime
    label: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class InvestigationResponse(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    title: str
    description: Optional[str] = None
    status: str
    priority: str
    tags: Optional[list[str]] = None
    created_at: datetime
    updated_at: datetime
    last_activity_at: datetime

    model_config = ConfigDict(from_attributes=True)


class InvestigationDetailResponse(InvestigationResponse):
    notes: list[InvestigationNoteResponse] = []
    analyses: list[InvestigationAnalysisResponse] = []

    model_config = ConfigDict(from_attributes=True)


class InvestigationListResponse(BaseModel):
    items: list[InvestigationResponse]
    total: int
    page: int
    page_size: int

    model_config = ConfigDict(from_attributes=True)


class InvestigationSearchParams(BaseModel):
    title: Optional[str] = Field(None, max_length=256)
    status: Optional[str] = None
    priority: Optional[str] = None
    tags: Optional[str] = None
    risk_level: Optional[str] = None
    analysis_type: Optional[str] = None
    date_from: Optional[str] = None
    date_to: Optional[str] = None
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=20, ge=1, le=100)


class TagAdd(BaseModel):
    tag: str = Field(..., min_length=1, max_length=64)
