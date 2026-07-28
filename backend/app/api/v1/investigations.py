from __future__ import annotations

import uuid
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.dependencies import get_current_user
from app.core.config import settings
from app.core.database import get_db
from app.models.user import User
from app.schemas.investigation import (
    InvestigationCreate,
    InvestigationUpdate,
    InvestigationResponse,
    InvestigationDetailResponse,
    InvestigationListResponse,
    InvestigationNoteCreate,
    InvestigationNoteUpdate,
    InvestigationNoteResponse,
    InvestigationAnalysisAdd,
    InvestigationAnalysisResponse,
    TagAdd,
)
from app.services.investigation import InvestigationService

router = APIRouter(prefix="/investigations", tags=["investigations"])


@router.post("", response_model=InvestigationResponse, status_code=status.HTTP_201_CREATED)
async def create_investigation(
    request: InvestigationCreate,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = InvestigationService(db)
    inv = await service.create(
        user_id=current_user.id,
        title=request.title,
        description=request.description,
        status=request.status,
        priority=request.priority,
        tags=request.tags,
    )
    return InvestigationResponse.model_validate(inv)


@router.get("", response_model=InvestigationListResponse)
@router.get("/", response_model=InvestigationListResponse)
async def list_investigations(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    title: Optional[str] = Query(None, max_length=256),
    status: Optional[str] = Query(None),
    priority: Optional[str] = Query(None),
    tags: Optional[str] = Query(None),
    risk_level: Optional[str] = Query(None),
    analysis_type: Optional[str] = Query(None),
    date_from: Optional[str] = Query(None),
    date_to: Optional[str] = Query(None),
):
    service = InvestigationService(db)
    items, total = await service.search(
        user_id=current_user.id,
        title=title,
        status=status,
        priority=priority,
        tags=tags,
        risk_level=risk_level,
        analysis_type=analysis_type,
        date_from=date_from,
        date_to=date_to,
        page=page,
        page_size=page_size,
    )
    return InvestigationListResponse(
        items=[InvestigationResponse.model_validate(i) for i in items],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/{investigation_id}", response_model=InvestigationDetailResponse)
async def get_investigation(
    investigation_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = InvestigationService(db)
    inv = await service.get(investigation_id, current_user.id)
    return InvestigationDetailResponse.model_validate(inv)


@router.put("/{investigation_id}", response_model=InvestigationResponse)
async def update_investigation(
    investigation_id: uuid.UUID,
    request: InvestigationUpdate,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = InvestigationService(db)
    updates = request.model_dump(exclude_unset=True)
    inv = await service.update(investigation_id, current_user.id, updates)
    return InvestigationResponse.model_validate(inv)


@router.delete("/{investigation_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_investigation(
    investigation_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = InvestigationService(db)
    await service.delete(investigation_id, current_user.id)


@router.post("/{investigation_id}/notes", response_model=InvestigationNoteResponse, status_code=status.HTTP_201_CREATED)
async def add_note(
    investigation_id: uuid.UUID,
    request: InvestigationNoteCreate,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = InvestigationService(db)
    note = await service.add_note(
        investigation_id=investigation_id,
        author_id=current_user.id,
        content=request.content,
    )
    return InvestigationNoteResponse.model_validate(note)


@router.put("/{investigation_id}/notes/{note_id}", response_model=InvestigationNoteResponse)
async def update_note(
    investigation_id: uuid.UUID,
    note_id: uuid.UUID,
    request: InvestigationNoteUpdate,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = InvestigationService(db)
    note = await service.update_note(
        investigation_id=investigation_id,
        note_id=note_id,
        user_id=current_user.id,
        content=request.content,
    )
    return InvestigationNoteResponse.model_validate(note)


@router.delete("/{investigation_id}/notes/{note_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_note(
    investigation_id: uuid.UUID,
    note_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = InvestigationService(db)
    await service.delete_note(
        investigation_id=investigation_id,
        note_id=note_id,
        user_id=current_user.id,
    )


@router.post("/{investigation_id}/analyses", response_model=InvestigationAnalysisResponse, status_code=status.HTTP_201_CREATED)
async def add_analysis(
    investigation_id: uuid.UUID,
    request: InvestigationAnalysisAdd,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = InvestigationService(db)
    link = await service.associate_analysis(
        investigation_id=investigation_id,
        user_id=current_user.id,
        analysis_id=request.analysis_id,
        label=request.label,
    )
    return InvestigationAnalysisResponse.model_validate(link)


@router.delete("/{investigation_id}/analyses/{analysis_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_analysis(
    investigation_id: uuid.UUID,
    analysis_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = InvestigationService(db)
    await service.remove_analysis(
        investigation_id=investigation_id,
        analysis_id=analysis_id,
        user_id=current_user.id,
    )


@router.post("/{investigation_id}/tags", response_model=InvestigationResponse)
async def add_tag(
    investigation_id: uuid.UUID,
    request: TagAdd,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = InvestigationService(db)
    inv = await service.add_tag(
        investigation_id=investigation_id,
        user_id=current_user.id,
        tag=request.tag,
    )
    return InvestigationResponse.model_validate(inv)


@router.delete("/{investigation_id}/tags/{tag}", response_model=InvestigationResponse)
async def remove_tag(
    investigation_id: uuid.UUID,
    tag: str,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    service = InvestigationService(db)
    inv = await service.remove_tag(
        investigation_id=investigation_id,
        user_id=current_user.id,
        tag=tag,
    )
    return InvestigationResponse.model_validate(inv)
