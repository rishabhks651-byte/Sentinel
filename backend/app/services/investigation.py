from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import and_, func, select, or_
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload, selectinload

from app.core.errors import NotFoundError, AuthorizationError
from app.models.investigation import (
    Investigation,
    InvestigationNote,
    InvestigationAnalysis,
    InvestigationStatus,
    InvestigationPriority,
)
from app.models.threat import ThreatAnalysis


class InvestigationService:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def create(
        self,
        user_id: uuid.UUID,
        title: str,
        description: Optional[str] = None,
        status: str = "open",
        priority: str = "medium",
        tags: Optional[list[str]] = None,
    ) -> Investigation:
        now = datetime.now(timezone.utc)
        inv = Investigation(
            user_id=user_id,
            title=title,
            description=description,
            status=status,
            priority=priority,
            tags=tags or [],
            last_activity_at=now,
        )
        self.db.add(inv)
        await self.db.flush()
        return inv

    async def get(self, investigation_id: uuid.UUID, user_id: uuid.UUID) -> Investigation:
        stmt = (
            select(Investigation)
            .where(
                and_(
                    Investigation.id == investigation_id,
                    Investigation.user_id == user_id,
                )
            )
            .options(
                selectinload(Investigation.notes),
                selectinload(Investigation.analyses),
            )
        )
        result = await self.db.execute(stmt)
        inv = result.unique().scalar_one_or_none()
        if not inv:
            raise NotFoundError("Investigation")
        return inv

    async def update(
        self,
        investigation_id: uuid.UUID,
        user_id: uuid.UUID,
        updates: dict[str, Any],
    ) -> Investigation:
        inv = await self.get(investigation_id, user_id)
        allowed_fields = {"title", "description", "status", "priority", "tags"}
        for key, value in updates.items():
            if key in allowed_fields:
                setattr(inv, key, value)
        now = datetime.now(timezone.utc)
        inv.updated_at = now
        inv.last_activity_at = now
        await self.db.flush()
        return inv

    async def delete(self, investigation_id: uuid.UUID, user_id: uuid.UUID) -> None:
        inv = await self.get(investigation_id, user_id)
        await self.db.delete(inv)
        await self.db.flush()

    async def search(
        self,
        user_id: uuid.UUID,
        title: Optional[str] = None,
        status: Optional[str] = None,
        priority: Optional[str] = None,
        tags: Optional[str] = None,
        risk_level: Optional[str] = None,
        analysis_type: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        page: int = 1,
        page_size: int = 20,
    ) -> tuple[list[Investigation], int]:
        conditions = [Investigation.user_id == user_id]

        if title:
            conditions.append(Investigation.title.ilike(f"%{title}%"))
        if status:
            conditions.append(Investigation.status == status)
        if priority:
            conditions.append(Investigation.priority == priority)
        if tags:
            tag_list = [t.strip().lower() for t in tags.split(",") if t.strip()]
            if tag_list:
                conditions.append(
                    Investigation.tags.has_any(tag_list)
                    if hasattr(Investigation.tags, "has_any")
                    else Investigation.tags.contains(tag_list[0])
                )
        if date_from:
            try:
                dt_from = datetime.fromisoformat(date_from)
                conditions.append(Investigation.created_at >= dt_from)
            except ValueError:
                pass
        if date_to:
            try:
                dt_to = datetime.fromisoformat(date_to)
                conditions.append(Investigation.created_at <= dt_to)
            except ValueError:
                pass

        count_stmt = select(func.count()).where(*conditions)
        count_result = await self.db.execute(count_stmt)
        total = count_result.scalar() or 0

        offset = (page - 1) * page_size
        stmt = (
            select(Investigation)
            .where(*conditions)
            .order_by(Investigation.last_activity_at.desc())
            .offset(offset)
            .limit(page_size)
        )
        result = await self.db.execute(stmt)
        items = list(result.unique().scalars().all())
        return items, total

    async def add_note(
        self,
        investigation_id: uuid.UUID,
        author_id: uuid.UUID,
        content: str,
    ) -> InvestigationNote:
        inv = await self.get(investigation_id, author_id)
        note = InvestigationNote(
            investigation_id=investigation_id,
            author_id=author_id,
            content=content,
        )
        self.db.add(note)
        inv.last_activity_at = datetime.now(timezone.utc)
        await self.db.flush()
        return note

    async def update_note(
        self,
        investigation_id: uuid.UUID,
        note_id: uuid.UUID,
        user_id: uuid.UUID,
        content: str,
    ) -> InvestigationNote:
        inv = await self.get(investigation_id, user_id)
        stmt = select(InvestigationNote).where(
            and_(
                InvestigationNote.id == note_id,
                InvestigationNote.investigation_id == investigation_id,
                InvestigationNote.author_id == user_id,
            )
        )
        result = await self.db.execute(stmt)
        note = result.scalar_one_or_none()
        if not note:
            raise NotFoundError("Note")
        note.content = content
        inv.last_activity_at = datetime.now(timezone.utc)
        await self.db.flush()
        return note

    async def delete_note(
        self,
        investigation_id: uuid.UUID,
        note_id: uuid.UUID,
        user_id: uuid.UUID,
    ) -> None:
        await self.get(investigation_id, user_id)
        stmt = select(InvestigationNote).where(
            and_(
                InvestigationNote.id == note_id,
                InvestigationNote.investigation_id == investigation_id,
                InvestigationNote.author_id == user_id,
            )
        )
        result = await self.db.execute(stmt)
        note = result.scalar_one_or_none()
        if not note:
            raise NotFoundError("Note")
        await self.db.delete(note)
        await self.db.flush()

    async def associate_analysis(
        self,
        investigation_id: uuid.UUID,
        user_id: uuid.UUID,
        analysis_id: uuid.UUID,
        label: Optional[str] = None,
    ) -> InvestigationAnalysis:
        inv = await self.get(investigation_id, user_id)
        stmt = select(ThreatAnalysis).where(
            and_(
                ThreatAnalysis.id == analysis_id,
                ThreatAnalysis.user_id == user_id,
            )
        )
        result = await self.db.execute(stmt)
        analysis = result.scalar_one_or_none()
        if not analysis:
            raise NotFoundError("Analysis")

        existing = select(InvestigationAnalysis).where(
            and_(
                InvestigationAnalysis.investigation_id == investigation_id,
                InvestigationAnalysis.analysis_id == analysis_id,
            )
        )
        existing_result = await self.db.execute(existing)
        if existing_result.scalar_one_or_none():
            raise ValueError("Analysis already associated with this investigation")

        link = InvestigationAnalysis(
            investigation_id=investigation_id,
            analysis_id=analysis_id,
            label=label,
        )
        self.db.add(link)
        inv.last_activity_at = datetime.now(timezone.utc)
        await self.db.flush()
        return link

    async def remove_analysis(
        self,
        investigation_id: uuid.UUID,
        analysis_id: uuid.UUID,
        user_id: uuid.UUID,
    ) -> None:
        await self.get(investigation_id, user_id)
        stmt = select(InvestigationAnalysis).where(
            and_(
                InvestigationAnalysis.investigation_id == investigation_id,
                InvestigationAnalysis.analysis_id == analysis_id,
            )
        )
        result = await self.db.execute(stmt)
        link = result.scalar_one_or_none()
        if not link:
            raise NotFoundError("Analysis association")
        await self.db.delete(link)
        await self.db.flush()

    async def add_tag(
        self,
        investigation_id: uuid.UUID,
        user_id: uuid.UUID,
        tag: str,
    ) -> Investigation:
        inv = await self.get(investigation_id, user_id)
        normalized = tag.strip().lower().replace(" ", "-")[:64]
        if not normalized:
            raise ValueError("Invalid tag")
        current_tags = inv.tags or []
        if normalized not in current_tags:
            inv.tags = current_tags + [normalized]
        now = datetime.now(timezone.utc)
        inv.updated_at = now
        inv.last_activity_at = now
        await self.db.flush()
        return inv

    async def remove_tag(
        self,
        investigation_id: uuid.UUID,
        user_id: uuid.UUID,
        tag: str,
    ) -> Investigation:
        inv = await self.get(investigation_id, user_id)
        normalized = tag.strip().lower().replace(" ", "-")[:64]
        current_tags = inv.tags or []
        if normalized in current_tags:
            inv.tags = [t for t in current_tags if t != normalized]
        now = datetime.now(timezone.utc)
        inv.updated_at = now
        inv.last_activity_at = now
        await self.db.flush()
        return inv
