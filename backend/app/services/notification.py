from __future__ import annotations

import uuid
from typing import Any, Optional

from sqlalchemy import and_, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.notification import Notification


class NotificationService:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def create(
        self,
        user_id: uuid.UUID,
        type: str,
        title: str,
        message: Optional[str] = None,
        related_resource_id: Optional[str] = None,
        related_resource_type: Optional[str] = None,
    ) -> Notification:
        notif = Notification(
            user_id=user_id,
            type=type,
            title=title,
            message=message,
            related_resource_id=related_resource_id,
            related_resource_type=related_resource_type,
        )
        self.db.add(notif)
        await self.db.flush()
        return notif

    async def list(
        self,
        user_id: uuid.UUID,
        page: int = 1,
        page_size: int = 20,
        unread_only: bool = False,
    ) -> tuple[list[Notification], int, int]:
        conditions = [Notification.user_id == user_id]
        if unread_only:
            conditions.append(Notification.is_read == False)

        count_stmt = select(func.count()).where(*conditions)
        count_result = await self.db.execute(count_stmt)
        total = count_result.scalar() or 0

        unread_stmt = select(func.count()).where(
            and_(
                Notification.user_id == user_id,
                Notification.is_read == False,
            )
        )
        unread_result = await self.db.execute(unread_stmt)
        unread_count = unread_result.scalar() or 0

        offset = (page - 1) * page_size
        stmt = (
            select(Notification)
            .where(*conditions)
            .order_by(Notification.created_at.desc())
            .offset(offset)
            .limit(page_size)
        )
        result = await self.db.execute(stmt)
        items = list(result.scalars().all())
        return items, total, unread_count

    async def get_unread_count(self, user_id: uuid.UUID) -> int:
        stmt = select(func.count()).where(
            and_(
                Notification.user_id == user_id,
                Notification.is_read == False,
            )
        )
        result = await self.db.execute(stmt)
        return result.scalar() or 0

    async def mark_read(self, notification_id: uuid.UUID, user_id: uuid.UUID) -> Notification:
        stmt = select(Notification).where(
            and_(
                Notification.id == notification_id,
                Notification.user_id == user_id,
            )
        )
        result = await self.db.execute(stmt)
        notif = result.scalar_one_or_none()
        if not notif:
            raise ValueError("Notification not found")
        notif.is_read = True
        await self.db.flush()
        return notif

    async def mark_all_read(self, user_id: uuid.UUID) -> int:
        stmt = (
            update(Notification)
            .where(
                and_(
                    Notification.user_id == user_id,
                    Notification.is_read == False,
                )
            )
            .values(is_read=True)
        )
        result = await self.db.execute(stmt)
        await self.db.flush()
        return result.rowcount
