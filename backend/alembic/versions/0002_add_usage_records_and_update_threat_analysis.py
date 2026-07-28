"""add usage_records and update threat_analyses

Revision ID: 0002
Revises: 0001
Create Date: 2026-07-24

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID, JSON

revision: str = "0002"
down_revision: Union[str, None] = "0001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "usage_records",
        sa.Column("id", UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("user_id", UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("input_type", sa.String(16), nullable=False),
        sa.Column("analysis_id", UUID(as_uuid=True), sa.ForeignKey("threat_analyses.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False, index=True),
    )

    op.add_column("threat_analyses", sa.Column("normalized_input", sa.String(2048), nullable=True))
    op.add_column("threat_analyses", sa.Column("confidence", sa.String(16), nullable=True))
    op.add_column("threat_analyses", sa.Column("analysis_status", sa.String(16), nullable=False, server_default=sa.text("'queued'"), index=True))
    op.add_column("threat_analyses", sa.Column("evidence", JSON(), nullable=True))
    op.add_column("threat_analyses", sa.Column("provider_results", JSON(), nullable=True))
    op.add_column("threat_analyses", sa.Column("duration_ms", sa.Integer(), nullable=True))


def downgrade() -> None:
    op.drop_column("threat_analyses", "duration_ms")
    op.drop_column("threat_analyses", "provider_results")
    op.drop_column("threat_analyses", "evidence")
    op.drop_column("threat_analyses", "analysis_status")
    op.drop_column("threat_analyses", "confidence")
    op.drop_column("threat_analyses", "normalized_input")
    op.drop_table("usage_records")
