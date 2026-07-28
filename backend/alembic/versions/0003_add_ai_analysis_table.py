"""add ai_analyses table

Revision ID: 0003
Revises: 0002
Create Date: 2026-07-25

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID, JSON

revision: str = "0003"
down_revision: Union[str, None] = "0002"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "ai_analyses",
        sa.Column("id", UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("threat_analysis_id", UUID(as_uuid=True), sa.ForeignKey("threat_analyses.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("user_id", UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("provider", sa.String(32), nullable=False),
        sa.Column("model", sa.String(64), nullable=False),
        sa.Column("prompt_version", sa.String(32), nullable=False),
        sa.Column("schema_version", sa.String(16), nullable=False),
        sa.Column("evidence_hash", sa.String(64), nullable=False, index=True),
        sa.Column("status", sa.String(16), nullable=False, server_default=sa.text("'completed'"), index=True),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("risk_explanation", sa.Text(), nullable=True),
        sa.Column("key_findings", JSON(), nullable=True),
        sa.Column("uncertainties", JSON(), nullable=True),
        sa.Column("recommended_actions", JSON(), nullable=True),
        sa.Column("evidence_references", JSON(), nullable=True),
        sa.Column("confidence_explanation", sa.Text(), nullable=True),
        sa.Column("output_raw", sa.Text(), nullable=True),
        sa.Column("token_usage", JSON(), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("error_category", sa.String(32), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("ai_analyses")
