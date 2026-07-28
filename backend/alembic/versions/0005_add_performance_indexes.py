"""add performance and composite indexes

Revision ID: 0005
Revises: 0004
Create Date: 2026-07-25

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0005"
down_revision: Union[str, None] = "0004"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # sessions - refresh token lookups and session pruning
    op.create_index("ix_sessions_refresh_token_hash", "sessions", ["refresh_token_hash"])
    op.create_index("ix_sessions_expires_at_is_active", "sessions", ["expires_at", "is_active"])

    # users - auth filter fields
    op.create_index("ix_users_is_active_is_verified", "users", ["is_active", "is_verified"])

    # mfa_recovery_codes - user recovery code lookups
    op.create_index("ix_mfa_recovery_codes_user_id", "mfa_recovery_codes", ["user_id"])

    # threat_analyses - paginated user history queries
    op.create_index("ix_threat_analyses_user_id_created_at", "threat_analyses", ["user_id", "created_at"])

    # usage_records - daily usage aggregation queries
    op.create_index("ix_usage_records_user_id_input_type", "usage_records", ["user_id", "input_type"])
    op.create_index("ix_usage_records_user_id_created_at", "usage_records", ["user_id", "created_at"])

    # investigations - user-scoped list queries with sorting
    op.create_index("ix_investigations_user_id_last_activity_at", "investigations", ["user_id", "last_activity_at"])

    # notifications - unread count queries
    op.create_index("ix_notifications_user_id_is_read", "notifications", ["user_id", "is_read"])
    op.create_index("ix_notifications_user_id_created_at", "notifications", ["user_id", "created_at"])

    # saved_reports - user-scoped report queries
    op.create_index("ix_saved_reports_user_id_analysis_id", "saved_reports", ["user_id", "analysis_id"])

    # investigation_notes - user note listings
    op.create_index("ix_investigation_notes_author_id", "investigation_notes", ["author_id"])

    # audit_logs and security_events - time-ordered user queries
    op.create_index("ix_audit_logs_user_id_created_at", "audit_logs", ["user_id", "created_at"])
    op.create_index("ix_security_events_user_id_created_at", "security_events", ["user_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_security_events_user_id_created_at")
    op.drop_index("ix_audit_logs_user_id_created_at")
    op.drop_index("ix_investigation_notes_author_id")
    op.drop_index("ix_saved_reports_user_id_analysis_id")
    op.drop_index("ix_notifications_user_id_created_at")
    op.drop_index("ix_notifications_user_id_is_read")
    op.drop_index("ix_investigations_user_id_last_activity_at")
    op.drop_index("ix_usage_records_user_id_created_at")
    op.drop_index("ix_usage_records_user_id_input_type")
    op.drop_index("ix_threat_analyses_user_id_created_at")
    op.drop_index("ix_mfa_recovery_codes_user_id")
    op.drop_index("ix_users_is_active_is_verified")
    op.drop_index("ix_sessions_expires_at_is_active")
    op.drop_index("ix_sessions_refresh_token_hash")
