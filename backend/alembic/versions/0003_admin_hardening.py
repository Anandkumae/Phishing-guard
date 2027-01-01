"""Persist reviewed training labels, retraining jobs, and login throttles.

Revision ID: 0003_admin_hardening
Revises: 0002_report_review_timestamp
Create Date: 2027-01-02
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0003_admin_hardening"
down_revision: Union[str, Sequence[str], None] = "0002_report_review_timestamp"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "false_positive_reports",
        sa.Column("corrected_verdict", sa.String(length=32), nullable=True),
    )
    op.create_table(
        "admin_login_attempts",
        sa.Column("key_hash", sa.String(length=64), primary_key=True),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("blocked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )
    op.create_index(
        "ix_admin_login_attempts_updated_at",
        "admin_login_attempts",
        ["updated_at"],
    )
    op.create_table(
        "retraining_jobs",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "requested_by_user_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("requested_by", sa.String(length=120), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("candidate_version", sa.String(length=64), nullable=True),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column("log_tail", sa.Text(), nullable=False, server_default=""),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )
    op.create_index("ix_retraining_jobs_status", "retraining_jobs", ["status"])
    op.create_index("ix_retraining_jobs_created_at", "retraining_jobs", ["created_at"])
    op.create_index(
        "uq_retraining_jobs_one_queued",
        "retraining_jobs",
        ["status"],
        unique=True,
        sqlite_where=sa.text("status = 'queued'"),
        postgresql_where=sa.text("status = 'queued'"),
    )
    op.create_index(
        "uq_retraining_jobs_one_running",
        "retraining_jobs",
        ["status"],
        unique=True,
        sqlite_where=sa.text("status = 'running'"),
        postgresql_where=sa.text("status = 'running'"),
    )


def downgrade() -> None:
    op.drop_index("uq_retraining_jobs_one_running", table_name="retraining_jobs")
    op.drop_index("uq_retraining_jobs_one_queued", table_name="retraining_jobs")
    op.drop_index("ix_retraining_jobs_created_at", table_name="retraining_jobs")
    op.drop_index("ix_retraining_jobs_status", table_name="retraining_jobs")
    op.drop_table("retraining_jobs")
    op.drop_index("ix_admin_login_attempts_updated_at", table_name="admin_login_attempts")
    op.drop_table("admin_login_attempts")
    op.drop_column("false_positive_reports", "corrected_verdict")
