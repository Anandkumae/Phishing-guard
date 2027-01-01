"""Track when false-positive reports are reviewed.

Revision ID: 0002_report_review_timestamp
Revises: 0001_day2_core_tables
Create Date: 2027-01-01
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0002_report_review_timestamp"
down_revision: Union[str, Sequence[str], None] = "0001_day2_core_tables"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "false_positive_reports",
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )


def downgrade() -> None:
    op.drop_column("false_positive_reports", "updated_at")
