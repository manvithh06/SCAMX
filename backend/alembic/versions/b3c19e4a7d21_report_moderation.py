"""community report moderation timestamp

Adds `community_reports.moderated_at`, written when an operator changes a
report's status through `PATCH /api/v1/reports/{id}`.

Revision ID: b3c19e4a7d21
Revises: 80d71a92fd4e
Create Date: 2026-11-27 16:00:00.000000
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

import app.db.base


revision: str = "b3c19e4a7d21"
down_revision: Union[str, None] = "80d71a92fd4e"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # batch_alter_table so the same migration works on SQLite, which cannot
    # ALTER most column properties in place.
    with op.batch_alter_table("community_reports") as batch:
        batch.add_column(
            sa.Column("moderated_at", app.db.base.UTCDateTime(), nullable=True)
        )


def downgrade() -> None:
    with op.batch_alter_table("community_reports") as batch:
        batch.drop_column("moderated_at")
