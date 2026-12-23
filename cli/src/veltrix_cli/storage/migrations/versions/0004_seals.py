"""Signed seals of the evidence of an investigation.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-23
"""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "seals",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("number", sa.Integer, nullable=False, unique=True),
        sa.Column(
            "investigation_id", sa.String(36), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("sealed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reason", sa.String(32), nullable=False),
        sa.Column("items", sa.Integer, nullable=False),
        sa.Column("manifest", sa.Text, nullable=False),
        sa.Column("manifest_sha256", sa.String(64), nullable=False),
        sa.Column("previous_sha256", sa.String(64), nullable=True),
        sa.Column("signature", sa.String(200), nullable=False),
        sa.Column("key_fingerprint", sa.String(64), nullable=False),
    )
    op.create_index("ix_seals_investigation", "seals", ["investigation_id", "number"])


def downgrade() -> None:
    op.drop_index("ix_seals_investigation", "seals")
    op.drop_table("seals")
