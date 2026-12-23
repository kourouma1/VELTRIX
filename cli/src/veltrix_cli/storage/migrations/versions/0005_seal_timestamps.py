"""RFC 3161 timestamps of the seals.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-23
"""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "seal_timestamps",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("seal_id", sa.String(36), sa.ForeignKey("seals.id", ondelete="CASCADE"), nullable=False),
        sa.Column("tsa_url", sa.String(300), nullable=False),
        sa.Column("token", sa.LargeBinary, nullable=False),
        sa.Column("gen_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("serial", sa.String(80), nullable=False),
        sa.Column("policy", sa.String(128), nullable=False),
        sa.Column("root_sha256", sa.String(64), nullable=True),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_seal_timestamps_seal", "seal_timestamps", ["seal_id"])


def downgrade() -> None:
    op.drop_index("ix_seal_timestamps_seal", "seal_timestamps")
    op.drop_table("seal_timestamps")
