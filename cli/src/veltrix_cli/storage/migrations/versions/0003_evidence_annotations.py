"""Evidence (raw responses with hashes), analyst notes and hypotheses, public number counters.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-22
"""

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "sequences",
        sa.Column("name", sa.String(32), primary_key=True),
        sa.Column("value", sa.Integer, nullable=False),
    )
    op.create_table(
        "evidence",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("number", sa.Integer, nullable=False, unique=True),
        sa.Column(
            "investigation_id", sa.String(36), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("run_id", sa.String(36), sa.ForeignKey("collection_runs.id", ondelete="SET NULL"), nullable=True),
        sa.Column("plugin", sa.String(100), nullable=False),
        sa.Column("kind", sa.String(10), nullable=False),
        sa.Column("locator", sa.String(2048), nullable=False),
        sa.Column("status", sa.Integer, nullable=True),
        sa.Column("media_type", sa.String(100), nullable=True),
        sa.Column("size", sa.Integer, nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("original_sha256", sa.String(64), nullable=False),
        sa.Column("redacted", sa.Boolean, nullable=False),
        sa.Column("retrieved_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_evidence_investigation", "evidence", ["investigation_id", "retrieved_at"])
    op.create_index("ix_evidence_sha256", "evidence", ["sha256"])
    op.create_table(
        "annotations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("number", sa.Integer, nullable=False),
        sa.Column(
            "investigation_id", sa.String(36), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("text", sa.Text, nullable=False),
        sa.Column("about", sa.String(2100), nullable=True),
        sa.Column("status", sa.String(16), nullable=True),
        sa.Column("status_reason", sa.Text, nullable=True),
        sa.Column("author", sa.String(200), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("kind", "number", name="uq_annotations_kind_number"),
    )
    op.create_index("ix_annotations_investigation", "annotations", ["investigation_id", "kind"])
    op.add_column("observations", sa.Column("evidence_id", sa.String(36), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("observations") as batch:
        batch.drop_column("evidence_id")
    op.drop_index("ix_annotations_investigation", "annotations")
    op.drop_table("annotations")
    op.drop_index("ix_evidence_sha256", "evidence")
    op.drop_index("ix_evidence_investigation", "evidence")
    op.drop_table("evidence")
    op.drop_table("sequences")
