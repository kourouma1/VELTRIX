"""Collection: plugin runs and observations.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-22
"""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "collection_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "investigation_id", sa.String(36), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("plugin", sa.String(100), nullable=False),
        sa.Column("plugin_version", sa.String(50), nullable=False),
        sa.Column("target_type", sa.String(20), nullable=False),
        sa.Column("target_value", sa.String(2048), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("error", sa.Text, nullable=True),
        sa.Column("observation_count", sa.Integer, nullable=False),
    )
    op.create_index("ix_collection_runs_investigation", "collection_runs", ["investigation_id", "started_at"])
    op.create_table(
        "observations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "investigation_id", sa.String(36), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("run_id", sa.String(36), sa.ForeignKey("collection_runs.id", ondelete="SET NULL"), nullable=True),
        sa.Column("entity_type", sa.String(20), nullable=False),
        sa.Column("entity_value", sa.String(2048), nullable=False),
        sa.Column("type", sa.String(64), nullable=False),
        sa.Column("value", sa.Text, nullable=False),
        sa.Column("source", sa.String(100), nullable=False),
        sa.Column("source_url", sa.String(2048), nullable=True),
        sa.Column("plugin", sa.String(100), nullable=False),
        sa.Column("method", sa.String(20), nullable=False),
        sa.Column("confidence", sa.Float, nullable=True),
        sa.Column("confidence_reason", sa.Text, nullable=True),
        sa.Column("verification", sa.String(20), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("extra", sa.JSON, nullable=False),
    )
    op.create_index(
        "ix_observations_investigation", "observations", ["investigation_id", "entity_type", "entity_value"]
    )
    op.create_index("ix_observations_identity", "observations", ["investigation_id", "plugin", "entity_value", "type"])


def downgrade() -> None:
    op.drop_index("ix_observations_identity", "observations")
    op.drop_index("ix_observations_investigation", "observations")
    op.drop_table("observations")
    op.drop_index("ix_collection_runs_investigation", "collection_runs")
    op.drop_table("collection_runs")
