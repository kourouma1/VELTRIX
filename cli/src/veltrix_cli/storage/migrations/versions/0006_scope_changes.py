"""History of the scope: every change after creation, with its reason.

The investigations that already exist get their creation as the first entry. No change could
happen before this revision, so their current scope is the one they were created with.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-23
"""

import uuid

import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "scope_changes",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "investigation_id", sa.String(36), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("position", sa.Integer, nullable=False),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor", sa.String(200), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("details", sa.JSON, nullable=False),
        sa.Column("reason", sa.Text, nullable=True),
        sa.UniqueConstraint("investigation_id", "position", name="uq_scope_changes_position"),
    )
    _backfill()


def _backfill() -> None:
    bind = op.get_bind()
    investigations = sa.table(
        "investigations",
        sa.column("id", sa.String),
        sa.column("number", sa.Integer),
        sa.column("owner", sa.String),
        sa.column("methods", sa.JSON),
        sa.column("created_at", sa.DateTime(timezone=True)),
        sa.column("expires_at", sa.DateTime(timezone=True)),
    )
    targets = sa.table(
        "scope_targets",
        sa.column("investigation_id", sa.String),
        sa.column("position", sa.Integer),
        sa.column("type", sa.String),
        sa.column("value", sa.String),
    )
    events = sa.table(
        "audit_events",
        sa.column("actor", sa.String),
        sa.column("action", sa.String),
        sa.column("object_ref", sa.String),
    )
    changes = sa.table(
        "scope_changes",
        sa.column("id", sa.String),
        sa.column("investigation_id", sa.String),
        sa.column("position", sa.Integer),
        sa.column("changed_at", sa.DateTime(timezone=True)),
        sa.column("actor", sa.String),
        sa.column("kind", sa.String),
        sa.column("details", sa.JSON),
        sa.column("reason", sa.Text),
    )
    creators = {
        ref: actor
        for actor, ref in bind.execute(
            sa.select(events.c.actor, events.c.object_ref).where(events.c.action == "investigation.create")
        )
    }
    for row in bind.execute(sa.select(investigations)).mappings().all():
        scope = bind.execute(
            sa.select(targets.c.type, targets.c.value)
            .where(targets.c.investigation_id == row["id"])
            .order_by(targets.c.position)
        ).all()
        expires = row["expires_at"]
        bind.execute(
            changes.insert().values(
                id=str(uuid.uuid4()),
                investigation_id=row["id"],
                position=1,
                changed_at=row["created_at"],
                actor=creators.get(f"INV-{row['number']:04d}", row["owner"]),
                kind="created",
                details={
                    "targets": [f"{t}:{v}" for t, v in scope],
                    "methods": list(row["methods"] or ["passive"]),
                    "expires_at": expires.isoformat() if expires is not None else None,
                },
                reason=None,
            )
        )


def downgrade() -> None:
    op.drop_table("scope_changes")
