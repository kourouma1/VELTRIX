"""`veltrix db`: the local database schema."""

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors
from veltrix_cli.storage.database import Database

app = typer.Typer(help="Inspect and migrate the local database.", no_args_is_help=True)


def _database(ctx: typer.Context) -> Database:
    # Built directly: these commands must not migrate behind the user's back.
    return Database(context.get(ctx).settings.profile.database_url)


@app.command("status")
@handle_errors
def status(ctx: typer.Context) -> None:
    """Show the schema revision of the database."""
    database = _database(ctx)
    current, head = database.current_revision(), database.head_revision()
    state = "up to date" if current == head else ("not initialized" if current is None else "migration needed")
    context.get(ctx).output.record(
        {
            "url": database.engine.url.render_as_string(hide_password=True),
            "current": current,
            "head": head,
            "state": state,
        }
    )


@app.command("upgrade")
@handle_errors
def upgrade(ctx: typer.Context) -> None:
    """Apply the pending migrations."""
    database = _database(ctx)
    before = database.current_revision()
    database.upgrade()
    after = database.current_revision()
    output = context.get(ctx).output
    output.success("Database already up to date" if before == after else f"Database migrated to {after}")
    if output.json:
        output.data({"from": before, "to": after})
