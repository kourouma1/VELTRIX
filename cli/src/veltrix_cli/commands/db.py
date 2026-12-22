"""`veltrix db`: the local database schema."""

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors
from veltrix_cli.i18n import _
from veltrix_cli.storage.database import Database

app = typer.Typer(help=_("Inspect and migrate the local database."), no_args_is_help=True)


def _database(ctx: typer.Context) -> Database:
    # Built directly: these commands must not migrate behind the user's back.
    return Database(context.get(ctx).settings.profile.database_url)


@app.command("status", help=_("Show the schema revision of the database."))
@handle_errors
def status(ctx: typer.Context) -> None:
    database = _database(ctx)
    current, head = database.current_revision(), database.head_revision()
    database.close()
    state = "up to date" if current == head else "not initialized" if current is None else "migration needed"
    output = context.get(ctx).output
    output.record(
        {
            "url": database.engine.url.render_as_string(hide_password=True),
            "current": current,
            "head": head,
            "state": state if output.json else _(state),
        }
    )


@app.command("upgrade", help=_("Apply the pending migrations."))
@handle_errors
def upgrade(ctx: typer.Context) -> None:
    database = _database(ctx)
    before = database.current_revision()
    database.upgrade()
    after = database.current_revision()
    database.close()
    output = context.get(ctx).output
    if before == after:
        output.success(_("Database already up to date"))
    else:
        output.success(_("Database migrated to {revision}").format(revision=after))
    if output.json:
        output.data({"from": before, "to": after})
