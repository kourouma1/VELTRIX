"""State shared by the commands of one run: settings, output, database."""

from dataclasses import dataclass, field
from functools import cached_property

import typer

from veltrix_cli.config.store import ConfigStore, EffectiveSettings
from veltrix_cli.output import Output
from veltrix_cli.storage.database import Database


@dataclass
class AppContext:
    store: ConfigStore
    profile: str | None
    output: Output
    debug: bool = False
    _settings: EffectiveSettings | None = field(default=None, repr=False)

    @property
    def settings(self) -> EffectiveSettings:
        if self._settings is None:
            self._settings = self.store.effective(self.profile)
        return self._settings

    @cached_property
    def database(self) -> Database:
        """The database, migrated to the latest schema on first use."""
        database = Database(self.settings.profile.database_url)
        if database.current_revision() != database.head_revision():
            self.output.detail("Applying database migrations…")
            database.upgrade()
        return database


def get(ctx: typer.Context) -> AppContext:
    state = ctx.find_root().obj
    if not isinstance(state, AppContext):  # set by the root callback
        raise RuntimeError("the root callback did not build the application context")
    return state


def close(state: AppContext) -> None:
    """Release the database of this command, if it was opened."""
    database = state.__dict__.get("database")
    if database is not None:
        database.close()
