"""`veltrix plugins`: installed collection plugins."""

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors
from veltrix_cli.errors import NotFoundError
from veltrix_cli.plugins.registry import PluginInfo, discover

app = typer.Typer(help="List, inspect, enable and disable plugins.", no_args_is_help=True)


def _find(ctx: typer.Context, name: str) -> PluginInfo:
    state = context.get(ctx)
    plugins, _ = discover(state.settings.profile.plugins.disabled)
    found = next((p for p in plugins if p.name == name), None)
    if found is None:
        raise NotFoundError(f"no installed plugin named '{name}'", hint="See `veltrix plugins list`.")
    return found


@app.command("list")
@handle_errors
def list_cmd(ctx: typer.Context) -> None:
    """List the installed plugins and those that failed to load."""
    state = context.get(ctx)
    plugins, failures = discover(state.settings.profile.plugins.disabled)
    if state.output.json:
        state.output.data(
            {
                "plugins": [p.as_dict() for p in plugins],
                "failures": [{"entry_point": f.entry_point, "error": f.error} for f in failures],
            }
        )
        return
    rows = [p.as_dict() | {"supported_targets": list(p.supported_targets)} for p in plugins]
    state.output.table(
        rows,
        [
            ("name", "Plugin"),
            ("version", "Version"),
            ("module", "Module"),
            ("enabled", "Enabled"),
            ("supported_targets", "Targets"),
        ],
        empty="No plugin installed. Plugins are Python packages that declare a `veltrix.plugins` entry point.",
    )
    for failure in failures:
        state.output.warning(f"{failure.entry_point} failed to load: {failure.error}")


@app.command("info")
@handle_errors
def info(ctx: typer.Context, name: str = typer.Argument(...)) -> None:
    """Show the details of one plugin."""
    context.get(ctx).output.record(_find(ctx, name).as_dict())


def _toggle(ctx: typer.Context, name: str, enabled: bool) -> None:
    state = context.get(ctx)
    _find(ctx, name)
    changed = state.store.set_plugin_enabled(name, enabled, state.profile)
    word = "enabled" if enabled else "disabled"
    state.output.success(f"Plugin {name} {word}" if changed else f"Plugin {name} was already {word}")


@app.command("enable")
@handle_errors
def enable(ctx: typer.Context, name: str = typer.Argument(...)) -> None:
    """Enable a plugin in the active profile."""
    _toggle(ctx, name, True)


@app.command("disable")
@handle_errors
def disable(ctx: typer.Context, name: str = typer.Argument(...)) -> None:
    """Disable a plugin in the active profile."""
    _toggle(ctx, name, False)
