"""`veltrix modules`: the intelligence domains and whether a plugin provides them."""

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors
from veltrix_cli.errors import NotFoundError
from veltrix_cli.modules import MODULES, find
from veltrix_cli.plugins.registry import discover

app = typer.Typer(help="List the intelligence modules.", no_args_is_help=True)


def _providers(ctx: typer.Context) -> dict[str, list[str]]:
    state = context.get(ctx)
    plugins, _ = discover(state.settings.profile.plugins.disabled)
    providers: dict[str, list[str]] = {}
    for plugin in plugins:
        if plugin.enabled:
            providers.setdefault(plugin.module, []).append(plugin.name)
    return providers


@app.command("list")
@handle_errors
def list_cmd(ctx: typer.Context) -> None:
    """List the modules. A module is available only when an enabled plugin provides it."""
    state = context.get(ctx)
    providers = _providers(ctx)
    rows = [
        {
            "name": m.name,
            "title": m.title,
            "status": "available" if providers.get(m.name) else "not implemented",
            "plugins": providers.get(m.name, []),
            "description": m.description,
        }
        for m in MODULES
    ]
    state.output.table(rows, [("name", "Module"), ("title", "Title"), ("status", "Status"), ("plugins", "Plugins")])


@app.command("info")
@handle_errors
def info(ctx: typer.Context, name: str = typer.Argument(...)) -> None:
    """Show one module."""
    module = find(name)
    if module is None:
        raise NotFoundError(f"unknown module '{name}'", hint="See `veltrix modules list`.")
    plugins = _providers(ctx).get(module.name, [])
    context.get(ctx).output.record(
        {
            "name": module.name,
            "title": module.title,
            "description": module.description,
            "status": "available" if plugins else "not implemented",
            "plugins": plugins,
        }
    )
