"""`veltrix modules`: the intelligence domains and whether a plugin provides them."""

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors
from veltrix_cli.errors import NotFoundError
from veltrix_cli.i18n import _
from veltrix_cli.modules import MODULES, find
from veltrix_cli.plugins.registry import discover

app = typer.Typer(help=_("List the intelligence modules."), no_args_is_help=True)


def _providers(ctx: typer.Context) -> dict[str, list[str]]:
    state = context.get(ctx)
    plugins, _failures = discover(state.settings.profile.plugins.disabled)
    providers: dict[str, list[str]] = {}
    for plugin in plugins:
        if plugin.enabled:
            providers.setdefault(plugin.module, []).append(plugin.name)
    return providers


def _status(plugins: list[str], command: str | None) -> str:
    return "available" if plugins or command else "not implemented"


@app.command("list", help=_("List the modules. A collection module is available when an enabled plugin provides it."))
@handle_errors
def list_cmd(ctx: typer.Context) -> None:
    state = context.get(ctx)
    providers = _providers(ctx)
    rows = [
        {
            "name": m.name,
            "title": _(m.title),
            "status": _status(providers.get(m.name, []), m.command),
            "plugins": providers.get(m.name, []) or ([m.command] if m.command else []),
            "description": _(m.description),
        }
        for m in MODULES
    ]
    if not state.output.json:
        rows = [r | {"status": _(str(r["status"]))} for r in rows]
    state.output.table(
        rows, [("name", _("Module")), ("title", _("Title")), ("status", _("Status")), ("plugins", _("Plugins"))]
    )


@app.command("info", help=_("Show one module."))
@handle_errors
def info(ctx: typer.Context, name: str = typer.Argument(..., help=_("Module name, e.g. domain."))) -> None:
    module = find(name)
    if module is None:
        raise NotFoundError("unknown module '{name}'", hint="See `veltrix modules list`.", name=name)
    plugins = _providers(ctx).get(module.name, [])
    output = context.get(ctx).output
    status = _status(plugins, module.command)
    output.record(
        {
            "name": module.name,
            "title": _(module.title),
            "description": _(module.description),
            "status": status if output.json else _(status),
            "plugins": plugins,
            "command": module.command,
        }
    )
