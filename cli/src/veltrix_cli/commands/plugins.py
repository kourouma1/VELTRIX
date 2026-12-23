"""`veltrix plugins`: installed collection plugins."""

from enum import StrEnum
from typing import Annotated

import typer
from rich.text import Text

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors
from veltrix_cli.commands._plugins_runtime import Runtime
from veltrix_cli.errors import NotFoundError
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.i18n import _
from veltrix_cli.plugins.base import HealthStatus
from veltrix_cli.plugins.registry import PluginInfo, discover

app = typer.Typer(help=_("List, inspect, check, enable and disable plugins."), no_args_is_help=True)


class Method(StrEnum):
    PASSIVE = "passive"
    DIRECT = "direct"
    LOCAL = "local"


class State(StrEnum):
    ENABLED = "enabled"
    DISABLED = "disabled"


HEALTH_STYLE = {HealthStatus.OK: "green", HealthStatus.DEGRADED: "yellow", HealthStatus.UNAVAILABLE: "red"}


def _find(ctx: typer.Context, name: str) -> PluginInfo:
    state = context.get(ctx)
    plugins, _failures = discover(state.settings.profile.plugins.disabled)
    found = next((p for p in plugins if p.name == name), None)
    if found is None:
        raise NotFoundError("no installed plugin named '{name}'", hint="See `veltrix plugins list`.", name=name)
    return found


@app.command("list", help=_("List the installed plugins and those that failed to load."))
@handle_errors
def list_cmd(
    ctx: typer.Context,
    module: Annotated[str | None, typer.Option("--module", "-m", help=_("Only the plugins of this module."))] = None,
    method: Annotated[Method | None, typer.Option("--method", help=_("Only passive, direct or local plugins."))] = None,
    state_filter: Annotated[
        State | None, typer.Option("--state", help=_("Only enabled or only disabled plugins."))
    ] = None,
    needs_key: Annotated[
        bool, typer.Option("--needs-key", help=_("Only the plugins that need a secret (an API key)."))
    ] = False,
) -> None:
    state = context.get(ctx)
    plugins, failures = discover(state.settings.profile.plugins.disabled)
    plugins = [
        p
        for p in plugins
        if (module is None or p.module == module)
        and (method is None or p.method == method.value)
        and (state_filter is None or p.enabled is (state_filter is State.ENABLED))
        and (not needs_key or p.required_configuration)
    ]
    if state.output.json:
        state.output.data(
            {
                "plugins": [p.as_dict() for p in plugins],
                "failures": [{"entry_point": f.entry_point, "error": f.error} for f in failures],
            }
        )
        return
    state.output.table(
        [p.as_dict() | {"method": _(p.method)} for p in plugins],
        [
            ("name", _("Plugin")),
            ("version", _("Version")),
            ("module", _("Module")),
            ("method", _("Method")),
            ("enabled", _("Enabled")),
            ("supported_targets", _("Targets")),
            ("description", _("Description")),
        ],
        empty=_("No plugin installed. Plugins are Python packages that declare a `veltrix.plugins` entry point."),
    )
    for failure in failures:
        state.output.warning(
            _("{entry} failed to load: {error}").format(entry=failure.entry_point, error=failure.error)
        )


@app.command("info", help=_("Show the details of one plugin."))
@handle_errors
def info(ctx: typer.Context, name: str = typer.Argument(..., help=_("Plugin name."))) -> None:
    context.get(ctx).output.record(_find(ctx, name).as_dict())


@app.command("check", help=_("Run the health check of the plugins (may contact their sources)."))
@handle_errors
def check(ctx: typer.Context, name: str | None = typer.Argument(None, help=_("Only this plugin."))) -> None:
    state = context.get(ctx)
    plugins, _failures = discover(state.settings.profile.plugins.disabled)
    selected = [_find(ctx, name)] if name else [p for p in plugins if p.enabled]
    runtime = Runtime(state.settings)
    build = runtime.context_factory()
    results: list[tuple[str, HealthStatus, str]] = []
    try:
        for info in selected:
            try:
                if info.plugin_class is None:
                    raise RuntimeError("plugin class not loaded")
                health = info.plugin_class().health_check(build(info))
                status, message = health.status, health.message
            except Exception as exc:  # a failing check is reported, not fatal
                status, message = HealthStatus.UNAVAILABLE, exc.__class__.__name__
            results.append((info.name, status, message))
    finally:
        runtime.close()
    if state.output.json:
        state.output.data([{"plugin": n, "status": s.value, "detail": m} for n, s, m in results])
    else:
        state.output.table(
            [{"plugin": n, "status": Text(s.value, HEALTH_STYLE[s]), "detail": m} for n, s, m in results],
            [("plugin", _("Plugin")), ("status", _("Status")), ("detail", _("Detail"))],
        )
    if any(s is HealthStatus.UNAVAILABLE for _n, s, _m in results):
        raise typer.Exit(int(ExitCode.CHECK_FAILED))


def _toggle(ctx: typer.Context, name: str, enabled: bool) -> None:
    state = context.get(ctx)
    _find(ctx, name)
    changed = state.store.set_plugin_enabled(name, enabled, state.profile)
    if enabled:
        message = _("Plugin {name} enabled") if changed else _("Plugin {name} was already enabled")
    else:
        message = _("Plugin {name} disabled") if changed else _("Plugin {name} was already disabled")
    state.output.success(message.format(name=name))


@app.command("enable", help=_("Enable a plugin in the active profile."))
@handle_errors
def enable(ctx: typer.Context, name: str = typer.Argument(..., help=_("Plugin name."))) -> None:
    _toggle(ctx, name, True)


@app.command("disable", help=_("Disable a plugin in the active profile."))
@handle_errors
def disable(ctx: typer.Context, name: str = typer.Argument(..., help=_("Plugin name."))) -> None:
    _toggle(ctx, name, False)
