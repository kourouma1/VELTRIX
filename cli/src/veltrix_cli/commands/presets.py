"""`veltrix presets`: named choices of modules and plugins for `collect --preset NAME`."""

from typing import Annotated

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors
from veltrix_cli.config.model import Preset
from veltrix_cli.errors import NotFoundError, ValidationError
from veltrix_cli.i18n import _
from veltrix_cli.plugins.registry import discover
from veltrix_cli.services import presets

app = typer.Typer(
    help=_(
        "Collection presets: named choices of modules and plugins, used with `collect --preset NAME`. "
        "A preset narrows a collection, it never widens the scope."
    ),
    no_args_is_help=True,
)

NameArg = Annotated[str, typer.Argument(help=_("Preset name, e.g. threat."))]


def _row(named: presets.NamedPreset) -> dict[str, object]:
    row = named.as_dict()
    if named.builtin:
        row["description"] = _(named.preset.description)
    return row


@app.command("list", help=_("List the built-in presets and those of the active profile."))
@handle_errors
def list_cmd(ctx: typer.Context) -> None:
    state = context.get(ctx)
    rows = [_row(p) for p in presets.all_presets(state.settings.profile.presets)]
    if not state.output.json:
        rows = [r | {"kind": _(str(r["kind"]))} for r in rows]
    state.output.table(
        rows,
        [
            ("name", _("Preset")),
            ("kind", _("Kind")),
            ("modules", _("Modules")),
            ("plugins", _("Plugins")),
            ("description", _("Description")),
        ],
    )


@app.command("show", help=_("Show a preset and the installed plugins it selects."))
@handle_errors
def show(ctx: typer.Context, name: NameArg) -> None:
    state = context.get(ctx)
    named = presets.find(name, state.settings.profile.presets)
    found, _failures = discover(state.settings.profile.plugins.disabled)
    selected = presets.resolve(named, found)
    plugins = [p for p in found if p.name in selected]
    record = _row(named) | {
        "selects": [p.name for p in plugins],
        "disabled": [p.name for p in plugins if not p.enabled],
        "direct": [p.name for p in plugins if p.method == "direct"],
    }
    state.output.record(record)
    if not state.output.json and record["direct"]:
        state.output.info(_("Direct plugins run only when the scope of the investigation authorizes direct contact."))


@app.command("set", help=_("Add or replace a preset in the active profile."))
@handle_errors
def set_cmd(
    ctx: typer.Context,
    name: NameArg,
    modules: Annotated[
        list[str] | None, typer.Option("--module", "-m", help=_("A collection module, e.g. domain. Repeatable."))
    ] = None,
    plugins: Annotated[
        list[str] | None, typer.Option("--plugin", "-p", help=_("A plugin, e.g. dns-records. Repeatable."))
    ] = None,
    description: Annotated[str, typer.Option("--description", "-d", help=_("What the preset is for."))] = "",
) -> None:
    state = context.get(ctx)
    if name in presets.BUILTIN:
        raise ValidationError("'{name}' is a built-in preset", hint="Choose another name, e.g. my-{name}.", name=name)
    try:
        preset = Preset(
            description=description,
            modules=sorted(set(modules or [])),
            plugins=sorted(set(plugins or [])),
        )
    except ValueError as exc:
        raise ValidationError("preset: {details}", details=exc) from exc
    found, _failures = discover(state.settings.profile.plugins.disabled)
    presets.check(preset, found)
    replaced = state.store.set_preset(name, preset, state.profile)
    message = _("Preset {name} replaced") if replaced else _("Preset {name} added")
    state.output.success(message.format(name=name))


@app.command("remove", help=_("Remove a preset of the active profile."))
@handle_errors
def remove(ctx: typer.Context, name: NameArg) -> None:
    state = context.get(ctx)
    if name in presets.BUILTIN:
        raise ValidationError("'{name}' is a built-in preset: it cannot be removed", name=name)
    if not state.store.remove_preset(name, state.profile):
        raise NotFoundError("unknown preset '{name}'", hint="See `veltrix presets list`.", name=name)
    state.output.success(_("Preset {name} removed").format(name=name))
