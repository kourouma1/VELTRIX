"""`veltrix collect`: passive collection inside an investigation's scope."""

from typing import Annotated

import typer
from rich.text import Text

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors, require_ref
from veltrix_cli.commands._plugins_runtime import Runtime
from veltrix_cli.commands.timestamps import stamp
from veltrix_cli.domain.scope import parse_since
from veltrix_cli.domain.targets import Target
from veltrix_cli.errors import ConfigError, VeltrixError
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.i18n import _
from veltrix_cli.paths import evidence_dir, keys_dir
from veltrix_cli.plugins.registry import PluginInfo, discover
from veltrix_cli.services import collection, files, investigations, presets, seals
from veltrix_cli.services.collection import CollectionRefused, RunResult

HELP = _(
    "Collect on the targets of an investigation. Every target must be inside its authorized scope; "
    "by default all concrete targets of the scope are used. Plugins that contact the targets directly "
    "run only if the scope authorizes it (investigation create --allow-direct). Files added with "
    "`veltrix file add` are analysed offline, in an isolated process."
)


def _timestamp(state: context.AppContext, seal: str) -> dict[str, object]:
    """Timestamp the new seal at the configured authority. A failure is reported, never fatal here."""
    try:
        return stamp(state.database, state.settings, state.output, seal, None, show=not state.output.json)
    except VeltrixError as exc:
        message, hint = exc.localized()
        state.output.warning(_("{seal} was not timestamped: {reason}").format(seal=seal, reason=message))
        if hint:
            state.output.detail(hint)
        return {"seal": seal, "status": "failed", "detail": exc.message}


def _preset_plugins(state: context.AppContext, preset: str | None, found: list[PluginInfo]) -> set[str] | None:
    """The plugins a preset selects, or None without a preset."""
    if preset is None:
        return None
    allowed = presets.resolve(presets.find(preset, state.settings.profile.presets), found)
    state.output.detail(_("Preset {name}: {plugins}").format(name=preset, plugins=", ".join(sorted(allowed)) or "—"))
    return allowed


def _skip_recent(
    state: context.AppContext, ref: str, pairs: list[tuple[PluginInfo, Target]], since: str
) -> list[tuple[PluginInfo, Target]]:
    """Drop the pairs that succeeded since `since` (a duration or a date)."""
    with state.database.session() as session:
        done = collection.recent_successes(session, ref, parse_since(since))
    kept = [(p, t) for p, t in pairs if (p.name, t.type.value, t.value) not in done]
    state.output.info(_("Skipped, done since then: {count} run(s)").format(count=len(pairs) - len(kept)))
    return kept


def _seal(state: context.AppContext, ref: str, *, interrupted: bool) -> dict[str, object] | None:
    """Seal the new evidence of `ref`, then timestamp it unless the collection was interrupted."""
    if not state.settings.profile.store_evidence:
        return None
    with state.database.session() as session:
        sealed = seals.seal(session, keys_dir(), ref, reason="collect", only_if_changed=True)
    if sealed is None:
        return None
    state.output.detail(
        _("{seal} sealed {items} piece(s) of evidence of {ref}").format(
            seal=sealed.ref, items=sealed.items, ref=sealed.investigation
        )
    )
    if state.settings.profile.tsa_url and not interrupted:
        return _timestamp(state, sealed.ref)
    return None


def _missing_secrets(state: context.AppContext, considered: list[PluginInfo], asked: list[str]) -> dict[str, list[str]]:
    """Plugins left out for want of a secret. Refuses a plugin asked for with -p whose secret is missing."""
    missing = collection.unconfigured(considered, lambda name: bool(state.settings.secret(name)))
    for name in asked:
        if name in missing:
            raise ConfigError(
                "{plugin} needs the secret {secret}, which is not stored",
                hint="Store it with `veltrix config secret set {secret}`.",
                plugin=name,
                secret=missing[name][0],
            )
    unset = {} if asked else missing  # with -p, the plugins not asked for would not run anyway
    if unset:
        state.output.info(
            _("Skipped, a secret is missing: {plugins}").format(
                plugins=", ".join(f"{name} ({', '.join(secrets)})" for name, secrets in sorted(unset.items()))
            )
        )
    return dict(missing)


@handle_errors
def collect(
    ctx: typer.Context,
    ref: Annotated[
        str | None,
        typer.Argument(
            help=_("INV-0001 or 1. Default: the investigation selected with `use` (VELTRIX_INVESTIGATION)."),
            envvar="VELTRIX_INVESTIGATION",
            show_envvar=False,
        ),
    ] = None,
    targets: Annotated[
        list[str] | None, typer.Option("--target", "-t", help=_("Only this target (must be in scope). Repeatable."))
    ] = None,
    modules: Annotated[
        list[str] | None,
        typer.Option("--module", "-m", help=_("Only plugins of this module, e.g. domain. Repeatable.")),
    ] = None,
    plugins: Annotated[
        list[str] | None, typer.Option("--plugin", "-p", help=_("Only this plugin, e.g. dns-records. Repeatable."))
    ] = None,
    preset: Annotated[
        str | None,
        typer.Option("--preset", help=_("Only the plugins of this preset, e.g. threat. See `veltrix presets list`.")),
    ] = None,
    jobs: Annotated[
        int,
        typer.Option(
            "--jobs", "-j", min=1, max=16, help=_("Runs at the same time (two runs of one plugin never are).")
        ),
    ] = 4,
    skip_recent: Annotated[
        str | None,
        typer.Option(
            "--skip-recent",
            help=_("Skip what succeeded since then, e.g. 2h after an interruption: a duration or a date."),
        ),
    ] = None,
) -> None:
    state = context.get(ctx)
    database = state.database
    with database.session() as session:
        item = investigations.show(session, require_ref(ref))
        added = {f.sha256: f.media_type for f in files.list_files(session, item.ref)}
    found, _failures = discover(state.settings.profile.plugins.disabled)
    allowed = _preset_plugins(state, preset, found)
    considered = found if allowed is None else [p for p in found if p.name in allowed]
    missing = _missing_secrets(state, considered, plugins or [])
    try:
        pairs = collection.plan(
            item,
            collection.without(found, missing),
            targets=targets or [],
            modules=modules or [],
            names=plugins or [],
            files=added,
            allowed=allowed,
        )
    except CollectionRefused as exc:
        collection.record_refusal(database, item.ref, exc.code)
        raise
    if skip_recent:
        pairs = _skip_recent(state, item.ref, pairs, skip_recent)
    direct = any(p.method == "direct" for p, _t in pairs)
    template = (
        _("Collection for {ref} (passive + direct): {runs} run(s) on {targets} target(s)")
        if direct
        else _("Passive collection for {ref}: {runs} run(s) on {targets} target(s)")
    )
    state.output.info(template.format(ref=item.ref, runs=len(pairs), targets=len({t for _p, t in pairs})))
    if skipped := collection.skipped_direct(item, considered):
        state.output.detail(
            _("Skipped, the scope authorizes passive collection only: {plugins}").format(plugins=", ".join(skipped))
        )

    def progress(result: RunResult) -> None:
        mark = "✔" if result.status == "success" else "✘"
        line = f"{mark} {result.plugin} {result.target} → {result.observations}"
        state.output.detail(line + (f" ({result.error})" if result.error else ""))

    runtime = Runtime(state.settings)
    interrupted = False
    report = collection.CollectionReport(item.ref)
    try:
        report = collection.run(
            database,
            item.ref,
            pairs,
            runtime.context_factory(),
            on_result=progress,
            evidence_dir=evidence_dir() if state.settings.profile.store_evidence else None,
            files_dir=evidence_dir(),
            preset=preset,
            jobs=jobs,
        )
    except KeyboardInterrupt:
        interrupted = True  # the finished runs are stored: seal them before stopping
    finally:
        runtime.close()
    stamped = _seal(state, item.ref, interrupted=interrupted)
    if interrupted:
        state.output.warning(_("Interrupted: the finished runs are kept. Resume with --skip-recent 1h."))
        raise KeyboardInterrupt

    if state.output.json:
        state.output.data(report.as_dict() | ({"timestamp": stamped} if stamped else {}))
    else:
        state.output.table(
            [
                r.as_dict()
                | {"status": Text(_(r.status), "green" if r.status == "success" else "red"), "error": r.error or ""}
                for r in report.runs
            ],
            [
                ("plugin", _("Plugin")),
                ("target", _("Target")),
                ("status", _("Status")),
                ("observations", _("Observations")),
                ("new", _("New")),
                ("error", _("Error")),
            ],
        )
        summary = report.as_dict()
        state.output.info(
            _(
                "{observations} observation(s), {new} new, {failed} failed run(s). "
                "See `veltrix observations list {ref}`."
            ).format(observations=summary["observations"], new=summary["new"], failed=report.failed, ref=item.ref)
        )
    if report.failed:
        raise typer.Exit(int(ExitCode.COLLECTION_FAILED))
