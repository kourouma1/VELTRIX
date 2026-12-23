"""`veltrix evidence timestamp | timestamps | tsa`: RFC 3161 timestamps of the seals."""

from pathlib import Path
from typing import Annotated

import typer
from rich.text import Text

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors, require_ref
from veltrix_cli.commands.observations import RefArg
from veltrix_cli.config.store import EffectiveSettings
from veltrix_cli.errors import ValidationError
from veltrix_cli.i18n import _
from veltrix_cli.net import SafeHttpClient
from veltrix_cli.output import Output
from veltrix_cli.paths import tsa_roots_dir
from veltrix_cli.services import timestamps as service
from veltrix_cli.storage.database import Database

STATUS_STYLE = {"ok": "green", "untrusted": "yellow", "invalid": "red"}

tsa_app = typer.Typer(
    help=_(
        "Root certificates of the timestamp authorities you trust. Compare a root's fingerprint with the one its "
        "authority publishes before trusting it."
    ),
    no_args_is_help=True,
)


def _client(settings: EffectiveSettings) -> SafeHttpClient:
    network = settings.profile.network
    return SafeHttpClient(timeout=network.timeout_seconds, user_agent=network.user_agent)


def _url(settings: EffectiveSettings, tsa: str | None) -> str:
    url = tsa or settings.profile.tsa_url
    if not url:
        raise ValidationError(
            "no timestamp authority given",
            hint="Use --tsa URL, or set one: `veltrix config set tsa_url URL` (for example {examples}).",
            examples=" or ".join(service.EXAMPLE_TSAS),
        )
    return url


def stamp(
    database: Database, settings: EffectiveSettings, output: Output, seal: str, tsa: str | None, *, show: bool = True
) -> dict[str, object]:
    """Timestamp one seal and report it. Used by `evidence timestamp` and after `collect`."""
    client = _client(settings)
    try:
        made, result = service.timestamp(database, client, seal, _url(settings, tsa), tsa_roots_dir())
    finally:
        client.close()
    data = made.as_dict() | {"status": result.status, "detail": result.detail, "root_sha256": result.root_sha256}
    if output.json or not show:
        if show:
            output.data(data)
        return data
    output.success(
        _("{seal} timestamped by {tsa}: {time}").format(seal=made.seal, tsa=made.tsa, time=made.gen_time.isoformat())
    )
    if result.status != "ok":
        output.warning(
            _(
                "Its authority's root ({fingerprint}) is not among the roots you trust: compare it with the one "
                "the authority publishes, then `veltrix evidence tsa trust ROOT.pem`."
            ).format(fingerprint=(result.root_sha256 or "?")[:16] + "…")
        )
    return data


@handle_errors
def timestamp_cmd(
    ctx: typer.Context,
    seal: Annotated[str, typer.Argument(help=_("S-0001 or 1."))],
    tsa: Annotated[
        str | None, typer.Option("--tsa", help=_("Timestamp authority URL (https). Default: the tsa_url setting."))
    ] = None,
) -> None:
    state = context.get(ctx)
    stamp(state.database, state.settings, state.output, seal, tsa)


@handle_errors
def timestamps_cmd(ctx: typer.Context, ref: RefArg = None) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        items = service.list_timestamps(session, require_ref(ref))
    if state.output.json:
        state.output.data([i.as_dict() for i in items])
        return
    state.output.table(
        [i.as_dict() | {"tsa": service.host(i.tsa), "serial": i.serial[:24]} for i in items],
        [
            ("seal", _("Seal")),
            ("tsa", _("Authority")),
            ("gen_time", _("Authority time")),
            ("requested_at", _("Requested (local clock)")),
            ("serial", _("Serial")),
        ],
        empty=_("No timestamp yet: run `veltrix evidence timestamp S-0001`."),
    )


def show_checks(output: Output, checks: list[service.TimestampCheck]) -> None:
    """The result of the timestamp checks, as part of `evidence verify` and `seal-check`."""
    if not checks:
        return
    failed = [c for c in checks if c.status != "ok"]
    if not failed:
        output.info(_("{count} timestamp(s) checked: valid, by trusted authorities.").format(count=len(checks)))
        return
    output.table(
        [
            c.as_dict()
            | {
                "status": Text(_(service.LABELS.get(c.status, c.status)), STATUS_STYLE.get(c.status, "")),
                "detail": _(c.detail or ""),
                "root": (c.root_sha256 or "")[:16],
            }
            for c in failed
        ],
        [
            ("seal", _("Seal")),
            ("tsa", _("Authority")),
            ("status", _("Status")),
            ("detail", _("Detail")),
            ("root", _("Root")),
        ],
    )


@tsa_app.command("trust", help=_("Trust the root certificate (PEM or DER) of a timestamp authority."))
@handle_errors
def trust(
    ctx: typer.Context,
    file: Annotated[Path, typer.Argument(help=_("The root certificate file."))],
) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        root, file_sha256 = service.trust(session, tsa_roots_dir(), file.expanduser())
    if state.output.json:
        state.output.data(root.as_dict() | {"file_sha256": file_sha256})
        return
    state.output.success(_("Trusted: {subject}").format(subject=root.subject))
    state.output.info(_("SHA-256 of the certificate: {fingerprint}").format(fingerprint=root.sha256))
    state.output.info(_("SHA-256 of the file: {fingerprint}").format(fingerprint=file_sha256))


@tsa_app.command("list", help=_("List the trusted roots of timestamp authorities."))
@handle_errors
def list_cmd(ctx: typer.Context) -> None:
    state = context.get(ctx)
    roots = service.list_roots(tsa_roots_dir())
    if state.output.json:
        state.output.data([r.as_dict() for r in roots])
        return
    state.output.table(
        [r.as_dict() for r in roots],
        [("sha256", "SHA-256"), ("subject", _("Subject")), ("not_after", _("Valid until"))],
        empty=_("No trusted authority yet. Trust one with `veltrix evidence tsa trust ROOT.pem`."),
    )


@tsa_app.command("remove", help=_("Stop trusting a root, by 8+ characters of its fingerprint."))
@handle_errors
def remove(
    ctx: typer.Context, fingerprint: Annotated[str, typer.Argument(help=_("SHA-256 fingerprint or its start."))]
) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        root = service.untrust(session, tsa_roots_dir(), fingerprint)
    state.output.success(_("No longer trusted: {subject}").format(subject=root.subject))
