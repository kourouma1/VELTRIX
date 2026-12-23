"""`veltrix evidence`: the raw source responses kept during collection, and their integrity."""

from pathlib import Path
from typing import Annotated

import typer
from rich.text import Text

from veltrix_cli import context
from veltrix_cli.commands._common import SinceOpt, empty_message, handle_errors, human_size, require_ref, since
from veltrix_cli.commands.observations import RefArg
from veltrix_cli.commands.timestamps import show_checks, timestamp_cmd, timestamps_cmd, tsa_app
from veltrix_cli.errors import ValidationError
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.i18n import _
from veltrix_cli.paths import evidence_dir, keys_dir, tsa_roots_dir
from veltrix_cli.services import evidence as service
from veltrix_cli.services import investigations, seals, timestamps
from veltrix_cli.services.report import write

app = typer.Typer(
    help=_("Raw responses received from sources during collection, with their SHA-256 hash."), no_args_is_help=True
)
EvidenceArg = Annotated[str, typer.Argument(help=_("EV-000001 or 1."))]
SealArg = Annotated[str, typer.Argument(help=_("S-0001 or 1."))]
MAX_SEAL_FILE = 20_000_000


@app.command("list", help=_("List the evidence of an investigation."))
@handle_errors
def list_cmd(
    ctx: typer.Context,
    ref: RefArg = None,
    plugin: Annotated[str | None, typer.Option("--plugin", "-p", help=_("Only the evidence of this plugin."))] = None,
    limit: Annotated[int, typer.Option("--limit", "-l", min=1, max=100_000, help=_("Maximum number of rows."))] = 1000,
    kind: Annotated[str | None, typer.Option("--kind", "-k", help=_("Only this kind: http, dns, tls or file."))] = None,
    target: Annotated[
        str | None, typer.Option("--target", "-t", help=_("Only the evidence collected on this target."))
    ] = None,
    since_text: SinceOpt = None,
) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        items = service.list_evidence(
            session, require_ref(ref), plugin=plugin, limit=limit, kind=kind, target=target, since=since(since_text)
        )
    if state.output.json:
        state.output.data([i.as_dict() for i in items])
        return
    state.output.table(
        [
            i.as_dict()
            | {"size": human_size(i.size), "sha256": i.sha256[:16] + "…", "redacted": _("yes") if i.redacted else ""}
            for i in items
        ],
        [
            ("ref", _("Ref")),
            ("plugin", _("Plugin")),
            ("kind", _("Kind")),
            ("locator", _("Source")),
            ("status", _("Status")),
            ("size", _("Size")),
            ("sha256", "SHA-256"),
            ("redacted", _("Redacted")),
        ],
        empty=empty_message(
            _("No evidence yet. It is kept during `veltrix collect`."), plugin, kind, target, since_text
        ),
    )


@app.command("show", help=_("Show one piece of evidence (metadata only; use `export` for the content)."))
@handle_errors
def show(ctx: typer.Context, ref: EvidenceArg) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        state.output.record(service.show(session, ref))


@app.command("export", help=_("Write the stored content of a piece of evidence to a file, after checking its hash."))
@handle_errors
def export(
    ctx: typer.Context,
    ref: EvidenceArg,
    file: Annotated[Path, typer.Option("--file", "-f", help=_("Destination file (owner-only permissions)."))],
    force: Annotated[bool, typer.Option("--force", help=_("Replace the file if it exists."))] = False,
) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        exported, written = service.export(session, evidence_dir(), ref, file, force=force)
    state.output.success(_("{ref} written to {path}").format(ref=exported, path=written))


@app.command("verify", help=_("Recompute the hash of every stored response of an investigation, and check its seals."))
@handle_errors
def verify(ctx: typer.Context, ref: RefArg = None) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        results, checks = service.verify(session, evidence_dir(), require_ref(ref), keys_dir())
        stamps = timestamps.check(session, tsa_roots_dir(), investigations.get_row(session, require_ref(ref)))
    failed = [r for r in results if r.status != "ok"]
    broken = [c for c in checks if c.status != "ok"]
    unproven = [s for s in stamps if s.status != "ok"]
    if state.output.json:
        state.output.data(
            {
                "checked": len(results),
                "failed": len(failed),
                "results": [r.as_dict() for r in results],
                "seals": [c.as_dict() for c in checks],
                "seals_failed": len(broken),
                "timestamps": [s.as_dict() for s in stamps],
                "timestamps_failed": len(unproven),
            }
        )
    else:
        state.output.table(
            [r.as_dict() | {"status": _(r.status)} for r in failed],
            [("ref", _("Ref")), ("status", _("Status")), ("sha256", "SHA-256")],
            empty=_("{count} piece(s) of evidence checked: all intact.").format(count=len(results)),
        )
        if broken:
            state.output.table(
                [c.as_dict() | {"status": _(c.status), "detail": c.detail or ""} for c in broken],
                [("ref", _("Seal")), ("status", _("Status")), ("detail", _("Detail"))],
            )
        elif checks:
            state.output.info(
                _("{count} seal(s) checked: signatures valid, chain complete, evidence unchanged.").format(
                    count=len(checks)
                )
            )
        else:
            state.output.info(_("No seal yet: run `veltrix evidence seal`."))
        show_checks(state.output, stamps)
    if failed or broken or unproven:
        raise typer.Exit(int(ExitCode.CHECK_FAILED))


@app.command(
    "seal",
    help=_(
        "Seal the current evidence of an investigation: a manifest of every hash, signed with the local seal key "
        "and chained to the previous seal. `collect` seals automatically."
    ),
)
@handle_errors
def seal(ctx: typer.Context, ref: RefArg = None) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        made = seals.seal(session, keys_dir(), require_ref(ref), reason="manual")
    if made is None:
        raise ValidationError("this investigation has no evidence to seal yet", hint="Run `veltrix collect` first.")
    if state.output.json:
        state.output.data(made.as_dict())
        return
    state.output.success(
        _("{seal} sealed {items} piece(s) of evidence of {ref}").format(
            seal=made.ref, items=made.items, ref=made.investigation
        )
    )


@app.command("seals", help=_("List the seals of an investigation."))
@handle_errors
def seals_cmd(ctx: typer.Context, ref: RefArg = None) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        items = seals.list_seals(session, require_ref(ref))
    if state.output.json:
        state.output.data([s.as_dict() for s in items])
        return
    state.output.table(
        [
            s.as_dict()
            | {
                "reason": _(s.reason),
                "manifest_sha256": s.manifest_sha256[:16] + "…",
                "key_fingerprint": s.key_fingerprint[:16] + "…",
            }
            for s in items
        ],
        [
            ("ref", _("Seal")),
            ("sealed_at", _("Sealed")),
            ("reason", _("Reason")),
            ("items", _("Evidence")),
            ("manifest_sha256", _("Manifest")),
            ("key_fingerprint", _("Key")),
        ],
        empty=_("No seal yet: run `veltrix evidence seal`."),
    )


@app.command(
    "seal-export",
    help=_("Write a seal as a self-contained JSON file (manifest, signature, public key), checkable elsewhere."),
)
@handle_errors
def seal_export(
    ctx: typer.Context,
    ref: SealArg,
    file: Annotated[Path, typer.Option("--file", "-f", help=_("Destination file (owner-only permissions)."))],
    force: Annotated[bool, typer.Option("--force", help=_("Replace the file if it exists."))] = False,
) -> None:
    import json  # noqa: PLC0415

    state = context.get(ctx)
    with state.database.session() as session:
        exported, document = seals.export_document(session, keys_dir(), ref)
        document["timestamps"] = timestamps.export_tokens(session, exported)
    written = write(json.dumps(document, indent=2, ensure_ascii=False) + "\n", file, force=force)
    state.output.success(_("Seal {ref} written to {path}").format(ref=exported, path=written))


@app.command(
    "seal-check",
    help=_(
        "Check an exported seal file on its own: manifest hash and signature by its public key. "
        "Compare the key fingerprint with the one the analyst published."
    ),
)
@handle_errors
def seal_check(
    ctx: typer.Context,
    file: Annotated[Path, typer.Argument(help=_("Seal file written by `seal-export`."), exists=True, dir_okay=False)],
) -> None:
    state = context.get(ctx)
    if file.stat().st_size > MAX_SEAL_FILE:
        raise ValidationError("the file is too large to be a seal")
    raw = file.read_bytes()
    result = seals.check_document(raw)
    stamps = (
        timestamps.check_exported(seals.document_of(raw), seals.manifest_of(raw), tsa_roots_dir(), str(result.seal))
        if result.valid
        else []
    )
    unproven = [s for s in stamps if s.status != "ok"]
    if state.output.json:
        state.output.data(result.as_dict() | {"timestamps": [s.as_dict() for s in stamps]})
    elif result.valid:
        state.output.success(
            _("Valid seal {seal} of {investigation}: {items} piece(s) of evidence, sealed {date}.").format(
                seal=result.seal, investigation=result.investigation, items=result.items, date=result.sealed_at
            )
        )
        state.output.info(_("Signed by the key {fingerprint}.").format(fingerprint=result.key_fingerprint))
        show_checks(state.output, stamps)
    else:
        state.output.error(_("Invalid seal: {reason}").format(reason=_(result.reason or "")))
    if not result.valid or unproven:
        raise typer.Exit(int(ExitCode.CHECK_FAILED))


@app.command("key", help=_("Show the public seal key and its fingerprint, to publish with your exported seals."))
@handle_errors
def key(ctx: typer.Context) -> None:
    state = context.get(ctx)
    found = seals.load_key(keys_dir(), create=False)
    if found is None:
        raise ValidationError("no seal key yet: it is created with the first seal")
    public = found.public_key()
    data = {
        "algorithm": seals.ALGORITHM,
        "fingerprint": seals.fingerprint(public),
        "public_key": seals.public_pem(public),
    }
    if state.output.json:
        state.output.data(data)
        return
    state.output.record({"algorithm": data["algorithm"], "fingerprint": data["fingerprint"]})
    state.output.data(Text(data["public_key"].rstrip("\n")))


app.command(
    "timestamp",
    help=_(
        "Have a seal timestamped by an RFC 3161 authority: only the SHA-256 of its manifest is sent. "
        "It attests the manifest existed at the authority's time."
    ),
)(timestamp_cmd)
app.command("timestamps", help=_("List the timestamps of the seals of an investigation."))(timestamps_cmd)
app.add_typer(tsa_app, name="tsa")
