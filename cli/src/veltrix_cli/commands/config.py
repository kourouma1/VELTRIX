"""`veltrix config`: profiles, settings and secrets."""

import sys

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors, interactive
from veltrix_cli.config.model import SETTABLE_KEYS, ConfigFile
from veltrix_cli.config.store import mask
from veltrix_cli.errors import NotFoundError, ValidationError
from veltrix_cli.i18n import _

app = typer.Typer(help=_("Show and change the configuration."), no_args_is_help=True)
secret_app = typer.Typer(help=_("Store API keys and other secrets (never printed in clear)."), no_args_is_help=True)
profile_app = typer.Typer(help=_("Switch between named profiles."), no_args_is_help=True)
app.add_typer(secret_app, name="secret")
app.add_typer(profile_app, name="profile")


def _lookup(data: dict[str, object], key: str) -> object:
    value: object = data
    for part in key.split("."):
        if not isinstance(value, dict) or part not in value:
            raise ValidationError(
                "unknown key '{key}'", hint="Known keys: {known}.", key=key, known=", ".join(SETTABLE_KEYS)
            )
        value = value[part]
    return value


@app.command("show", help=_("Show the settings in force (secrets masked)."))
@handle_errors
def show(ctx: typer.Context) -> None:
    state = context.get(ctx)
    settings = state.settings
    data = settings.profile.model_dump(mode="json")
    data["secrets"] = {name: mask(value) for name, value in data["secrets"].items()}
    payload = {
        "file": str(settings.path),
        "exists": state.store.exists(),
        "profile": settings.profile_name,
        "overridden_by_env": list(settings.overridden),
        "settings": data,
    }
    if state.output.json:
        state.output.data(payload)
        return
    exists = state.store.exists()
    flat = {
        "file": f"{settings.path}" + ("" if exists else " " + _("(not created, defaults in use)")),
        "profile": settings.profile_name,
        "output": data["output"],
        "language": data["language"],
        "color": data["color"],
        "log_level": data["log_level"],
        "database_url": data["database_url"] or _("default (local SQLite)"),
        "network.timeout_seconds": data["network"]["timeout_seconds"],
        "network.retries": data["network"]["retries"],
        "network.user_agent": data["network"]["user_agent"],
        "plugins.disabled": data["plugins"]["disabled"],
        "secrets": [f"{name} ({source})" for name, source in settings.secret_sources().items()],
    }
    state.output.record(flat)
    if settings.overridden:
        state.output.info(_("Overridden by the environment: {keys}").format(keys=", ".join(settings.overridden)))


@app.command("path", help=_("Print the path of the configuration file."))
@handle_errors
def path_cmd(ctx: typer.Context) -> None:
    state = context.get(ctx)
    state.output.data({"path": str(state.store.path)} if state.output.json else str(state.store.path))


@app.command("init", help=_("Create the configuration file with the default profile."))
@handle_errors
def init(
    ctx: typer.Context,
    force: bool = typer.Option(False, "--force", help=_("Replace an existing file (secrets included).")),
) -> None:
    state = context.get(ctx)
    if state.store.exists() and not force:
        raise ValidationError("{path} already exists", hint="Add --force to replace it.", path=state.store.path)
    state.store.save(ConfigFile())
    state.output.success(_("Configuration written to {path}").format(path=state.store.path))


@app.command("get", help=_("Print one setting."))
@handle_errors
def get(
    ctx: typer.Context, key: str = typer.Argument(..., help=_("Dotted key, e.g. network.timeout_seconds."))
) -> None:
    state = context.get(ctx)
    if key.startswith("secrets"):
        raise ValidationError("secrets are never printed", hint="Use `veltrix config secret list`.")
    value = _lookup(state.settings.profile.model_dump(mode="json"), key)
    state.output.data({"key": key, "value": value} if state.output.json else ("" if value is None else str(value)))


@app.command("set", help=_("Change one setting of the active profile (or of --profile)."))
@handle_errors
def set_cmd(
    ctx: typer.Context,
    key: str = typer.Argument(..., help=_("One of: {keys}.").format(keys=", ".join(SETTABLE_KEYS))),
    value: str = typer.Argument(..., help=_("New value; an empty string resets database_url.")),
) -> None:
    state = context.get(ctx)
    state.store.set_value(key, value, state.profile)
    state.output.success(_("{key} updated").format(key=key))


@secret_app.command(
    "set", help=_("Store a secret. The value is asked without echo, or read from stdin; never pass it as an argument.")
)
@handle_errors
def secret_set(
    ctx: typer.Context,
    name: str = typer.Argument(..., help=_("Secret name, e.g. shodan_api_key.")),
    stdin: bool = typer.Option(False, "--stdin", help=_("Read the value from standard input.")),
) -> None:
    state = context.get(ctx)
    if stdin:
        value = sys.stdin.readline().rstrip("\r\n")
    elif interactive():
        value = typer.prompt(_("Value for {name}").format(name=name), hide_input=True, confirmation_prompt=True)
    else:
        raise ValidationError("no terminal to ask for the value", hint="Pipe it in with --stdin.")
    if not value:
        raise ValidationError("the value is empty")
    where = state.store.set_secret(name, value, state.profile)
    if where == "keyring":
        state.output.success(_("Secret {name} stored in the system keyring").format(name=name))
    else:
        state.output.success(
            _("Secret {name} stored in {path} (owner-only file)").format(name=name, path=state.store.path)
        )


@secret_app.command(
    "list", help=_("List the secret names and where each comes from (environment, system keyring or file).")
)
@handle_errors
def secret_list(ctx: typer.Context) -> None:
    state = context.get(ctx)
    rows = [
        {"name": name, "source": source, "value": mask("x")} for name, source in state.settings.secret_sources().items()
    ]
    state.output.table(
        rows, [("name", _("Name")), ("source", _("Source")), ("value", _("Value"))], empty=_("No secret stored.")
    )


@secret_app.command("remove", help=_("Remove a secret from the system keyring and the configuration file."))
@handle_errors
def secret_remove(ctx: typer.Context, name: str = typer.Argument(..., help=_("Secret name."))) -> None:
    state = context.get(ctx)
    if not state.store.remove_secret(name, state.profile):
        raise NotFoundError("no secret named '{name}' in the keyring or the file", name=name)
    state.output.success(_("Secret {name} removed").format(name=name))


@secret_app.command("migrate", help=_("Move the secrets of the configuration file into the system keyring."))
@handle_errors
def secret_migrate(ctx: typer.Context) -> None:
    state = context.get(ctx)
    moved = state.store.migrate_secrets(state.profile)
    if state.output.json:
        state.output.data({"moved": moved})
    elif moved:
        state.output.success(
            _("{count} secret(s) moved to the system keyring: {names}").format(count=len(moved), names=", ".join(moved))
        )
    else:
        state.output.info(_("No secret in the file: nothing to move."))


@profile_app.command("list", help=_("List the profiles."))
@handle_errors
def profile_list(ctx: typer.Context) -> None:
    state = context.get(ctx)
    config = state.store.load()
    active = state.settings.profile_name
    rows = [
        {"name": name, "active": name == active, "output": p.output, "database_url": p.database_url or "default"}
        for name, p in sorted(config.profiles.items())
    ]
    state.output.table(
        rows,
        [("name", _("Profile")), ("active", _("Active")), ("output", _("Output")), ("database_url", _("Database"))],
    )


@profile_app.command("use", help=_("Make a profile the active one."))
@handle_errors
def profile_use(
    ctx: typer.Context,
    name: str = typer.Argument(..., help=_("Profile name.")),
    create: bool = typer.Option(False, "--create", help=_("Create the profile if it does not exist.")),
) -> None:
    state = context.get(ctx)
    state.store.use_profile(name, create)
    state.output.success(_("Active profile: {name}").format(name=name))
