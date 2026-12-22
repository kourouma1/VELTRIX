"""`veltrix config`: profiles, settings and secrets."""

import sys

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors, interactive
from veltrix_cli.config.model import SETTABLE_KEYS, ConfigFile
from veltrix_cli.config.store import mask
from veltrix_cli.errors import NotFoundError, ValidationError

app = typer.Typer(help="Show and change the configuration.", no_args_is_help=True)
secret_app = typer.Typer(help="Store API keys and other secrets (never printed in clear).", no_args_is_help=True)
profile_app = typer.Typer(help="Switch between named profiles.", no_args_is_help=True)
app.add_typer(secret_app, name="secret")
app.add_typer(profile_app, name="profile")


def _lookup(data: dict[str, object], key: str) -> object:
    value: object = data
    for part in key.split("."):
        if not isinstance(value, dict) or part not in value:
            raise ValidationError(f"unknown key '{key}'", hint=f"Known keys: {', '.join(SETTABLE_KEYS)}.")
        value = value[part]
    return value


@app.command("show")
@handle_errors
def show(ctx: typer.Context) -> None:
    """Show the settings in force (secrets masked)."""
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
    flat = {
        "file": f"{settings.path}" + ("" if state.store.exists() else " (not created, defaults in use)"),
        "profile": settings.profile_name,
        "output": data["output"],
        "color": data["color"],
        "log_level": data["log_level"],
        "database_url": data["database_url"] or "default (local SQLite)",
        "network.timeout_seconds": data["network"]["timeout_seconds"],
        "network.user_agent": data["network"]["user_agent"],
        "plugins.disabled": data["plugins"]["disabled"],
        "secrets": [f"{name} ({source})" for name, source in settings.secret_sources().items()],
    }
    state.output.record(flat)
    if settings.overridden:
        state.output.info(f"Overridden by the environment: {', '.join(settings.overridden)}")


@app.command("path")
@handle_errors
def path_cmd(ctx: typer.Context) -> None:
    """Print the path of the configuration file."""
    state = context.get(ctx)
    state.output.data({"path": str(state.store.path)} if state.output.json else str(state.store.path))


@app.command("init")
@handle_errors
def init(
    ctx: typer.Context,
    force: bool = typer.Option(False, "--force", help="Replace an existing file (secrets included)."),
) -> None:
    """Create the configuration file with the default profile."""
    state = context.get(ctx)
    if state.store.exists() and not force:
        raise ValidationError(f"{state.store.path} already exists", hint="Add --force to replace it.")
    state.store.save(ConfigFile())
    state.output.success(f"Configuration written to {state.store.path}")


@app.command("get")
@handle_errors
def get(ctx: typer.Context, key: str = typer.Argument(..., help="Dotted key, e.g. network.timeout_seconds.")) -> None:
    """Print one setting."""
    state = context.get(ctx)
    if key.startswith("secrets"):
        raise ValidationError("secrets are never printed", hint="Use `veltrix config secret list`.")
    value = _lookup(state.settings.profile.model_dump(mode="json"), key)
    state.output.data({"key": key, "value": value} if state.output.json else ("" if value is None else str(value)))


@app.command("set")
@handle_errors
def set_cmd(
    ctx: typer.Context,
    key: str = typer.Argument(..., help=f"One of: {', '.join(SETTABLE_KEYS)}."),
    value: str = typer.Argument(..., help="New value; an empty string resets database_url."),
) -> None:
    """Change one setting of the active profile (or of --profile)."""
    state = context.get(ctx)
    state.store.set_value(key, value, state.profile)
    state.output.success(f"{key} updated")


@secret_app.command("set")
@handle_errors
def secret_set(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Secret name, e.g. shodan_api_key."),
    stdin: bool = typer.Option(False, "--stdin", help="Read the value from standard input."),
) -> None:
    """Store a secret. The value is asked without echo, or read from stdin; never pass it as an argument."""
    state = context.get(ctx)
    if stdin:
        value = sys.stdin.readline().rstrip("\r\n")
    elif interactive():
        value = typer.prompt(f"Value for {name}", hide_input=True, confirmation_prompt=True)
    else:
        raise ValidationError("no terminal to ask for the value", hint="Pipe it in with --stdin.")
    if not value:
        raise ValidationError("the value is empty")
    state.store.set_secret(name, value, state.profile)
    state.output.success(f"Secret {name} stored in {state.store.path} (owner-only file)")


@secret_app.command("list")
@handle_errors
def secret_list(ctx: typer.Context) -> None:
    """List the secret names and where each comes from (file or environment)."""
    state = context.get(ctx)
    rows = [
        {"name": name, "source": source, "value": mask("x")} for name, source in state.settings.secret_sources().items()
    ]
    state.output.table(rows, [("name", "Name"), ("source", "Source"), ("value", "Value")], empty="No secret stored.")


@secret_app.command("remove")
@handle_errors
def secret_remove(ctx: typer.Context, name: str = typer.Argument(...)) -> None:
    """Remove a secret from the configuration file."""
    state = context.get(ctx)
    if not state.store.remove_secret(name, state.profile):
        raise NotFoundError(f"no secret named '{name}' in the file")
    state.output.success(f"Secret {name} removed")


@profile_app.command("list")
@handle_errors
def profile_list(ctx: typer.Context) -> None:
    """List the profiles."""
    state = context.get(ctx)
    config = state.store.load()
    active = state.settings.profile_name
    rows = [
        {"name": name, "active": name == active, "output": p.output, "database_url": p.database_url or "default"}
        for name, p in sorted(config.profiles.items())
    ]
    state.output.table(
        rows, [("name", "Profile"), ("active", "Active"), ("output", "Output"), ("database_url", "Database")]
    )


@profile_app.command("use")
@handle_errors
def profile_use(
    ctx: typer.Context,
    name: str = typer.Argument(...),
    create: bool = typer.Option(False, "--create", help="Create the profile if it does not exist."),
) -> None:
    """Make a profile the active one."""
    state = context.get(ctx)
    state.store.use_profile(name, create)
    state.output.success(f"Active profile: {name}")
