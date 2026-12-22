"""Language of the CLI: English (the source text) or French.

Choice, first match wins: `--lang` (applied by the launcher), `VELTRIX_LANG`, the `language` key
of the active profile, then the system locale (`LC_ALL`, `LC_MESSAGES`, `LANG`).

Help texts are read when the commands are defined, so the language is fixed for a process.
Messages written by the domain layer (validation errors) are still English.
"""

import os
from functools import cache

SUPPORTED = ("en", "fr")


def _normalize(value: str | None) -> str | None:
    if not value:
        return None
    value = value.strip().lower()
    if value in ("", "auto"):
        return None
    return "fr" if value.startswith("fr") else "en"


def _from_config() -> str | None:
    try:
        from veltrix_cli.config.store import ConfigStore  # noqa: PLC0415 - avoid a cycle at import

        config = ConfigStore().load()
        name = os.environ.get("VELTRIX_PROFILE") or config.active_profile
        profile = config.profiles.get(name)
        return _normalize(profile.language) if profile else None
    except Exception:  # a broken configuration must not stop `--help`
        return None


def detect() -> str:
    explicit = _normalize(os.environ.get("VELTRIX_LANG"))
    if explicit:
        return explicit
    configured = _from_config()
    if configured:
        return configured
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        if os.environ.get(var):
            return _normalize(os.environ[var]) or "en"
    return "en"


@cache
def language() -> str:
    return detect()


def _(text: str) -> str:
    """Translate an English source text (identity in English)."""
    if language() != "fr":
        return text
    from veltrix_cli.i18n_fr import FR  # noqa: PLC0415

    return FR.get(text, text)


def apply_to_typer() -> None:
    """Translate the few texts Typer prints itself (panel titles, usage, help option)."""
    if language() != "fr":
        return
    from typer import rich_utils  # noqa: PLC0415
    from typer._click import core, formatting  # noqa: PLC0415

    rich_utils.ARGUMENTS_PANEL_TITLE = "Arguments"
    rich_utils.OPTIONS_PANEL_TITLE = "Options"
    rich_utils.COMMANDS_PANEL_TITLE = "Commandes"
    rich_utils.ERRORS_PANEL_TITLE = "Erreur"
    rich_utils.ABORTED_TEXT = "Abandon."
    rich_utils.RICH_HELP = "Essayez [blue]'{command_path} {help_option}'[/] pour l'aide."
    rich_utils.DEFAULT_STRING = "[défaut : {}]"
    rich_utils.ENVVAR_STRING = "[variable : {}]"
    rich_utils.REQUIRED_LONG_STRING = "[obligatoire]"
    rich_utils.OptionHighlighter.highlights = [
        h.replace("Usage: ", "Utilisation : ") for h in rich_utils.OptionHighlighter.highlights
    ]

    original_usage = formatting.HelpFormatter.write_usage
    if not getattr(original_usage, "_veltrix", False):

        def write_usage(self: formatting.HelpFormatter, prog: str, args: str = "", prefix: str | None = None) -> None:
            original_usage(self, prog, args, "Utilisation : " if prefix is None else prefix)

        write_usage._veltrix = True  # type: ignore[attr-defined]
        formatting.HelpFormatter.write_usage = write_usage  # type: ignore[method-assign]

    original_help = core.Command.get_help_option
    if not getattr(original_help, "_veltrix", False):

        def get_help_option(self: core.Command, ctx: core.Context) -> object:
            option = original_help(self, ctx)
            if option is not None:
                option.help = "Afficher cette aide et quitter."
            return option

        get_help_option._veltrix = True  # type: ignore[attr-defined]
        core.Command.get_help_option = get_help_option  # type: ignore[method-assign,assignment]
