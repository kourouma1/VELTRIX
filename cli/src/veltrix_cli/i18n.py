"""Language of the CLI: English (the source text) or French.

Choice, first match wins: `--lang` (applied by the launcher), `VELTRIX_LANG`, the `language` key
of the active profile, then the system locale (`LC_ALL`, `LC_MESSAGES`, `LANG`).

Help texts are read when the commands are defined, so the language is fixed for a process.
Messages written by the domain layer (validation errors) are still English.
"""

import os
import re
from functools import cache
from typing import Any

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


def N_(text: str) -> str:  # gettext convention
    """Mark a text for translation without translating it now (it is translated where it is shown)."""
    return text


def _missing(match: re.Match[str]) -> str:
    kind = {"argument": "Argument manquant", "option": "Option manquante"}.get(match[1], "Paramètre manquant")
    return f"{kind} :{match[2] or ''}."


# Typer writes its usage errors as English f-strings: they are translated when shown.
USAGE_FR: tuple[tuple[re.Pattern[str], str | object], ...] = (
    (re.compile(r"No such option: (.+)"), r"Option inconnue : \1"),
    (re.compile(r"No such command '(.+?)'\."), r"Commande inconnue : '\1'."),
    (re.compile(r"Missing (argument|option|parameter)( [^.]+)?\."), _missing),
    (re.compile(r"Got unexpected extra arguments? \((.+)\)"), r"Argument(s) en trop : (\1)"),
    (re.compile(r"Got unexpected extra argument\(s\) \((.+)\)"), r"Argument(s) en trop : (\1)"),
    (re.compile(r"Invalid value for (.+?): "), r"Valeur invalide pour \1 : "),
    (re.compile(r"Invalid value: "), "Valeur invalide : "),
    (re.compile(r"Value error, "), ""),
    (re.compile(r"'(.+?)' is not a valid (integer|float)( range)?\."), r"'\1' n'est pas un nombre valide."),
    (re.compile(r"'(.+?)' is not one of (.+)\."), r"'\1' n'est pas parmi \2."),
    (re.compile(r"Option '(.+?)' requires an argument\."), r"L'option '\1' attend une valeur."),
    (re.compile(r"Option '(.+?)' requires (\d+) arguments\."), r"L'option '\1' attend \2 valeurs."),
    (re.compile(r"Option '(.+?)' does not take a value\."), r"L'option '\1' ne prend pas de valeur."),
    (re.compile(r"Did you mean (.+)\?"), r"Vouliez-vous dire \1 ?"),
)


def translate_usage(message: str) -> str:
    """French version of a usage error written by Typer; unknown wordings stay as they are."""
    for pattern, replacement in USAGE_FR:
        message = pattern.sub(replacement, message)  # type: ignore[arg-type]
    return message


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

    original_error = rich_utils.rich_format_error
    if not getattr(original_error, "_veltrix", False):

        def rich_format_error(self: Any) -> None:
            english = self.format_message
            self.format_message = lambda: translate_usage(english())
            original_error(self)

        rich_format_error._veltrix = True  # type: ignore[attr-defined]
        rich_utils.rich_format_error = rich_format_error
