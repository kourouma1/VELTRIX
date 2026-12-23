"""Errors the CLI reports to the user. Each one maps to an exit code; none carries a secret.

An error is built from an English template and its values:

    ValidationError("'{value}' is not an IP address", value=text)

`message` is the English text, used in logs, JSON output and stored run errors, so scripts get
a stable wording. `localized()` gives the text in the user's language for the terminal.
"""

from typing import Any

from veltrix_cli.exit_codes import ExitCode


class VeltrixError(Exception):
    """Base error: a message for the user, an exit code and an optional hint."""

    exit_code: ExitCode = ExitCode.ERROR

    def __init__(self, message: str, *, hint: str | None = None, **values: Any) -> None:
        self.template = message
        self.hint_template = hint
        self.values = values
        self.message = message.format(**values) if values else message
        self.hint = hint.format(**values) if hint and values else hint
        super().__init__(self.message)

    def localized(self) -> tuple[str, str | None]:
        """Message and hint translated into the user's language."""
        from veltrix_cli.i18n import _  # noqa: PLC0415 (i18n reads the configuration, errors must not)

        def translate(text: str) -> str:
            return _(text).format(**self.values) if self.values else _(text)

        return translate(self.template), translate(self.hint_template) if self.hint_template else None


class ConfigError(VeltrixError):
    exit_code = ExitCode.CONFIG


class NotFoundError(VeltrixError):
    exit_code = ExitCode.NOT_FOUND


class ValidationError(VeltrixError):
    exit_code = ExitCode.VALIDATION


class StorageError(VeltrixError):
    exit_code = ExitCode.STORAGE


class NetworkError(VeltrixError):
    """A request was refused by the network policy or failed. Recorded on the run, never fatal to the CLI."""


class AnalysisError(VeltrixError):
    """A local file could not be analysed (unreadable, too large once decoded, too slow)."""
