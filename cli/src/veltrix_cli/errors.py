"""Errors the CLI reports to the user. Each one maps to an exit code; none carries a secret."""

from veltrix_cli.exit_codes import ExitCode


class VeltrixError(Exception):
    """Base error: a message for the user, an exit code and an optional hint."""

    exit_code: ExitCode = ExitCode.ERROR

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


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
