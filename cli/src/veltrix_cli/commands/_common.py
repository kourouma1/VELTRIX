"""Helpers shared by the commands: error handling and interactive prompts."""

import functools
import logging
import sys
from collections.abc import Callable
from typing import ParamSpec, TypeVar

import typer

from veltrix_cli import context
from veltrix_cli.errors import ValidationError, VeltrixError
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.i18n import _

P = ParamSpec("P")
R = TypeVar("R")
log = logging.getLogger("veltrix")


def handle_errors[**P, R](func: Callable[P, R]) -> Callable[P, R]:
    """Turn known errors into a message on stderr and their exit code; hide tracebacks unless --debug."""

    @functools.wraps(func)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        ctx = kwargs.get("ctx", args[0] if args else None)
        if not hasattr(ctx, "find_root"):
            raise TypeError("commands take the Typer context as `ctx`")
        state = context.get(ctx)  # type: ignore[arg-type]
        try:
            return func(*args, **kwargs)
        except (typer.Exit, typer.Abort, typer.TyperException):
            raise
        except VeltrixError as exc:
            if state.output.json:  # stable English wording for scripts
                state.output.error(exc.message, exc.hint)
            else:
                state.output.error(*exc.localized())
            raise typer.Exit(int(exc.exit_code)) from None
        except KeyboardInterrupt:
            state.output.error(_("interrupted"))
            raise typer.Exit(int(ExitCode.INTERRUPTED)) from None
        except Exception as exc:
            if state.debug:
                raise
            log.debug("unexpected error", exc_info=True)
            state.output.error(
                _("unexpected error ({name})").format(name=exc.__class__.__name__),
                _("Run again with --debug for details."),
            )
            raise typer.Exit(int(ExitCode.ERROR)) from None

    return wrapper


def interactive() -> bool:
    return sys.stdin.isatty() and sys.stderr.isatty()


def ask(value: str | None, label: str, *, default: str | None = None) -> str:
    """Use the option when given; otherwise prompt in a terminal, or fail in scripts."""
    if value:
        return value
    if default is not None and not interactive():
        return default
    if not interactive():
        raise ValidationError(
            "missing value: {label}", hint="Pass it as an option in non-interactive use.", label=label
        )
    return str(typer.prompt(label, default=default))


def require_ref(ref: str | None) -> str:
    """Investigation given as argument, or selected with `use` in the console (VELTRIX_INVESTIGATION)."""
    if ref:
        return ref
    raise ValidationError(
        "no investigation given", hint="Pass INV-0001, set VELTRIX_INVESTIGATION, or `use INV-0001` in the console."
    )


def human_size(value: int) -> str:
    if value < 1024:
        return f"{value} B"
    if value < 1024 * 1024:
        return f"{value / 1024:.1f} KB"
    return f"{value / 1024 / 1024:.1f} MB"
