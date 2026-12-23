"""Helpers shared by the commands: error handling and interactive prompts."""

import functools
import logging
import sys
from collections.abc import Callable
from datetime import datetime
from typing import Annotated, ParamSpec, TypeVar

import typer

from veltrix_cli import context
from veltrix_cli.domain.scope import parse_since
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


SinceOpt = Annotated[
    str | None, typer.Option("--since", help=_("Only since then: a duration (2h, 7d, 2w) or a date (2026-12-01)."))
]
SearchOpt = Annotated[str | None, typer.Option("--search", "-q", help=_("Only rows containing this text."))]
MinConfidenceOpt = Annotated[
    float | None,
    typer.Option("--min-confidence", min=0.0, max=1.0, help=_("Only a confidence of at least this (0 to 1).")),
]


def empty_message(default: str, *filters: object) -> str:
    """The message of an empty list: when a filter was given, say that nothing matches it."""
    return _("Nothing matches these filters.") if any(f not in (None, False, "", []) for f in filters) else default


def since(text: str | None) -> datetime | None:
    return parse_since(text) if text else None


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
