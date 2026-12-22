import platform
import sys

import typer

from veltrix_cli import __version__, context
from veltrix_cli.commands._common import handle_errors


@handle_errors
def version(ctx: typer.Context) -> None:
    """Show the version of the CLI and of its runtime."""
    state = context.get(ctx)
    info = {
        "name": "veltrix",
        "version": __version__,
        "python": ".".join(str(v) for v in sys.version_info[:3]),
        "platform": platform.platform(terse=True),
    }
    if state.output.json:
        state.output.data(info)
    else:
        state.output.out.print(f"veltrix {__version__} (Python {info['python']}, {info['platform']})")
