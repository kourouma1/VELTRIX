import platform
import sys

import typer

from veltrix_cli import __version__, context
from veltrix_cli.commands._common import handle_errors
from veltrix_cli.i18n import _, language


@handle_errors
def version(ctx: typer.Context) -> None:
    state = context.get(ctx)
    info = {
        "name": "veltrix",
        "version": __version__,
        "python": ".".join(str(v) for v in sys.version_info[:3]),
        "platform": platform.platform(terse=True),
        "language": language(),
    }
    if state.output.json:
        state.output.data(info)
    else:
        state.output.out.print(f"veltrix {__version__} (Python {info['python']}, {info['platform']})", markup=False)


HELP = _("Show the version of the CLI and of its runtime.")
