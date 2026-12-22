"""Entry point of the `veltrix` command.

The language must be known before the commands are defined (their help is translated then),
so `--lang` is read here, before `veltrix_cli.app` is imported.
"""

import os
import sys


def _lang_from_argv(argv: list[str]) -> str | None:
    for index, word in enumerate(argv):
        if word == "--":
            return None
        if word.startswith("--lang="):
            return word.split("=", 1)[1]
        if word == "--lang" and index + 1 < len(argv):
            return argv[index + 1]
    return None


def main() -> None:
    argv = sys.argv[1:]
    if lang := _lang_from_argv(argv):
        os.environ["VELTRIX_LANG"] = lang
    from veltrix_cli.app import run  # noqa: PLC0415 - imported once the language is set

    run(argv)
