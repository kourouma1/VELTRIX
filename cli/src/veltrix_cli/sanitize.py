"""Cleaning of untrusted text (plugin output, remote data) before it is stored or printed.

Remote values can carry terminal escape sequences or control characters: printed as-is, they
could rewrite the terminal or hide text. Rich markup is escaped separately, at display time.
"""

import re
import unicodedata

_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
MAX_VALUE = 4000


def clean_text(value: object, *, limit: int = MAX_VALUE) -> str:
    """Remove escape sequences and control characters, collapse whitespace, cut to `limit`."""
    text = _ANSI.sub("", str(value))
    text = "".join(" " if unicodedata.category(ch) in {"Cc", "Cf", "Zl", "Zp"} else ch for ch in text)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"
