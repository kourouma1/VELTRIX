"""Functions run in the isolated process by the tests: they must be importable by module name."""

import time
from pathlib import Path


def double(value: int) -> int:
    return value * 2


def sleep(seconds: float) -> None:
    time.sleep(seconds)


def allocate(megabytes: int) -> int:
    block = bytearray(megabytes * 1024 * 1024)
    return len(block)


def write(path: str) -> int:
    return Path(path).write_text("written from the parser process")
