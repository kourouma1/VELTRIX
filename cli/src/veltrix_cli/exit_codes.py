"""Unix exit codes of the CLI. They are part of its public interface: scripts rely on them."""

from enum import IntEnum


class ExitCode(IntEnum):
    OK = 0
    ERROR = 1  # unexpected failure
    USAGE = 2  # wrong command line (also used by Typer/Click)
    CONFIG = 3  # invalid or unreadable configuration
    NOT_FOUND = 4  # the requested object does not exist
    VALIDATION = 5  # input refused: invalid target, scope, value
    STORAGE = 6  # database unavailable or not migrated
    CHECK_FAILED = 7  # `doctor` or `plugins check` found at least one failing check
    COLLECTION_FAILED = 8  # `collect` ran, but at least one plugin run failed
    INTERRUPTED = 130  # Ctrl+C
