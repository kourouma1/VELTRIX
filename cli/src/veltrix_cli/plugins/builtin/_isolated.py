"""Running a file parser in a separate process, with limits.

Image and document parsers read untrusted bytes. They run in a fresh process (spawned, not
forked: it shares no open file, connection or secret of the CLI), with:

- a memory limit (address space), so a decompression bomb fails instead of exhausting the host;
- a CPU-time limit, and a wall-clock timeout after which the process is killed;
- no right to write files (maximum file size 0), and few file descriptors.

This is process isolation, not a sandbox: the parser still runs as the analyst's user and the
operating system does not block its network access. Where `resource` is missing (Windows), only
the separate process and the timeout apply.
"""

import multiprocessing
from collections.abc import Callable
from multiprocessing.context import TimeoutError as PoolTimeout
from typing import Any

from veltrix_cli.errors import AnalysisError

MEMORY_BYTES = 1_024 * 1_024 * 1_024
CPU_SECONDS = 30
TIMEOUT_SECONDS = 45.0


def _limit(memory: int, cpu: int) -> None:
    try:
        import resource  # noqa: PLC0415 - POSIX only
    except ImportError:  # pragma: no cover - Windows
        return
    for limit, value in (
        (resource.RLIMIT_AS, memory),
        (resource.RLIMIT_CPU, cpu),
        (resource.RLIMIT_FSIZE, 0),
        (resource.RLIMIT_NOFILE, 64),
    ):
        try:
            _soft, hard = resource.getrlimit(limit)
            bounded = value if hard == resource.RLIM_INFINITY else min(value, hard)
            resource.setrlimit(limit, (bounded, bounded))
        except (ValueError, OSError):  # pragma: no cover - a platform can refuse one limit
            continue


def _call(function: Callable[..., Any], args: tuple[Any, ...]) -> tuple[str, Any]:
    """Runs in the child. Only plain values cross back: a parser's own exception may not be picklable."""
    try:
        return "ok", function(*args)
    except MemoryError:
        return "memory", None
    except AnalysisError as exc:
        return "analysis", (exc.template, {k: str(v) for k, v in exc.values.items()})
    except Exception as exc:  # the parser failed on untrusted bytes: only its kind is reported
        return "error", exc.__class__.__name__


def run_isolated(
    function: Callable[..., Any],
    *args: Any,
    memory: int = MEMORY_BYTES,
    cpu: int = CPU_SECONDS,
    timeout: float = TIMEOUT_SECONDS,
) -> Any:
    """`function(*args)` in a limited child process. `function` must be importable (module level)."""
    context = multiprocessing.get_context("spawn")
    pool = context.Pool(1, initializer=_limit, initargs=(memory, cpu), maxtasksperchild=1)
    try:
        status, value = pool.apply_async(_call, (function, args)).get(timeout)
    except PoolTimeout:
        raise AnalysisError("the analysis took longer than {seconds} s and was stopped", seconds=int(timeout)) from None
    except Exception as exc:  # the child could not even start or answer
        raise AnalysisError("the file could not be analysed ({kind})", kind=exc.__class__.__name__) from None
    finally:
        pool.terminate()
        pool.join()
    if status == "memory":
        raise AnalysisError("the analysis needed more memory than allowed and was stopped")
    if status == "analysis":
        template, values = value
        raise AnalysisError(template, **values)
    if status == "error":
        raise AnalysisError("the file could not be analysed ({kind})", kind=value)
    return value
