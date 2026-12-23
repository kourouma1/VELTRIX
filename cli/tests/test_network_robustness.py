"""Retries, time budgets and parallel collection (0.19). Synthetic hosts and plugins only."""

import threading
import time
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from importlib.metadata import EntryPoint
from typing import ClassVar

import httpx
import pytest

from conftest import Run
from fakes import NOW, EchoPlugin, context
from veltrix_cli.domain.targets import Target
from veltrix_cli.errors import NetworkError
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.net import SafeHttpClient
from veltrix_cli.plugins import registry
from veltrix_cli.plugins.base import Observation, PluginContext
from veltrix_cli.services.guard import Budget, bounded

PUBLIC = {"api.example": ["93.184.215.14"]}


def client(handler, waits: list[float], **kwargs) -> SafeHttpClient:  # type: ignore[no-untyped-def]
    return SafeHttpClient(
        timeout=5,
        user_agent="test",
        min_interval=0,
        resolve=lambda host: PUBLIC[host],
        transport=httpx.MockTransport(handler),
        sleep=waits.append,
        **kwargs,
    )


def answers(*responses: httpx.Response):  # type: ignore[no-untyped-def]
    """A handler giving these answers in turn, and counting the requests."""
    queue = list(responses)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return queue.pop(0)

    handler.calls = calls  # type: ignore[attr-defined]
    return handler


# -- retries ---------------------------------------------------------------------------------


def test_unavailable_is_asked_again_with_backoff() -> None:
    handler = answers(httpx.Response(503), httpx.Response(502), httpx.Response(200, json={"ok": True}))
    waits: list[float] = []
    assert client(handler, waits).get_json("https://api.example/x").data == {"ok": True}
    assert len(handler.calls) == 3 and waits == [1.0, 2.0]


def test_retry_after_is_followed() -> None:
    handler = answers(httpx.Response(429, headers={"retry-after": "3"}), httpx.Response(200, json={}))
    waits: list[float] = []
    assert client(handler, waits).get_json("https://api.example/x").status == 200
    assert waits == [3.0]


def test_retry_after_as_a_date() -> None:
    moment = format_datetime(datetime.now(UTC) + timedelta(seconds=5), usegmt=True)
    handler = answers(httpx.Response(503, headers={"retry-after": moment}), httpx.Response(200, json={}))
    waits: list[float] = []
    client(handler, waits).get_json("https://api.example/x")
    assert len(waits) == 1 and 0 <= waits[0] <= 5


def test_a_long_retry_after_is_not_waited_for() -> None:
    handler = answers(httpx.Response(429, headers={"retry-after": "3600"}))
    waits: list[float] = []
    assert client(handler, waits).get_json("https://api.example/x").status == 429
    assert waits == [] and len(handler.calls) == 1


def test_the_last_answer_is_kept_when_retries_run_out() -> None:
    handler = answers(httpx.Response(503), httpx.Response(503), httpx.Response(503))
    waits: list[float] = []
    assert client(handler, waits).get_json("https://api.example/x").status == 503
    assert len(handler.calls) == 3


def test_no_retry_when_disabled_or_not_transient() -> None:
    handler = answers(httpx.Response(503))
    assert client(handler, [], retries=0).get_json("https://api.example/x").status == 503
    assert len(handler.calls) == 1
    handler = answers(httpx.Response(404))
    assert client(handler, []).get_json("https://api.example/x").status == 404
    assert len(handler.calls) == 1


def test_dropped_connection_is_retried_then_reported() -> None:
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        raise httpx.ConnectError("refused", request=request)

    waits: list[float] = []
    with pytest.raises(NetworkError, match="ConnectError"):
        client(handler, waits).get_json("https://api.example/x")
    assert len(calls) == 3 and waits == [1.0, 2.0]


def test_a_timeout_is_not_retried() -> None:
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        raise httpx.ReadTimeout("slow", request=request)

    with pytest.raises(NetworkError, match="in time"):
        client(handler, []).get_json("https://api.example/x")
    assert len(calls) == 1


def test_post_is_never_sent_twice() -> None:
    handler = answers(httpx.Response(503))
    assert (
        client(handler, []).post("https://api.example/x", b"q=1", content_type="text/plain", accept="*/*").status == 503
    )
    assert len(handler.calls) == 1


# -- time budget -----------------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class CountingHttp:
    def __init__(self) -> None:
        self.calls = 0

    def get_json(self, url: str) -> str:
        self.calls += 1
        return url


def test_budget_stops_the_next_call() -> None:
    clock, http = Clock(), CountingHttp()
    guarded = bounded(context(http=http), Budget(10, clock=clock))  # type: ignore[arg-type]
    assert guarded.require_http().get_json("https://api.example/1") == "https://api.example/1"
    clock.now = 10.5
    with pytest.raises(NetworkError, match="budget of 10 s"):
        guarded.require_http().get_json("https://api.example/2")
    assert http.calls == 1


def test_a_stop_ends_the_plugin_at_its_next_call() -> None:
    stop, http = threading.Event(), CountingHttp()
    guarded = bounded(context(http=http), Budget(300, stop))  # type: ignore[arg-type]
    stop.set()
    with pytest.raises(NetworkError, match="interrupted"):
        guarded.require_http().get_json("https://api.example/1")
    assert http.calls == 0


def test_budget_is_bounded() -> None:
    assert Budget(0).seconds == 1.0 and Budget(10**9).seconds == 1800


# -- parallel collection ---------------------------------------------------------------------

SCOPE = [
    "investigation",
    "create",
    "-n",
    "Parallel test",
    "-p",
    "Engagement ENG-1, written authorization",
    *("-t", "example.org", "-t", "www.example.org", "-t", "mail.example.org", "-t", "api.example.org"),
]


class Tracker:
    """Counts the runs going on at once, per plugin and in all."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.running: dict[str, int] = {}
        self.most: dict[str, int] = {}
        self.overall = 0
        self.most_overall = 0
        self.met = threading.Barrier(2, timeout=5)  # the first runs of the two plugins meet here

    def run(self, name: str, first: bool) -> None:
        with self.lock:
            self.running[name] = self.running.get(name, 0) + 1
            self.overall += 1
            self.most[name] = max(self.most.get(name, 0), self.running[name])
            self.most_overall = max(self.most_overall, self.overall)
        if first:
            self.met.wait()  # fails after 5 s unless the other plugin runs at the same time
        time.sleep(0.02)
        with self.lock:
            self.running[name] -= 1
            self.overall -= 1


TRACKER = Tracker()


class SlowA(EchoPlugin):
    name: ClassVar[str] = "slow-a"
    seen: ClassVar[set[str]] = set()

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        first = not self.seen
        self.seen.add(target.value)
        TRACKER.run(self.name, first)
        return [Observation("test.kind", f"{self.name}:{target.value}", "synthetic", None, NOW)]


class SlowB(SlowA):
    name: ClassVar[str] = "slow-b"
    seen: ClassVar[set[str]] = set()


class Interrupting(EchoPlugin):
    """Succeeds on example.org, then the analyst presses Ctrl+C."""

    name: ClassVar[str] = "interrupting"

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        if target.value != "example.org":
            raise KeyboardInterrupt
        return [Observation("test.kind", "kept", "synthetic", None, NOW)]


@pytest.fixture
def slow(monkeypatch: pytest.MonkeyPatch) -> Tracker:
    monkeypatch.setattr(TRACKER, "__dict__", Tracker().__dict__)  # a fresh count for each test
    SlowA.seen, SlowB.seen = set(), set()
    points = [EntryPoint(c.name, f"{__name__}:{c.__name__}", registry.GROUP) for c in (SlowA, SlowB, Interrupting)]
    monkeypatch.setattr(registry, "entry_points", lambda group: points)
    return TRACKER


def test_parallel_runs_never_overlap_one_plugin(run: Run, run_json, slow: Tracker) -> None:  # type: ignore[no-untyped-def]
    assert run(*SCOPE).exit_code == 0
    code, report = run_json("collect", "1", "-p", "slow-a", "-p", "slow-b", "-j", "4")
    assert code == 0, report
    assert slow.most == {"slow-a": 1, "slow-b": 1}  # one plugin, one run at a time
    assert slow.most_overall == 2  # but the two plugins ran side by side (the barrier proves it)
    planned = [(r["plugin"], r["target"]) for r in report["runs"]]
    targets = ["example.org", "www.example.org", "mail.example.org", "api.example.org"]
    assert planned == [(p, f"domain:{t}") for t in targets for p in ("slow-a", "slow-b")]  # the plan's order


def test_parallel_and_sequential_store_the_same(run: Run, run_json, slow: Tracker) -> None:  # type: ignore[no-untyped-def]
    assert run(*SCOPE).exit_code == 0
    assert run(*SCOPE).exit_code == 0
    slow.met = threading.Barrier(1)  # sequential: no meeting
    assert run_json("collect", "1", "-p", "slow-a", "-p", "slow-b", "-j", "1")[0] == 0
    SlowA.seen, SlowB.seen = set(), set()
    slow.met = threading.Barrier(2, timeout=5)
    assert run_json("collect", "2", "-p", "slow-a", "-p", "slow-b", "-j", "4")[0] == 0
    one = sorted(i["value"] for i in run_json("observations", "list", "1")[1])
    two = sorted(i["value"] for i in run_json("observations", "list", "2")[1])
    assert one == two and len(one) == 8


def test_skip_recent_leaves_out_what_succeeded(run: Run, run_json, slow: Tracker) -> None:  # type: ignore[no-untyped-def]
    assert run(*SCOPE).exit_code == 0
    slow.met = threading.Barrier(1)
    assert run_json("collect", "1", "-p", "slow-a", "-t", "example.org")[0] == 0
    result = run("collect", "1", "-p", "slow-a", "-j", "1", "--skip-recent", "1h")
    assert result.exit_code == 0
    assert "1" in result.stdout  # one run skipped
    runs = run_json("runs", "list", "1")[1]
    assert sorted(r["target"] for r in runs).count("domain:example.org") == 1  # not collected twice
    assert len(runs) == 4


@pytest.mark.parametrize("jobs", ["1", "4"])
def test_interruption_keeps_the_finished_runs(run: Run, run_json, slow: Tracker, jobs: str) -> None:  # type: ignore[no-untyped-def]
    assert run(*SCOPE).exit_code == 0
    result = run("collect", "1", "-p", "interrupting", "-j", jobs)
    assert result.exit_code == ExitCode.INTERRUPTED
    assert "--skip-recent" in result.stdout + result.stderr
    runs = run_json("runs", "list", "1")[1]
    assert [(r["target"], r["status"]) for r in runs] == [("domain:example.org", "success")]
    [event] = run_json("audit", "list", "--action", "collection.run")[1]
    assert event["result"] == "interrupted"
    assert event["details"]["planned"] == 4
    assert "example.org" not in str(event)


def test_jobs_is_bounded(run: Run, slow: Tracker) -> None:
    assert run(*SCOPE).exit_code == 0
    assert run("collect", "1", "-j", "0").exit_code != 0
    assert run("collect", "1", "-j", "17").exit_code != 0
