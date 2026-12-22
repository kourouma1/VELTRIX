import pytest

from conftest import Run
from fakes import BrokenPlugin, EchoPlugin, GarbagePlugin, entry_points
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.plugins import registry

SCOPE = [
    "investigation",
    "create",
    "-n",
    "Collect test",
    "-p",
    "Engagement ENG-1, written authorization",
    "-t",
    "example.org",
    "-t",
    "*.example.net",
    "-t",
    "203.0.113.0/24",
    "-t",
    "198.51.100.7",
]


@pytest.fixture
def plugins(monkeypatch: pytest.MonkeyPatch) -> None:
    points = entry_points(EchoPlugin, BrokenPlugin, GarbagePlugin)
    monkeypatch.setattr(registry, "entry_points", lambda group: points)


def test_collect_stores_and_deduplicates(run: Run, run_json, plugins: None, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    assert run(*SCOPE).exit_code == 0
    code, report = run_json("collect", "1", "--plugin", "echo")
    assert code == 0
    assert report["runs"] == [report["runs"][0]] and report["runs"][0]["target"] == "domain:example.org"
    assert report["observations"] == 2 and report["new"] == 2
    _code, again = run_json("collect", "1", "--plugin", "echo")
    assert again["new"] == 0  # seen again: last_seen moves, no duplicate

    _code, items = run_json("observations", "list", "1")
    assert len(items) == 2
    assert all(i["kind"] == "observed_fact" and i["plugin"] == "echo" for i in items)
    values = {i["value"] for i in items}
    assert "red [bold]markup[/bold]" in values  # escape sequences removed, markup kept as text
    monkeypatch.setenv("COLUMNS", "200")  # wide enough not to wrap the value
    table = run("observations", "list", "1")
    assert "[bold]" in table.stdout and "[/bold]" in table.stdout  # printed literally, not interpreted


def test_collect_records_failures(run: Run, run_json, plugins: None) -> None:  # type: ignore[no-untyped-def]
    assert run(*SCOPE).exit_code == 0
    result = run("--json", "collect", "1")
    assert result.exit_code == ExitCode.COLLECTION_FAILED
    _code, runs = run_json("runs", "list", "1")
    failed = [r for r in runs if r["status"] == "failed"]
    assert {r["plugin"] for r in failed} == {"broken"}
    assert failed[0]["error"] == "plugin error (RuntimeError)"
    # The wildcard and the CIDR of the scope are not collected; the concrete IP is.
    assert {r["target"] for r in runs} == {"domain:example.org", "ip:198.51.100.7"}
    events = run_json("audit", "list", "--action", "collection.run")[1]
    assert events[0]["result"] == "partial"
    assert "example.org" not in str(events) and "198.51.100.7" not in str(events)


def test_untrusted_output_is_filtered(run: Run, run_json, plugins: None) -> None:  # type: ignore[no-untyped-def]
    assert run(*SCOPE).exit_code == 0
    _code, report = run_json("collect", "1", "--plugin", "garbage")
    assert _code == 0 and report["observations"] == 1
    [item] = run_json("observations", "list", "1")[1]
    assert item["value"] == "kept"
    assert item["source_url"] is None  # http:// dropped
    assert item["confidence"] is None  # out of range dropped


def test_scope_is_enforced(run: Run, run_json, plugins: None) -> None:  # type: ignore[no-untyped-def]
    assert run(*SCOPE).exit_code == 0
    assert run("collect", "1", "-t", "example.com").exit_code == ExitCode.VALIDATION
    assert run("collect", "1", "-t", "*.example.net").exit_code == ExitCode.VALIDATION
    assert run("collect", "1", "-t", "203.0.113.0/24").exit_code == ExitCode.VALIDATION
    assert run("collect", "1", "-m", "threat").exit_code == ExitCode.VALIDATION
    assert run("collect", "1", "-p", "nope").exit_code == ExitCode.VALIDATION
    refused = run_json("audit", "list", "--action", "collection.refused")[1]
    assert refused[0]["details"] == {"reason": "not_collectable"}
    assert "example.com" not in str(refused)
    assert run("investigation", "close", "1").exit_code == 0
    assert run("collect", "1").exit_code == ExitCode.VALIDATION
    assert run_json("audit", "list", "--action", "collection.refused")[1][0]["details"] == {"reason": "inactive"}


def test_wildcard_scope_allows_subdomain(run: Run, run_json, plugins: None) -> None:  # type: ignore[no-untyped-def]
    assert run(*SCOPE).exit_code == 0
    _code, report = run_json("collect", "1", "-t", "www.example.net", "-p", "echo")
    assert _code == 0 and report["runs"][0]["target"] == "domain:www.example.net"


def test_selected_investigation_from_environment(run: Run, run_json, plugins: None, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    assert run(*SCOPE).exit_code == 0
    assert run("collect", "-p", "echo").exit_code == ExitCode.VALIDATION  # nothing selected
    monkeypatch.setenv("VELTRIX_INVESTIGATION", "INV-0001")
    assert run("collect", "-p", "echo").exit_code == 0
    assert len(run_json("observations", "list")[1]) == 2


def test_delete_removes_observations(run: Run, run_json, plugins: None) -> None:  # type: ignore[no-untyped-def]
    assert run(*SCOPE).exit_code == 0
    assert run("collect", "1", "-p", "echo").exit_code == 0
    assert run("investigation", "delete", "1", "--yes").exit_code == 0
    assert run(*SCOPE).exit_code == 0
    _code, items = run_json("investigation", "list")
    assert [i["ref"] for i in items] == ["INV-0002"]  # a deleted reference is never reused
    assert run_json("observations", "list", "2")[1] == []
    assert run("observations", "list", "1").exit_code == ExitCode.NOT_FOUND
