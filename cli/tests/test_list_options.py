import csv
import io
from datetime import UTC, datetime, timedelta

import pytest

from conftest import Run
from fakes import GraphPlugin, entry_points
from veltrix_cli.domain.scope import parse_since
from veltrix_cli.errors import ValidationError
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.output import csv_cell
from veltrix_cli.plugins import registry

SCOPE = ["investigation", "create", "-n", "Filters test", "-p", "Engagement ENG-4, written authorization"]
SCOPE += ["--owner", "alice", "-t", "example.org", "-t", "example.net", "-t", "198.51.100.7"]


@pytest.fixture
def collected(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    points = entry_points(GraphPlugin)
    monkeypatch.setattr(registry, "entry_points", lambda group: points)
    assert run(*SCOPE).exit_code == 0
    assert run("--json", "collect", "1").exit_code == 0


def test_parse_since() -> None:
    now = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
    assert parse_since("2h", now) == now - timedelta(hours=2)
    assert parse_since("2w", now) == now - timedelta(weeks=2)
    assert parse_since("2026-12-01", now) == datetime(2026, 12, 1, tzinfo=UTC)
    assert parse_since("2026-12-01T08:30:00", now) == datetime(2026, 12, 1, 8, 30, tzinfo=UTC)
    with pytest.raises(ValidationError):
        parse_since("yesterday", now)


def test_observation_filters(run_json, collected: None) -> None:  # type: ignore[no-untyped-def]
    def values(*args: str) -> list[tuple[str, str]]:
        code, items = run_json("observations", "list", "1", *args)
        assert code == 0
        return [(i["entity"], i["type"]) for i in items]

    assert len(values()) == 12
    assert len(values("--plugin", "graphy")) == 12 and values("--plugin", "other") == []
    assert len(values("--source", "SYNTHETIC")) == 12 and values("--source", "rdap") == []
    assert len(values("--min-confidence", "0.9")) == 12 and values("--min-confidence", "0.95") == []
    assert len(values("--since", "2020-01-01")) == 12 and values("--since", "2999-01-01") == []
    assert values("--search", "TEST-NET") == [("ip:198.51.100.7", "rdap.network_name")]
    assert values("-q", "100%") == []  # LIKE wildcards are matched literally
    by_type = values("--sort", "type")
    assert [t for _e, t in by_type] == sorted(t for _e, t in by_type)
    assert values("--sort", "entity")[0][0] == "ip:198.51.100.7"  # by value: 198… before example…


def test_option_values_are_checked(run: Run, collected: None) -> None:
    assert run("observations", "list", "1", "--min-confidence", "2").exit_code == ExitCode.USAGE
    assert run("observations", "list", "1", "--sort", "random").exit_code == ExitCode.USAGE
    assert run("observations", "list", "1", "--since", "yesterday").exit_code == ExitCode.VALIDATION
    assert run("runs", "list", "1", "--status", "maybe").exit_code == ExitCode.USAGE


def test_run_entity_and_relation_filters(run_json, collected: None) -> None:  # type: ignore[no-untyped-def]
    assert len(run_json("runs", "list", "1", "--status", "success")[1]) == 3
    assert run_json("runs", "list", "1", "--status", "failed")[1] == []
    assert run_json("runs", "list", "1", "-p", "nothing")[1] == []

    targets = run_json("entities", "list", "1", "--origin", "target")[1]
    assert {e["value"] for e in targets} == {"example.org", "example.net", "198.51.100.7"}
    outside = run_json("entities", "list", "1", "--scope", "out")[1]
    assert outside and all(e["in_scope"] is False for e in outside)
    assert {e["value"] for e in run_json("entities", "list", "1", "-q", "mail")[1]} == {"mail.example.org"}

    relations = run_json("relations", "list", "1", "--relation", "resolves_to")[1]
    assert {r["source"] for r in relations} == {"domain:example.org", "domain:example.net"}
    around = run_json("relations", "list", "1", "--entity", "192.0.2.10")[1]
    assert around and all("ip:192.0.2.10" in (r["source"], r["target"]) for r in around)
    assert run_json("relations", "list", "1", "-e", "ip:192.0.2.10")[1] == around
    assert all(r["kind"] == "observed" for r in run_json("relations", "list", "1", "--min-confidence", "0.5")[1])


def test_investigation_audit_and_plugin_filters(run: Run, run_json, collected: None) -> None:  # type: ignore[no-untyped-def]
    other = ["investigation", "create", "-n", "Second", "-p", "Engagement ENG-5, written", "-t", "example.com"]
    assert run(*other, "--owner", "bob").exit_code == 0
    assert [i["name"] for i in run_json("investigation", "list", "--owner", "ALICE")[1]] == ["Filters test"]
    assert [i["name"] for i in run_json("investigation", "list", "-q", "eng-5")[1]] == ["Second"]
    assert [i["name"] for i in run_json("investigation", "list", "--limit", "1")[1]] == ["Second"]

    family = run_json("audit", "list", "--action", "investigation.")[1]
    assert {e["action"] for e in family} == {"investigation.create"} and len(family) == 2
    assert run_json("audit", "list", "--result", "refused")[1] == []
    assert run_json("audit", "list", "--since", "2999-01-01")[1] == []

    listed = run_json("plugins", "list", "--method", "direct")[1]
    assert listed["plugins"] == []
    assert [p["name"] for p in run_json("plugins", "list", "--state", "enabled")[1]["plugins"]] == ["graphy"]
    assert run_json("plugins", "list", "--needs-key")[1]["plugins"] == []


def test_note_filters(run: Run, run_json, collected: None) -> None:  # type: ignore[no-untyped-def]
    assert run("note", "add", "1", "-m", "Registrar confirmed by phone", "-a", "domain:example.org").exit_code == 0
    assert run("note", "add", "1", "-m", "Second network", "-a", "ip:198.51.100.7").exit_code == 0
    assert [n["text"] for n in run_json("note", "list", "1", "--about", "example.org")[1]] == [
        "Registrar confirmed by phone"
    ]
    assert [n["text"] for n in run_json("note", "list", "1", "-q", "network")[1]] == ["Second network"]
    assert run("hypothesis", "add", "1", "-m", "Same operator", "-a", "domain:example.net").exit_code == 0
    assert len(run_json("hypothesis", "list", "1", "-s", "open", "-a", "example.net")[1]) == 1


def test_csv_output(run: Run, collected: None) -> None:
    result = run("--csv", "observations", "list", "1", "-q", "script")
    assert result.exit_code == 0
    rows = list(csv.reader(io.StringIO(result.stdout)))
    assert rows[0] == ["entity", "type", "value", "source", "method", "confidence", "last_seen_at"]
    assert rows[1][2].startswith("<script>")
    same = run("--output", "csv", "observations", "list", "1", "-q", "script")
    assert same.stdout == result.stdout
    record = list(csv.reader(io.StringIO(run("--csv", "investigation", "show", "1").stdout)))
    assert record[0] == ["key", "value"] and ["owner", "alice"] in record
    assert run("--output", "xml", "investigation", "list").exit_code == ExitCode.USAGE


@pytest.mark.parametrize(
    ("value", "cell"),
    [
        ('=HYPERLINK("https://evil.example")', '\'=HYPERLINK("https://evil.example")'),
        ("+1+1", "'+1+1"),
        ("-2", "'-2"),
        ("@SUM(A1)", "'@SUM(A1)"),
        ("\tcmd", "'\tcmd"),
        ("plain", "plain"),
        (None, ""),
        (True, "true"),
        (["a", "b"], "a; b"),
        ({"b": 1, "a": 2}, '{"a": 2, "b": 1}'),
    ],
)
def test_csv_cells_cannot_become_formulas(value: object, cell: str) -> None:
    assert csv_cell(value) == cell
