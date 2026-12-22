import stat
from pathlib import Path

from conftest import SCOPE, Run
from veltrix_cli.exit_codes import ExitCode


def test_lifecycle_and_audit(run: Run, run_json, isolated: Path) -> None:  # type: ignore[no-untyped-def]
    code, created = run_json("investigation", "create", *SCOPE)
    assert code == 0
    assert created["ref"] == "INV-0001"
    assert created["status"] == "active"
    assert created["methods"] == ["passive"]
    assert created["targets"] == ["domain:example.org", "cidr:203.0.113.0/24"]
    assert stat.S_IMODE((isolated / "data" / "veltrix.db").stat().st_mode) == 0o600

    code, second = run_json("investigation", "create", *SCOPE)
    assert second["ref"] == "INV-0002"

    code, items = run_json("investigation", "list")
    assert [i["ref"] for i in items] == ["INV-0001", "INV-0002"]
    assert run_json("investigation", "show", "1")[1]["name"] == "Audit example"

    assert run("investigation", "close", "INV-0001").exit_code == 0
    assert run("investigation", "close", "INV-0001").exit_code == ExitCode.VALIDATION
    assert [i["ref"] for i in run_json("investigation", "list", "--status", "closed")[1]] == ["INV-0001"]
    assert run("investigation", "list", "--status", "nope").exit_code == ExitCode.VALIDATION

    assert run("investigation", "delete", "2").exit_code == ExitCode.VALIDATION  # no terminal, no --yes
    assert run("investigation", "delete", "2", "--yes").exit_code == 0
    assert run("investigation", "show", "2").exit_code == ExitCode.NOT_FOUND

    code, events = run_json("audit", "list")
    assert [e["action"] for e in events] == [
        "investigation.delete",
        "investigation.close",
        "investigation.create",
        "investigation.create",
    ]
    # The audit keeps the count and kinds of targets, never their values.
    assert events[-1]["details"] == {"targets": 2, "kinds": ["cidr", "domain"], "methods": ["passive"]}
    assert "example.org" not in str(events)
    assert len(run_json("audit", "list", "--ref", "inv-0001")[1]) == 2
    assert len(run_json("audit", "list", "--action", "investigation.delete")[1]) == 1


def test_scope_is_validated(run: Run) -> None:
    base = ["investigation", "create", "-n", "Test", "-p", "Engagement ENG-1, authorized"]
    assert run(*base, "-t", "10.1.2.3").exit_code == ExitCode.VALIDATION
    assert run(*base, "-t", "printer.local").exit_code == ExitCode.VALIDATION
    assert run(*base).exit_code == ExitCode.VALIDATION  # no target
    assert run(*base, "-t", "example.org", "-e", "2001-01-01").exit_code == ExitCode.VALIDATION
    assert run(*base, "-t", "example.org", "-e", "999d").exit_code == ExitCode.VALIDATION
    assert (
        run("investigation", "create", "-n", "Test", "-t", "example.org").exit_code == ExitCode.VALIDATION
    )  # no purpose, no terminal
    assert run("investigation", "show", "abc").exit_code == ExitCode.VALIDATION


def test_json_errors_go_to_stderr(run: Run) -> None:
    result = run("--json", "investigation", "show", "7")
    assert result.exit_code == ExitCode.NOT_FOUND
    assert result.stdout == ""
    assert '"error": "investigation INV-0007 does not exist"' in result.stderr


def test_empty_states(run: Run) -> None:
    assert "No investigation yet" in run("investigation", "list").stderr
    assert "The audit trail is empty" in run("audit", "list").stderr
