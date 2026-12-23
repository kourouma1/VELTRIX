"""Changes of an authorized scope over time: reasons, rules, history, audit and reports. Synthetic data only."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic import command
from sqlalchemy import text

from conftest import SCOPE, Run
from veltrix_cli import i18n
from veltrix_cli.domain.targets import parse_target
from veltrix_cli.errors import ValidationError
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.services import investigations, scope_changes
from veltrix_cli.storage.database import Database, _alembic_config

REASON = ["-r", "Amendment 1 of mandate ENG-1"]


def _db(isolated: Path) -> Database:
    return Database(f"sqlite:///{isolated / 'data' / 'veltrix.db'}")


@pytest.fixture
def created(run: Run) -> str:
    assert run("investigation", "create", *SCOPE).exit_code == 0
    return "INV-0001"


def test_every_change_is_kept_in_order(run: Run, run_json, created: str) -> None:  # type: ignore[no-untyped-def]
    code, added = run_json("investigation", "scope", "add", "1", "-t", "www.example.org", "-t", "example.org", *REASON)
    assert code == 0
    assert added["change"]["targets"] == ["domain:www.example.org"]  # example.org was already there
    assert added["investigation"]["targets"][-1] == "domain:www.example.org"

    assert run("investigation", "scope", "remove", "1", "-t", "203.0.113.0/24", *REASON).exit_code == 0
    assert run("investigation", "scope", "allow-direct", "1", *REASON).exit_code == 0
    assert run_json("investigation", "show", "1")[1]["methods"] == ["direct", "passive"]
    assert run("investigation", "scope", "passive-only", "1", *REASON).exit_code == 0
    code, extended = run_json("investigation", "extend", "1", "-e", "90d", *REASON)
    assert code == 0
    assert extended["change"]["previous_expires_at"] < extended["change"]["expires_at"]

    code, history = run_json("investigation", "scope", "history", "1")
    assert [c["kind"] for c in history] == [
        "created",
        "targets_added",
        "targets_removed",
        "direct_allowed",
        "direct_withdrawn",
        "expiry_extended",
    ]
    assert [c["number"] for c in history] == [1, 2, 3, 4, 5, 6]
    assert history[0]["targets"] == ["domain:example.org", "cidr:203.0.113.0/24"]
    assert history[0]["reason"] is None
    assert history[2]["targets"] == ["cidr:203.0.113.0/24"]
    assert {c["reason"] for c in history[1:]} == {"Amendment 1 of mandate ENG-1"}

    shown = run_json("investigation", "show", "1")[1]
    assert shown["targets"] == ["domain:example.org", "domain:www.example.org"]
    assert shown["methods"] == ["passive"]
    assert len(shown["scope_history"]) == 6


def test_the_audit_keeps_counts_never_targets_or_reasons(run: Run, run_json, created: str) -> None:  # type: ignore[no-untyped-def]
    run("investigation", "scope", "add", "1", "-t", "secret-name.example.org", "-r", "Confidential amendment XYZ")
    run("investigation", "extend", "1", "-e", "60d", *REASON)
    events = run_json("audit", "list")[1]
    assert [e["action"] for e in events][:2] == ["investigation.extend", "investigation.scope.add"]
    assert events[1]["details"] == {"targets": 1, "kinds": ["domain"]}
    assert "secret-name" not in str(events)
    assert "Confidential" not in str(events)


@pytest.mark.parametrize(
    "args",
    [
        ["scope", "add", "1", "-t", "www.example.org", "-r", "short"],  # reason too short
        ["scope", "add", "1", "-t", "www.example.org"],  # no reason, no terminal
        ["scope", "add", "1", *REASON],  # no target
        ["scope", "add", "1", "-t", "example.org", *REASON],  # already there
        ["scope", "add", "1", "-t", "10.1.2.3", *REASON],  # not a public target
        ["scope", "remove", "1", "-t", "www.example.org", *REASON],  # not in the scope
        ["scope", "remove", "1", "-t", "example.org", "-t", "203.0.113.0/24", *REASON],  # nothing would remain
        ["scope", "passive-only", "1", *REASON],  # already passive
        ["extend", "1", "-e", "1d", *REASON],  # earlier than the current end (30 days)
        ["extend", "1", "-e", "999d", *REASON],  # more than a year
        ["extend", "1", "-e", "40d", "-r", "x" * 1001],  # reason too long
    ],
)
def test_invalid_changes_are_refused(run: Run, run_json, created: str, args: list[str]) -> None:  # type: ignore[no-untyped-def]
    assert run("investigation", *args).exit_code == ExitCode.VALIDATION
    assert len(run_json("investigation", "scope", "history", "1")[1]) == 1  # nothing recorded


def test_direct_contact_cannot_be_allowed_twice(run: Run, created: str) -> None:
    assert run("investigation", "scope", "allow-direct", "1", *REASON).exit_code == 0
    assert run("investigation", "scope", "allow-direct", "1", *REASON).exit_code == ExitCode.VALIDATION


def test_a_closed_scope_never_changes(run: Run, created: str) -> None:
    assert run("investigation", "close", "1").exit_code == 0
    for args in (
        ["scope", "add", "1", "-t", "www.example.org", *REASON],
        ["scope", "allow-direct", "1", *REASON],
        ["extend", "1", "-e", "60d", *REASON],
    ):
        assert run("investigation", *args).exit_code == ExitCode.VALIDATION


def test_an_expired_scope_can_only_be_extended(isolated: Path, created: str) -> None:
    later = datetime.now(UTC) + timedelta(days=40)  # after the 30-day end of SCOPE
    database = _db(isolated)
    with database.session() as session:
        with pytest.raises(ValidationError, match="has expired"):
            investigations.add_targets(session, created, [parse_target("www.example.org")], REASON[1], now=later)
        item, change = investigations.extend(session, created, later + timedelta(days=30), REASON[1], now=later)
    assert item.status == "active"
    assert change.previous_expires_at is not None
    database.close()


def test_a_removed_target_is_no_longer_authorized(isolated: Path, run: Run, created: str) -> None:
    assert run("investigation", "scope", "remove", "1", "-t", "203.0.113.0/24", *REASON).exit_code == 0
    database = _db(isolated)
    with database.session() as session:
        scope = investigations.scope_of(investigations.get_row(session, created))
    assert not scope.allows(parse_target("203.0.113.7"))
    assert scope.allows(parse_target("example.org"))
    database.close()


def test_reports_show_the_history_escaped(run: Run, created: str) -> None:
    reason = ["-r", "<script>alert(1)</script> amendment"]
    assert run("investigation", "scope", "add", "1", "-t", "www.example.org", *reason).exit_code == 0
    data = json.loads(run("report", "1", "--format", "json").stdout)
    assert [c["kind"] for c in data["scope_history"]] == ["created", "targets_added"]
    assert data["summary"]["scope_changes"] == 1
    markdown = run("report", "1", "--format", "md").stdout
    assert "## Scope history" in markdown
    assert "\\<script\\>" in markdown
    html = run("report", "1").stdout
    assert "Scope history" in html
    assert "<script>alert" not in html
    assert "&lt;script&gt;" in html


def test_french_messages(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(i18n, "language", lambda: "fr")
    with pytest.raises(ValidationError) as caught:
        scope_changes.check_reason("court")
    assert caught.value.localized()[0] == "le motif doit expliquer le changement (10 caractères au moins)"
    assert scope_changes.check_reason("  Avenant   2 du mandat  ") == "Avenant 2 du mandat"


def test_the_migration_gives_old_investigations_their_creation(isolated: Path) -> None:
    database = _db(isolated)
    config = _alembic_config(database.url)
    command.upgrade(config, "0005")
    with database.engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO investigations (id, number, name, purpose, owner, status, methods, created_at, "
                "updated_at, expires_at) VALUES ('a', 7, 'Old', 'Mission ENG-0', 'owner', 'active', "
                "'[\"passive\"]', '2026-11-01 10:00:00', '2026-11-01 10:00:00', '2027-01-01 10:00:00')"
            )
        )
        connection.execute(
            text(
                "INSERT INTO scope_targets (id, investigation_id, position, type, value) "
                "VALUES ('t', 'a', 0, 'domain', 'example.org')"
            )
        )
        connection.execute(
            text(
                "INSERT INTO audit_events (id, occurred_at, actor, action, object_ref, result, details) VALUES "
                "('e', '2026-11-01 10:00:00', 'alice', 'investigation.create', 'INV-0007', 'success', '{}')"
            )
        )
    database.upgrade()
    with database.session() as session:
        history = investigations.history(session, "7")
    assert len(history) == 1
    assert history[0].kind == "created"
    assert history[0].actor == "alice"
    assert history[0].targets == ("domain:example.org",)
    assert history[0].expires_at == datetime(2027, 1, 1, 10, tzinfo=UTC)
    database.close()
