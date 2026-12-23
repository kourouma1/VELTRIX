"""People module: public accounts carrying a username, with data minimization. Synthetic data only."""

import json
from importlib.metadata import EntryPoint
from pathlib import Path
from typing import Any

import pytest

from conftest import Run
from fakes import FakeHttp
from veltrix_cli.commands import _plugins_runtime
from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import NetworkError, ValidationError
from veltrix_cli.plugins import registry
from veltrix_cli.plugins.base import PluginContext
from veltrix_cli.plugins.builtin import accounts
from veltrix_cli.plugins.builtin.accounts import PLATFORMS, UsernamePresencePlugin

NAME = "jdoe42"  # synthetic
PRIVATE = {"name": "Jane Doe", "location": "Somewhere", "email": "jane@example.org", "bio": "private words"}


def api(platform: str, name: str = NAME) -> str:
    return next(p for p in PLATFORMS if p.id == platform).api.format(name=name)


def answers(name: str = NAME) -> dict[str, tuple[int, Any]]:
    """GitHub, Docker Hub and Mastodon have an account; every other platform has none."""
    return {
        api("github", name): (
            200,
            {
                "login": name,
                "html_url": f"https://github.com/{name}",
                "created_at": "2020-01-02T03:04:05Z",
                "type": "User",
            }
            | PRIVATE,
        ),
        api("gitlab", name): (200, []),
        api("hackernews", name): (200, None),
        api("keybase", name): (200, {"status": {"code": 0}, "them": [None]}),
        api("dockerhub", name): (
            200,
            {
                "username": name,
                "date_joined": "2021-05-06T00:00:00Z",
                "type": "User",
                "full_name": "Jane Doe",
                "gravatar_email": "jane@example.org",
            },
        ),
        api("codeberg", name): (404, {"message": "user redirect does not exist"}),
        api("mastodon.social", name): (
            200,
            {
                "username": name,
                "url": f"https://mastodon.social/@{name}",
                "created_at": "2022-11-01T00:00:00.000Z",
                "noindex": True,
                "note": "private words",
            },
        ),
        api("bluesky", name): (400, {"error": "InvalidRequest", "message": "Profile not found"}),
        api("lichess", name): (404, {"error": "Not found"}),
        api("chess.com", name): (404, {"code": 0, "message": "not found"}),
    }


def context(http: FakeHttp) -> PluginContext:
    return PluginContext(config={}, secrets={}, timeout_seconds=5, user_agent="t", http=http)


def run(name: str = NAME, http: FakeHttp | None = None) -> list:  # type: ignore[type-arg]
    return UsernamePresencePlugin().execute(Target(TargetType.USERNAME, name), context(http or FakeHttp(answers(name))))


def test_found_and_absent_accounts_with_only_minimal_data() -> None:
    observations = run()
    found = {o.extra["platform"]: o for o in observations if o.type == "account.found"}
    absent = {o.extra["platform"] for o in observations if o.type == "account.not_found"}
    assert set(found) == {"github", "dockerhub", "mastodon.social"}
    assert absent == {"gitlab", "hackernews", "keybase", "codeberg", "bluesky", "lichess", "chess.com"}
    github = found["github"]
    assert github.value == f"https://github.com/{NAME}" and github.extra["created_at"] == "2020-01-02T03:04:05Z"
    assert "does not identify a person" in (github.confidence_reason or "")
    assert found["dockerhub"].value == f"https://hub.docker.com/u/{NAME}"
    assert found["mastodon.social"].extra["note"] == "asks not to be indexed"
    kept = json.dumps([o.extra for o in observations]) + " ".join(o.value for o in observations)
    assert all(word not in kept for word in ("Jane", "Somewhere", "jane@example.org", "private words"))


def test_each_platform_is_asked_only_for_names_it_allows() -> None:
    name = "john.doe"
    http = FakeHttp({api(p.id, name): (404, {}) for p in PLATFORMS} | {api("gitlab", name): (200, [])})
    run(name, http)
    asked = {p.id for p in PLATFORMS if api(p.id, name) in http.asked}
    assert asked == {"gitlab", "codeberg"}  # no dot allowed on the others


def test_a_platform_that_fails_is_reported_and_the_others_still_count() -> None:
    pages = answers() | {api("github"): (403, {"message": "API rate limit exceeded"})}
    observations = run(http=FakeHttp(pages))
    [unchecked] = [o for o in observations if o.type == "account.unchecked"]
    assert unchecked.extra["platform"] == "github" and "rate limit" in unchecked.extra["error"]
    assert any(o.type == "account.found" for o in observations)
    with pytest.raises(NetworkError):
        run(http=FakeHttp({}))


def test_unclear_answers_are_not_read_as_absence() -> None:
    pages = answers() | {
        api("bluesky"): (400, {"error": "InvalidRequest", "message": "Error: actor must be a valid did"})
    }
    observations = run(http=FakeHttp(pages))
    assert "bluesky" in {o.extra["platform"] for o in observations if o.type == "account.unchecked"}


def test_names_made_of_dots_are_refused() -> None:
    with pytest.raises(ValidationError):
        UsernamePresencePlugin().validate(Target(TargetType.USERNAME, ".."), context(FakeHttp()))


def test_stored_evidence_keeps_only_the_fields_used() -> None:
    plugin = UsernamePresencePlugin()
    docker = json.dumps(
        {"username": NAME, "date_joined": "2021", "full_name": "Jane Doe", "gravatar_email": "jane@example.org"}
    )
    assert json.loads(plugin.redact_evidence(api("dockerhub"), docker.encode())) == {
        "username": NAME,
        "date_joined": "2021",
    }
    keybase = {
        "status": {"code": 0},
        "them": [{"id": "x", "basics": {"username": NAME, "ctime": 1, "salt": "s"}, "pictures": {}}],
    }
    reduced = json.loads(plugin.redact_evidence(api("keybase"), json.dumps(keybase).encode()))
    assert reduced == {"status": {"code": 0}, "them": [{"basics": {"username": NAME, "ctime": 1}}]}
    assert plugin.redact_evidence(api("github"), b"<html>busy</html>") == b"<html>busy</html>"
    organization = {"orgname": "acme", "full_name": "ACME", "location": "Somewhere", "date_joined": "2015"}
    redirected = "https://hub.docker.com/v2/orgs/acme"  # where Docker Hub sends an organization
    assert json.loads(plugin.redact_evidence(redirected, json.dumps(organization).encode())) == {
        "orgname": "acme",
        "date_joined": "2015",
    }
    assert json.loads(plugin.redact_evidence(api("github"), b'{"message": "Not Found"}')) == {"message": "Not Found"}
    assert plugin.redact_evidence("https://elsewhere.example/profile", b'{"name": "Jane Doe"}') == b""


@pytest.fixture
def people(monkeypatch: pytest.MonkeyPatch) -> FakeHttp:
    cls = UsernamePresencePlugin
    points = [EntryPoint(cls.name, f"{cls.__module__}:{cls.__name__}", registry.GROUP)]
    monkeypatch.setattr(registry, "entry_points", lambda group: points)
    http = FakeHttp(answers())

    def factory(self: object) -> object:
        return lambda info: PluginContext(config={}, secrets={}, timeout_seconds=5, user_agent="t", http=http)

    monkeypatch.setattr(_plugins_runtime.Runtime, "context_factory", factory)
    return http


def test_collect_on_a_username(run: Run, run_json, people: FakeHttp, isolated: Path) -> None:  # type: ignore[no-untyped-def]
    scope = ["-n", "Pseudonym check", "-p", "Synthetic engagement, written authorization", "-t", f"username:{NAME}"]
    assert run("investigation", "create", *scope).exit_code == 0
    code, report = run_json("collect", "1")
    assert code == 0 and report["failed"] == 0, report
    _code, relations = run_json("relations", "list", "1")
    assert {r["target"] for r in relations if r["relation"] == "has_account"} == {
        f"profile:https://github.com/{NAME}",
        f"profile:https://hub.docker.com/u/{NAME}",
        f"profile:https://mastodon.social/@{NAME}",
    }
    assert run("evidence", "verify", "1").exit_code == 0
    stored = [p.read_bytes() for p in (isolated / "data" / "evidence").rglob("*") if p.is_file()]
    assert stored and not any(b"jane@example.org" in body or b"Jane Doe" in body for body in stored)
    assert "not who holds it" in run("report", "1", "-F", "md").stdout
    assert accounts.VALIDITY.days == 7
