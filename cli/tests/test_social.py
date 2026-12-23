"""Social module: links declared or verified on accounts, never posts. Synthetic data only."""

import json
from importlib.metadata import EntryPoint
from pathlib import Path
from typing import Any

import pytest

from conftest import Run
from fakes import FakeHttp
from veltrix_cli.commands import _plugins_runtime
from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import NetworkError
from veltrix_cli.plugins import registry
from veltrix_cli.plugins.base import PluginContext
from veltrix_cli.plugins.builtin.accounts import PLATFORMS, UsernamePresencePlugin
from veltrix_cli.plugins.builtin.social_links import IdentityLinksPlugin, canonical_profile, clean_link

NAME = "jdoe42"  # synthetic
GITHUB = f"https://api.github.com/users/{NAME}"
MASTODON = f"https://mastodon.social/api/v1/accounts/lookup?acct={NAME}"
KEYBASE = f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={NAME}&fields=proofs_summary"
CODEBERG = f"https://codeberg.org/api/v1/users/{NAME}"
VERIFIED = '<a href="https://www.example.org/" rel="me nofollow"><span>example.org</span></a>'


def pages() -> dict[str, tuple[int, Any]]:
    return {
        GITHUB: (
            200,
            {"login": NAME, "blog": "www.example.com", "twitter_username": "jdoe_42", "bio": "private words"},
        ),
        GITHUB + "/social_accounts": (200, [{"provider": "linkedin", "url": "https://www.linkedin.com/in/JDoe42/"}]),
        MASTODON: (
            200,
            {
                "username": NAME,
                "note": "private words",
                "fields": [
                    {"name": "Site", "value": VERIFIED, "verified_at": "2026-11-02T10:00:00.000+00:00"},
                    {
                        "name": "Code",
                        "value": '<a href="https://codeberg.org/JDoe42">codeberg</a>',
                        "verified_at": None,
                    },
                    {"name": "Pronouns", "value": "they/them", "verified_at": None},
                ],
            },
        ),
        KEYBASE: (
            200,
            {
                "status": {"code": 0},
                "them": [
                    {
                        "basics": {"username": NAME, "salt": "s"},
                        "proofs_summary": {
                            "all": [
                                {
                                    "proof_type": "github",
                                    "nametag": NAME,
                                    "state": 1,
                                    "service_url": f"https://github.com/{NAME}",
                                },
                                {
                                    "proof_type": "reddit",
                                    "nametag": NAME,
                                    "state": 2,
                                    "service_url": "https://reddit.com/user/x",
                                },
                            ]
                        },
                    }
                ],
            },
        ),
        CODEBERG: (200, {"login": NAME, "website": ""}),
    }


def context(http: FakeHttp) -> PluginContext:
    return PluginContext(config={}, secrets={}, timeout_seconds=5, user_agent="t", http=http)


def collect(http: FakeHttp) -> list:  # type: ignore[type-arg]
    return IdentityLinksPlugin().execute(Target(TargetType.USERNAME, NAME), context(http))


@pytest.mark.parametrize(
    ("url", "profile"),
    [
        ("https://GitHub.com/Mozilla/", "https://github.com/mozilla"),
        ("https://twitter.com/jdoe_42", "https://x.com/jdoe_42"),
        ("https://fr.linkedin.com/in/JDoe42", "https://www.linkedin.com/in/jdoe42"),
        ("https://mastodon.social/@jdoe42", "https://mastodon.social/@jdoe42"),
        ("https://github.com/mozilla/repo", None),
        ("https://github.com/mozilla?tab=repos", None),
        ("https://www.example.org/", None),
        ("https://github.com/about", None),  # a page of GitHub, not an account
        ("https://x.com/intent", None),
    ],
)
def test_known_profiles_are_recognized(url: str, profile: str | None) -> None:
    assert canonical_profile(url) == profile


@pytest.mark.parametrize(
    ("raw", "link"),
    [
        ("www.example.com", "https://www.example.com"),
        ("http://example.org/a", "http://example.org/a"),
        ("https://example.org/", "https://example.org"),
        ("javascript:alert(1)", None),
        ("https://user:pw@example.org", None),
        ("ftp://example.org", None),
        ("https://example.org:99999", None),
        ("", None),
        (42, None),
    ],
)
def test_only_plain_web_links_are_kept(raw: object, link: str | None) -> None:
    assert clean_link(raw) == link


def test_declared_and_verified_links() -> None:
    observations = collect(FakeHttp(pages()))
    links = {
        (o.extra["platform"], o.value): o for o in observations if o.type in ("social.link", "social.profile_link")
    }
    assert set(links) == {
        ("github", "https://www.example.com"),
        ("github", "https://x.com/jdoe_42"),
        ("github", "https://www.linkedin.com/in/jdoe42"),
        ("mastodon.social", "https://www.example.org"),
        ("mastodon.social", "https://codeberg.org/jdoe42"),
        ("keybase", f"https://github.com/{NAME}"),
    }
    verified = links[("mastodon.social", "https://www.example.org")]
    assert verified.type == "social.link" and verified.extra["method"] == "rel=me" and verified.confidence == 0.9
    assert "does not say who that is" in (verified.confidence_reason or "")
    declared = links[("mastodon.social", "https://codeberg.org/jdoe42")]
    assert declared.type == "social.profile_link" and declared.extra["verified"] is False and declared.confidence == 0.6
    proof = links[("keybase", f"https://github.com/{NAME}")]
    assert (
        proof.extra["method"] == "keybase proof" and proof.extra["service"] == "github"
    )  # the stale proof is left out
    [none] = [o for o in observations if o.type == "social.no_link"]
    assert none.extra["platform"] == "codeberg"
    kept = json.dumps([o.extra for o in observations])
    assert "private words" not in kept and "they/them" not in kept


def test_one_link_declared_on_two_platforms_keeps_the_strongest_verification() -> None:
    answers = pages()
    answers[GITHUB] = (200, {"login": NAME, "blog": "https://www.example.org/"})  # declared here, verified on Mastodon
    [link] = [o for o in collect(FakeHttp(answers)) if o.value == "https://www.example.org"]
    assert link.extra["method"] == "rel=me" and link.extra["declared_on"] == ["github", "mastodon.social"]
    assert link.source_url == MASTODON and "Also declared on: GitHub." in (link.confidence_reason or "")
    assert link.extra["accounts"] == [f"https://github.com/{NAME}", f"https://mastodon.social/@{NAME}"]


def test_a_platform_that_fails_is_reported_and_the_others_still_count() -> None:
    http = FakeHttp(pages() | {GITHUB: (429, {})})
    observations = collect(http)
    [unchecked] = [o for o in observations if o.type == "social.unchecked"]
    assert unchecked.extra["platform"] == "github" and "rate limit" in unchecked.extra["error"]
    with pytest.raises(NetworkError):
        collect(FakeHttp({}))


def test_stored_evidence_keeps_only_the_link_fields() -> None:
    plugin = IdentityLinksPlugin()
    mastodon = json.loads(plugin.redact_evidence(MASTODON, json.dumps(pages()[MASTODON][1]).encode()))
    assert mastodon == {
        "username": NAME,
        "fields": [
            {"value": VERIFIED, "verified_at": "2026-11-02T10:00:00.000+00:00"},
            {"value": '<a href="https://codeberg.org/JDoe42">codeberg</a>', "verified_at": None},
        ],
    }
    github = json.loads(plugin.redact_evidence(GITHUB, json.dumps(pages()[GITHUB][1]).encode()))
    assert github == {"login": NAME, "blog": "www.example.com", "twitter_username": "jdoe_42"}
    keybase = json.loads(plugin.redact_evidence(KEYBASE, json.dumps(pages()[KEYBASE][1]).encode()))
    assert "salt" not in json.dumps(keybase) and keybase["them"][0]["proofs_summary"]["all"][0]["state"] == 1
    assert plugin.redact_evidence("https://elsewhere.example/u", b'{"bio": "x"}') == b""


# -- through collect: a verified link from one username to a profile another username holds ----


def network() -> FakeHttp:
    def api(platform: str, name: str) -> str:
        return next(p for p in PLATFORMS if p.id == platform).api.format(name=name)

    answers: dict[str, tuple[int, Any]] = {}
    for name in ("alice42", "bob42"):
        answers |= {
            api("github", name): (404, {"message": "Not Found"}),
            api("gitlab", name): (200, []),
            api("hackernews", name): (200, None),
            api("keybase", name): (200, {"status": {"code": 0}, "them": [None]}),
            f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={name}&fields=proofs_summary": (
                200,
                {"status": {"code": 0}, "them": [None]},
            ),
            api("dockerhub", name): (404, {}),
            api("codeberg", name): (404, {}),
            api("mastodon.social", name): (404, {"error": "Record not found"}),
            api("bluesky", name): (400, {"error": "InvalidRequest", "message": "Profile not found"}),
            api("lichess", name): (404, {}),
            api("chess.com", name): (404, {}),
        }
    answers[api("github", "bob42")] = (200, {"login": "Bob42", "html_url": "https://github.com/Bob42", "type": "User"})
    answers[api("github", "bob42") + "/social_accounts"] = (200, [])
    answers[api("mastodon.social", "alice42")] = (
        200,
        {
            "username": "alice42",
            "url": "https://mastodon.social/@alice42",
            "fields": [
                {"value": '<a href="https://github.com/Bob42" rel="me">github</a>', "verified_at": "2026-12-01"}
            ],
        },
    )
    return FakeHttp(answers)


@pytest.fixture
def social(monkeypatch: pytest.MonkeyPatch) -> FakeHttp:
    classes = (UsernamePresencePlugin, IdentityLinksPlugin)
    points = [EntryPoint(c.name, f"{c.__module__}:{c.__name__}", registry.GROUP) for c in classes]
    monkeypatch.setattr(registry, "entry_points", lambda group: points)
    http = network()

    def factory(self: object) -> object:
        return lambda info: PluginContext(config={}, secrets={}, timeout_seconds=5, user_agent="t", http=http)

    monkeypatch.setattr(_plugins_runtime.Runtime, "context_factory", factory)
    return http


def test_a_link_to_a_profile_of_another_username_is_a_lead(
    run: Run, run_json, social: FakeHttp, isolated: Path
) -> None:  # type: ignore[no-untyped-def]
    scope = [
        "-n",
        "Two pseudonyms",
        "-p",
        "Synthetic engagement, written authorization",
        "-t",
        "username:alice42",
        "-t",
        "username:bob42",
    ]
    assert run("investigation", "create", *scope).exit_code == 0
    code, report = run_json("collect", "1")
    assert code == 0 and report["failed"] == 0, report
    _code, relations = run_json("relations", "list", "1")
    names = {(r["source"], r["relation"], r["target"]) for r in relations}
    assert ("username:alice42", "links_to_profile", "profile:https://github.com/bob42") in names
    assert ("username:bob42", "has_account", "profile:https://github.com/bob42") in names
    [lead] = [r for r in relations if r["relation"] == "links_to_account_of"]
    assert (lead["source"], lead["target"], lead["kind"], lead["confidence"]) == (
        "username:alice42",
        "username:bob42",
        "inferred",
        0.3,
    )
    assert "not proof" in lead["reason"]
    assert "No posts were collected" in run("report", "1", "-F", "md").stdout
    assert run("evidence", "verify", "1").exit_code == 0
