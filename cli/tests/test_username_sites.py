"""Username on many sites with Sherlock-style rules: parsing, detection, rule checks, minimization.

Synthetic sites only (RFC 2606 names); the real sites are never contacted by the tests.
"""

import json
import re
import stat
import threading
from datetime import UTC, datetime, timedelta
from importlib.metadata import EntryPoint
from pathlib import Path
from typing import Any

import httpx
import pytest

from conftest import Run
from fakes import FakeHttp
from veltrix_cli.commands import _plugins_runtime
from veltrix_cli.domain.scope import Scope
from veltrix_cli.domain.targets import Target, TargetType, parse_target
from veltrix_cli.errors import NetworkError
from veltrix_cli.net import HttpResponse, SafeHttpClient, _page_headers, _reserve
from veltrix_cli.plugins import registry
from veltrix_cli.plugins.base import PluginContext
from veltrix_cli.plugins.builtin import sites, username_sites
from veltrix_cli.plugins.builtin._common import now
from veltrix_cli.plugins.builtin.sites import Calibration, Outcome
from veltrix_cli.plugins.builtin.username_sites import RuleChecks, UsernameSitesPlugin
from veltrix_cli.services.evidence import MAX_ITEMS_CEILING, RawResponse, Recorder
from veltrix_cli.services.guard import ScopedHttp

NAME = "jdoe42"
MADE_UP = "zqmadeupname"

RULES: dict[str, Any] = {
    "$schema": "data.schema.json",
    "Alpha": {  # reliable, status code: jdoe42 exists
        "errorType": "status_code",
        "url": "https://alpha.example.com/u/{}",
        "urlMain": "https://alpha.example.com/",
        "username_claimed": "known",
    },
    "Beta": {  # gives false positives: every name is "found"
        "errorType": "message",
        "errorMsg": "No such user",
        "url": "https://beta.example.com/{}",
        "urlMain": "https://beta.example.com/",
        "username_claimed": "known",
        "headers": {"Accept-Language": "en", "User-Agent": "Mozilla/5.0", "Cookie": "a=b"},
    },
    "Gamma": {  # behind a bot protection today
        "errorType": "status_code",
        "url": "https://gamma.example.com/{}",
        "urlMain": "https://gamma.example.com/",
        "username_claimed": "known",
    },
    "Delta": {  # redirects when the account is missing; jdoe42 is absent
        "errorType": "response_url",
        "url": "https://delta.example.com/@{}",
        "urlMain": "https://delta.example.com/",
        "username_claimed": "known",
    },
    "Epsilon": {  # the name does not fit its pattern: never asked
        "errorType": "status_code",
        "regexCheck": "^[a-z]{1,4}$",
        "url": "https://epsilon.example.com/{}",
        "urlMain": "https://epsilon.example.com/",
        "username_claimed": "abc",
    },
    "Adult": {
        "errorType": "status_code",
        "isNSFW": True,
        "url": "https://adult.example.com/{}",
        "urlMain": "https://adult.example.com/",
        "username_claimed": "known",
    },
    "Posting": {"errorType": "status_code", "request_method": "POST", "url": "https://p.example.com/{}"},
    "Plain": {"errorType": "status_code", "url": "http://plain.example.com/{}", "urlMain": "http://plain.example.com/"},
    "BadPattern": {
        "errorType": "status_code",
        "regexCheck": "([a-z",
        "url": "https://bad.example.com/{}",
        "urlMain": "https://bad.example.com/",
        "username_claimed": "known",
    },
    "NoMessage": {
        "errorType": "message",
        "url": "https://nomsg.example.com/{}",
        "urlMain": "https://nomsg.example.com/",
        "username_claimed": "known",
    },
    "Hub": {
        "errorType": "status_code",
        "url": "https://github.com/{}",
        "urlMain": "https://www.github.com/",
        "username_claimed": "known",
    },
    "Sub": {
        "errorType": "status_code",
        "url": "https://{}.sub.example.com",
        "urlMain": "https://sub.example.com/",
        "username_claimed": "known",
    },
}


def page(url: str, status: int = 200, body: str = "<html>profile</html>") -> HttpResponse:
    return HttpResponse(url, status, None, body.encode(), "text/html")


def answers() -> dict[str, HttpResponse]:
    pages: dict[str, HttpResponse] = {}
    for name in ("known", NAME):
        pages[f"https://alpha.example.com/u/{name}"] = page(f"https://alpha.example.com/u/{name}")
    pages[f"https://alpha.example.com/u/{MADE_UP}"] = page(f"https://alpha.example.com/u/{MADE_UP}", 404)
    for name in ("known", NAME, MADE_UP):
        pages[f"https://beta.example.com/{name}"] = page(f"https://beta.example.com/{name}")
        challenge = "<html><title>Just a moment...</title><script>window._cf_chl_opt={}</script></html>"
        pages[f"https://gamma.example.com/{name}"] = page(f"https://gamma.example.com/{name}", 403, challenge)
        pages[f"https://sub.example.com/{name}"] = page("x", 404)
    pages["https://delta.example.com/@known"] = page("https://delta.example.com/@known")
    pages[f"https://delta.example.com/@{MADE_UP}"] = page(f"https://delta.example.com/@{MADE_UP}", 302, "")
    pages[f"https://delta.example.com/@{NAME}"] = page(f"https://delta.example.com/@{NAME}", 302, "")
    for name in ("known", NAME, MADE_UP):
        pages[f"https://{name.lower()}.sub.example.com"] = page(f"https://{name}.sub.example.com", 404)
    pages["https://known.sub.example.com"] = page("https://known.sub.example.com")
    return pages


@pytest.fixture
def manifest(monkeypatch: pytest.MonkeyPatch) -> sites.Manifest:
    parsed = sites.parse(json.dumps(RULES).encode(), commit="0" * 40)
    monkeypatch.setattr(sites, "bundled", lambda: parsed)
    monkeypatch.setattr(sites, "made_up_name", lambda rule, choose=None: MADE_UP if rule.accepts(MADE_UP) else None)
    return parsed


def context(http: FakeHttp, cache: Path | None = None) -> PluginContext:
    return PluginContext(config={}, secrets={}, timeout_seconds=5, user_agent="t", http=http, cache_dir=cache)


# -- the rules --------------------------------------------------------------------------------


def test_unusable_rules_are_set_aside_and_counted(manifest: sites.Manifest) -> None:
    assert [r.name for r in manifest.rules] == ["Adult", "Alpha", "Beta", "Delta", "Epsilon", "Gamma", "Sub"]
    assert manifest.skipped == {
        "not a plain GET request": 1,
        "address": 1,
        "name pattern": 1,
        "error message": 1,
        "covered by an official API": 1,
    }
    beta = next(r for r in manifest.rules if r.name == "Beta")
    assert beta.headers == (("Accept-Language", "en"),)  # no browser disguise, no cookie
    sub = next(r for r in manifest.rules if r.name == "Sub")
    assert sub.in_host and not sub.accepts("john.doe") and sub.address("JDoe") == "https://jdoe.sub.example.com"
    assert [r.name for r in sites.applicable(manifest, NAME)] == ["Alpha", "Beta", "Delta", "Gamma", "Sub"]
    assert "Adult" in [r.name for r in sites.applicable(manifest, NAME, nsfw=True)]


def test_the_bundled_list_is_pinned_and_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sites.bundled.cache_clear()
    real = sites.bundled()
    assert len(real.rules) > 500 and real.commit.startswith("d8fff1a")
    assert (sites.DATA / "LICENSE").read_text().startswith("MIT License")
    for name in ("data.json", "SOURCE.json"):
        (tmp_path / name).write_bytes((sites.DATA / name).read_bytes())
    (tmp_path / "data.json").write_bytes((tmp_path / "data.json").read_bytes().replace(b"blue", b"BLUE", 1))
    monkeypatch.setattr(sites, "DATA", tmp_path)
    sites.bundled.cache_clear()
    with pytest.raises(ValueError, match="SHA-256"):
        sites.bundled()
    sites.bundled.cache_clear()


@pytest.mark.parametrize(
    ("rule", "status", "body", "expected"),
    [
        ({"errorType": "status_code"}, 200, "profile", Outcome.FOUND),
        ({"errorType": "status_code"}, 404, "", Outcome.ABSENT),
        ({"errorType": "status_code", "errorCode": [403, 410]}, 403, "", Outcome.ABSENT),
        ({"errorType": "status_code"}, 403, "", Outcome.UNCLEAR),
        ({"errorType": "status_code"}, 429, "", Outcome.UNCLEAR),
        ({"errorType": "status_code"}, 503, "", Outcome.UNCLEAR),
        ({"errorType": "status_code"}, 200, "<script src='https://geo.captcha-delivery.com/c.js'>", Outcome.UNCLEAR),
        # the scripts bot protections add to ordinary pages do not make an answer unclear
        ({"errorType": "status_code"}, 200, "<script src='/cdn-cgi/challenge-platform/main.js'>", Outcome.FOUND),
        ({"errorType": "message", "errorMsg": "No user"}, 200, "<div class='g-recaptcha'>No user", Outcome.ABSENT),
        ({"errorType": "message", "errorMsg": ["Gone", "No such user"]}, 200, "<p>No such user</p>", Outcome.ABSENT),
        ({"errorType": "message", "errorMsg": "No such user"}, 200, "<p>Jane</p>", Outcome.FOUND),
        ({"errorType": "message", "errorMsg": "No such user"}, 404, "", Outcome.ABSENT),
        ({"errorType": "response_url"}, 302, "", Outcome.ABSENT),
        ({"errorType": "response_url"}, 200, "profile", Outcome.FOUND),
        ({"errorType": ["message", "status_code"], "errorMsg": "Nope"}, 200, "Nope", Outcome.ABSENT),
    ],
)
def test_classify(rule: dict[str, Any], status: int, body: str, expected: Outcome) -> None:
    entry = {"url": "https://s.example.com/{}", "urlMain": "https://s.example.com/", "username_claimed": "k"} | rule
    parsed = sites.parse(json.dumps({"S": entry}).encode())
    assert sites.classify(parsed.rules[0], page("https://s.example.com/x", status, body)).outcome is expected


def test_made_up_names_fit_the_rule() -> None:
    rule = sites.parse(
        json.dumps(
            {
                "S": {
                    "errorType": "status_code",
                    "regexCheck": "^[0-9]{6,12}$",
                    "url": "https://s.example.com/{}",
                    "urlMain": "https://s.example.com/",
                    "username_claimed": "123456",
                }
            }
        ).encode()
    ).rules[0]
    name = sites.made_up_name(rule)
    assert name is not None and name.isdigit()
    impossible = sites.parse(
        json.dumps(
            {
                "T": {
                    "errorType": "status_code",
                    "regexCheck": "^known$",
                    "url": "https://t.example.com/{}",
                    "urlMain": "https://t.example.com/",
                    "username_claimed": "known",
                }
            }
        ).encode()
    ).rules[0]
    assert sites.made_up_name(impossible) is None
    assert sites.calibrate(impossible, lambda _n: page("x"), None).reliable is False


# -- the plugin -------------------------------------------------------------------------------


def test_only_checked_rules_report_an_account(manifest: sites.Manifest) -> None:
    http = FakeHttp(sources=answers())
    observations = UsernameSitesPlugin().execute(Target(TargetType.USERNAME, NAME), context(http))
    found = [o for o in observations if o.type == "account.found"]
    assert [(o.value, o.source) for o in found] == [(f"https://alpha.example.com/u/{NAME}", "alpha")]
    assert found[0].confidence == 0.3 and "verify" in str(found[0].confidence_reason)
    search = next(o for o in observations if o.type == "account.search")
    assert search.extra["found"] == 1
    assert search.extra["absent"] == 2  # Delta redirects, Sub answers 404
    assert search.extra["unreliable_sites"] == ["Beta"]
    assert search.extra["unclear_sites"] == ["Gamma"]
    assert search.extra["not_asked"] == 2  # Epsilon (pattern) and Adult
    calls = {url: (follow, headers) for url, follow, headers in http.source_calls}
    assert calls[f"https://delta.example.com/@{NAME}"][0] is False  # the redirect is the answer
    assert calls["https://beta.example.com/known"] == (True, {"Accept-Language": "en"})
    assert not any("adult" in url or "epsilon" in url for url in http.asked)


def test_rule_checks_are_kept_a_week(manifest: sites.Manifest, tmp_path: Path) -> None:
    http = FakeHttp(sources=answers())
    UsernameSitesPlugin().execute(Target(TargetType.USERNAME, NAME), context(http, tmp_path))
    stored = tmp_path / username_sites.CHECK_FILE
    assert stat.S_IMODE(stored.stat().st_mode) == 0o600
    assert set(json.loads(stored.read_text())["sites"]) == {"Alpha", "Beta", "Delta", "Sub"}  # not Gamma: unknown
    first = len(http.asked)
    UsernameSitesPlugin().execute(Target(TargetType.USERNAME, NAME), context(http, tmp_path))
    again = http.asked[first:]
    assert "https://alpha.example.com/u/known" not in again and f"https://alpha.example.com/u/{NAME}" in again
    assert "https://beta.example.com/known" not in again  # an unreliable rule is not asked again
    key = f"{manifest.sha256}:{sites.ENGINE}"
    assert RuleChecks(tmp_path, key, now()).get("Alpha") is not None
    assert RuleChecks(tmp_path, "another list", now()).get("Alpha") is None  # new rules: checked again
    assert RuleChecks(tmp_path, key, now() + timedelta(days=8)).get("Alpha") is None
    stored.write_text("{not json")
    assert RuleChecks(tmp_path, key, now()).get("Alpha") is None


def test_a_check_that_could_not_conclude_is_not_kept(tmp_path: Path) -> None:
    checks = RuleChecks(tmp_path, "m", now())
    checks.put("X", Calibration(None, "blocked"))
    checks.put("Y", Calibration(True, "ok"))
    checks.save()
    assert RuleChecks(tmp_path, "m", now()).get("X") is None
    assert RuleChecks(tmp_path, "m", now()).get("Y") == Calibration(True, "ok")


def test_nothing_checkable_fails_the_run(manifest: sites.Manifest) -> None:
    with pytest.raises(NetworkError, match="none of the 5 sites"):
        UsernameSitesPlugin().execute(Target(TargetType.USERNAME, NAME), context(FakeHttp()))


def test_pages_are_never_kept_as_evidence() -> None:
    assert UsernameSitesPlugin().redact_evidence("https://alpha.example.com/u/x", b"<html>Jane Doe</html>") == b""


@pytest.fixture
def collecting(monkeypatch: pytest.MonkeyPatch, manifest: sites.Manifest) -> FakeHttp:
    cls = UsernameSitesPlugin
    points = [EntryPoint(cls.name, f"{cls.__module__}:{cls.__name__}", registry.GROUP)]
    monkeypatch.setattr(registry, "entry_points", lambda group: points)
    http = FakeHttp(sources=answers())
    monkeypatch.setattr(_plugins_runtime.Runtime, "context_factory", lambda self: lambda info: context(http))
    return http


def test_collect_end_to_end(run: Run, run_json, collecting: FakeHttp, isolated: Path) -> None:  # type: ignore[no-untyped-def]
    scope = ["-n", "Pseudonym check", "-p", "Synthetic engagement, written authorization", "-t", f"username:{NAME}"]
    assert run("investigation", "create", *scope).exit_code == 0
    code, report = run_json("collect", "1")
    assert code == 0 and report["failed"] == 0, report
    relations = run_json("relations", "list", "1")[1]
    assert {r["target"] for r in relations if r["relation"] == "has_account"} == {
        f"profile:https://alpha.example.com/u/{NAME}"
    }
    evidence = run_json("evidence", "list", "1")[1]
    assert len(evidence) == len(collecting.source_calls)  # every answer kept, without its page
    assert run("evidence", "verify", "1").exit_code == 0
    stored = b"".join(p.read_bytes() for p in (isolated / "data" / "evidence").rglob("*") if p.is_file())
    assert b"profile</html>" not in stored and b"Just a moment" not in stored


# -- the network layer ------------------------------------------------------------------------


def test_source_pages_go_to_third_parties_only() -> None:
    scope = Scope(
        owner="o",
        purpose="Synthetic engagement",
        expires_at=now() + timedelta(days=1),
        targets=(parse_target("username:jdoe42"), parse_target("alpha.example.com")),
    )
    guarded = ScopedHttp(FakeHttp(sources=answers()), scope, direct=False)
    with pytest.raises(NetworkError, match="it is a target"):
        guarded.get_source_page(f"https://alpha.example.com/u/{NAME}")
    assert guarded.get_source_page("https://beta.example.com/known").status == 200


def test_only_harmless_headers_may_be_added() -> None:
    assert _page_headers({"Accept-Language": "fr"}) == {"Accept-Language": "fr"}
    for bad in ({"User-Agent": "Mozilla/5.0"}, {"Cookie": "a=b"}, {"Referer": "x\r\nInjected: 1"}):
        with pytest.raises(NetworkError):
            _page_headers(bad)


def test_a_wait_for_one_host_does_not_hold_the_others() -> None:
    lock, last = threading.Lock(), {"slow.example.com": 1e12}
    seen: list[bool] = []

    def sleep(_seconds: float) -> None:
        seen.append(lock.acquire(blocking=False))  # another thread could take the lock meanwhile
        lock.release()

    _reserve(lock, last, "slow.example.com", 1.0, sleep)
    assert seen == [True]


def test_source_pages_are_cut_and_redirects_kept() -> None:
    languages: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        languages.append(request.headers.get("accept-language"))
        if request.url.path == "/moved":
            return httpx.Response(302, headers={"location": "https://site.example/elsewhere"})
        return httpx.Response(200, content=b"a" * 5000)

    client = SafeHttpClient(
        timeout=5,
        user_agent="test",
        min_interval=0,
        resolve=lambda host: ["93.184.216.34"],
        transport=httpx.MockTransport(handler),
    )
    cut = client.get_source_page("https://site.example/big", max_bytes=1000, headers={"Accept-Language": "en"})
    assert cut.status == 200 and len(cut.body) == 1000 and languages == ["en"]
    kept = client.get_source_page("https://site.example/moved", follow_redirects=False)
    assert kept.status == 302
    with pytest.raises(NetworkError, match="larger than"):
        client.get_page("https://site.example/big", max_bytes=1000)
    client.close()


def test_every_bundled_site_has_a_valid_source_name() -> None:
    pattern = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,99}$")
    assert all(pattern.match(r.slug) for r in sites.bundled().rules)


def test_a_plugin_may_keep_more_small_evidence_within_a_ceiling() -> None:
    def item() -> RawResponse:
        return RawResponse(
            "http", "https://a.example.com/", 200, "message/http", b"x", "0" * 64, False, datetime.now(UTC)
        )

    recorder = Recorder(max_items=10_000)
    for _ in range(MAX_ITEMS_CEILING + 5):
        recorder.add(item())
    assert len(recorder.items) == MAX_ITEMS_CEILING and recorder.dropped == 5
    assert UsernameSitesPlugin.max_evidence_items <= MAX_ITEMS_CEILING


def test_unclear_reasons_are_counted(manifest: sites.Manifest) -> None:
    rule = manifest.rules[0]
    results = [
        username_sites.SiteResult(rule, Outcome.UNCLEAR, "bot protection page"),
        username_sites.SiteResult(rule, Outcome.UNCLEAR, "rate limited (HTTP 429)"),
        username_sites.SiteResult(rule, Outcome.UNCLEAR, "rate limited (HTTP 429)"),
    ]
    assert username_sites._tally(results) == [
        {"reason": "rate limited", "sites": 2},
        {"reason": "bot protection page", "sites": 1},
    ]


def test_health_check_reports_the_list(manifest: sites.Manifest) -> None:
    health = UsernameSitesPlugin().health_check(context(FakeHttp()))
    assert health.status.value == "ok" and "7 site rules" in health.message
