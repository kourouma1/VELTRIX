"""abuse.ch URLhaus and ThreatFox: a key sent in a header only, never kept. Synthetic data only."""

import json
from datetime import UTC, datetime, timedelta
from importlib.metadata import EntryPoint
from pathlib import Path
from urllib.parse import urlencode

import httpx
import pytest

from conftest import Run
from fakes import FakeHttp
from veltrix_cli.commands import _plugins_runtime
from veltrix_cli.domain.scope import Scope
from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import ConfigError, NetworkError
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.net import SafeHttpClient
from veltrix_cli.plugins import registry
from veltrix_cli.plugins.base import HealthStatus, PluginContext
from veltrix_cli.plugins.builtin import threatfox, urlhaus
from veltrix_cli.plugins.builtin.threatfox import ThreatFoxPlugin
from veltrix_cli.plugins.builtin.urlhaus import UrlhausPlugin
from veltrix_cli.services.evidence import Recorder, RecordingHttp
from veltrix_cli.services.guard import ScopedHttp

KEY = "synthetic-abusech-key-0123456789"  # not a real key
SECRETS = {"abusech_auth_key": KEY}
DIGEST = "a" * 64


def host_query(host: str) -> tuple[str, bytes]:
    return urlhaus.HOST_ENDPOINT, urlencode({"host": host}).encode()


def url_query(url: str) -> tuple[str, bytes]:
    return urlhaus.URL_ENDPOINT, urlencode({"url": url}).encode()


def fox_query(term: str) -> tuple[str, bytes]:
    return threatfox.ENDPOINT, json.dumps({"query": "search_ioc", "search_term": term}).encode()


def context(http: FakeHttp, secrets: dict[str, str] | None = None) -> PluginContext:
    return PluginContext(
        config={}, secrets=SECRETS if secrets is None else secrets, timeout_seconds=5, user_agent="t", http=http
    )


HOST_ANSWER = {
    "query_status": "ok",
    "host": "example.org",
    "url_count": "2",
    "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "not listed"},
    "urls": [
        {
            "url": "https://example.org/wp-content/a.exe",
            "url_status": "online",
            "threat": "malware_download",
            "date_added": "2026-12-20 10:00:00 UTC",
            "tags": ["exe", "AgentTesla"],
            "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/",
        },
        {"url": "", "url_status": "offline"},
    ],
}


# -- network rules for a key --------------------------------------------------------------------


def test_the_key_goes_in_a_header_and_reserved_headers_cannot_be_replaced() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"query_status": "no_results"})

    http = SafeHttpClient(
        timeout=5,
        user_agent="test",
        min_interval=0,
        resolve=lambda h: ["93.184.215.14"],
        transport=httpx.MockTransport(handler),
    )
    http.post(
        "https://api.example/q", b"x=1", content_type="text/plain", accept="application/json", headers={"Auth-Key": KEY}
    )
    assert seen[0].headers["auth-key"] == KEY and seen[0].headers["user-agent"] == "test"
    for headers in ({"User-Agent": "spoof"}, {"Host": "other.example"}, {"Auth-Key": "a\r\nX-Injected: 1"}):
        with pytest.raises(NetworkError, match="refused"):
            http.post("https://api.example/q", b"", content_type="text/plain", accept="*/*", headers=headers)
    with pytest.raises(NetworkError, match="outside what this plugin may reach"):
        http.post("https://api.example/q", b"", content_type="text/plain", accept="*/*", allow_host=lambda h: False)
    assert len(seen) == 1


def test_a_query_to_a_target_host_is_refused() -> None:
    scope = Scope(
        owner="analyst",
        purpose="Synthetic test of abuse.ch",
        expires_at=datetime.now(UTC) + timedelta(days=1),
        targets=(Target(TargetType.DOMAIN, "example.org"),),
    )
    with pytest.raises(NetworkError, match="it is a target"):
        ScopedHttp(FakeHttp(), scope, direct=False).post(
            "https://example.org/api", b"", content_type="text/plain", accept="*/*"
        )


def test_the_answer_is_kept_as_evidence_but_never_the_key() -> None:
    recorder = Recorder()
    http = FakeHttp(posted={host_query("example.org"): (200, HOST_ANSWER)})
    url, body = host_query("example.org")
    RecordingHttp(http, recorder, lambda _u, b: b).post(
        url, body, content_type=urlhaus.FORM, accept="application/json", headers={"Auth-Key": KEY}
    )
    [item] = recorder.items
    assert item.locator == url and KEY.encode() not in item.body and b"AgentTesla" in item.body


# -- URLhaus ------------------------------------------------------------------------------------


def test_urlhaus_host_urls_and_blocklists() -> None:
    http = FakeHttp(posted={host_query("example.org"): (200, HOST_ANSWER)})
    observations = UrlhausPlugin().execute(Target(TargetType.DOMAIN, "example.org"), context(http))
    [url] = [o for o in observations if o.type == "urlhaus.malware_url"]  # the empty URL is dropped
    assert url.value == "https://example.org/wp-content/a.exe"
    assert url.extra["status"] == "online" and url.extra["tags"] == ["exe", "AgentTesla"]
    assert "does not mean the owner of the host is behind it" in (url.confidence_reason or "")
    assert [o.value for o in observations if o.type == "urlhaus.blocklist"] == ["spamhaus_dbl: abused_legit_malware"]
    assert http.sent[0][2] == {"Auth-Key": KEY}


def test_urlhaus_url_with_payloads_and_no_result() -> None:
    target = "https://example.org/wp-content/a.exe"
    answer = HOST_ANSWER["urls"][0] | {  # type: ignore[index]
        "query_status": "ok",
        "payloads": [
            {"response_sha256": DIGEST, "file_type": "exe", "signature": "AgentTesla", "firstseen": "2026-12-20"},
            {"response_sha256": "not-a-digest"},
        ],
    }
    http = FakeHttp(
        posted={url_query(target): (200, answer), host_query("example.net"): (200, {"query_status": "no_results"})}
    )
    observations = UrlhausPlugin().execute(Target(TargetType.URL, target), context(http))
    assert [(o.type, o.value) for o in observations if o.type == "urlhaus.payload"] == [("urlhaus.payload", DIGEST)]
    [absent] = UrlhausPlugin().execute(Target(TargetType.DOMAIN, "example.net"), context(http))
    assert absent.type == "urlhaus.not_listed" and "absence proves nothing" in (absent.confidence_reason or "")


@pytest.mark.parametrize(
    ("status", "answer", "message"),
    [
        (401, {"error": "Unauthorized"}, "refused the key"),
        (403, {"query_status": "unknown_auth_key"}, "refused the key"),
        (429, {}, "too many requests"),
        (200, {"query_status": "invalid_host"}, "did not accept the query"),
    ],
)
def test_urlhaus_refusals(status: int, answer: dict, message: str) -> None:  # type: ignore[type-arg]
    http = FakeHttp(posted={host_query("example.org"): (status, answer)})
    with pytest.raises(NetworkError, match=message):
        UrlhausPlugin().execute(Target(TargetType.DOMAIN, "example.org"), context(http))


def test_without_a_key_nothing_is_sent() -> None:
    http = FakeHttp()
    with pytest.raises(ConfigError, match="key is missing"):
        UrlhausPlugin().validate(Target(TargetType.DOMAIN, "example.org"), context(http, {}))
    with pytest.raises(ConfigError, match="not valid"):
        ThreatFoxPlugin().validate(Target(TargetType.IP, "203.0.113.7"), context(http, {"abusech_auth_key": "a b"}))
    health = UrlhausPlugin().health_check(context(http, {}))
    assert health.status is HealthStatus.UNAVAILABLE and "config secret set abusech_auth_key" in health.message
    assert http.sent == []


# -- ThreatFox ----------------------------------------------------------------------------------


def ioc(value: str, kind: str, malware: str = "Cobalt Strike", level: int = 75) -> dict[str, object]:
    return {
        "id": "1",
        "ioc": value,
        "ioc_type": kind,
        "threat_type": "botnet_cc",
        "threat_type_desc": "Botnet C&C server",
        "malware_printable": malware,
        "confidence_level": level,
        "first_seen": "2026-12-01 10:00:00 UTC",
        "tags": ["cs"],
    }


def test_threatfox_keeps_only_indicators_about_the_target() -> None:
    answer = {
        "query_status": "ok",
        "data": [
            ioc("203.0.113.7:443", "ip:port"),
            ioc("203.0.113.70:443", "ip:port"),
            ioc("x", "ip:port", "Unknown malware"),
        ],
    }
    http = FakeHttp(posted={fox_query("203.0.113.7"): (200, answer)})
    observations = ThreatFoxPlugin().execute(Target(TargetType.IP, "203.0.113.7"), context(http))
    assert [(o.type, o.value) for o in observations] == [
        ("threatfox.ioc", "203.0.113.7:443"),  # 203.0.113.70 is a substring match, not the target
        ("threatfox.malware", "Cobalt Strike"),
    ]
    first = observations[0]
    assert first.extra["reporter_confidence"] == 75 and "confidence of 75%" in (first.confidence_reason or "")
    assert "does not identify who is behind it" in (first.confidence_reason or "")


def test_threatfox_domains_match_their_urls_and_absence_is_recorded() -> None:
    answer = {
        "query_status": "ok",
        "data": [ioc("https://cdn.example.org/p.js", "url"), ioc("example.org.evil.example", "domain")],
    }
    http = FakeHttp(
        posted={fox_query("example.org"): (200, answer), fox_query("example.net"): (200, {"query_status": "no_result"})}
    )
    found = ThreatFoxPlugin().execute(Target(TargetType.DOMAIN, "example.org"), context(http))
    assert [o.value for o in found if o.type == "threatfox.ioc"] == ["https://cdn.example.org/p.js"]
    [absent] = ThreatFoxPlugin().execute(Target(TargetType.DOMAIN, "example.net"), context(http))
    assert absent.type == "threatfox.not_listed"


# -- through collect ----------------------------------------------------------------------------

SCOPE = [
    "-n",
    "abuse.ch check",
    "-p",
    "Synthetic engagement, written authorization",
    "-t",
    "ip:203.0.113.7",
    "-t",
    "ip:203.0.113.8",
]


@pytest.fixture
def abusech(monkeypatch: pytest.MonkeyPatch) -> FakeHttp:
    classes = (UrlhausPlugin, ThreatFoxPlugin)
    points = [EntryPoint(c.name, f"{c.__module__}:{c.__name__}", registry.GROUP) for c in classes]
    monkeypatch.setattr(registry, "entry_points", lambda group: points)
    http = FakeHttp()
    for address in ("203.0.113.7", "203.0.113.8"):
        http.posted[host_query(address)] = (200, {"query_status": "no_results"})
        http.posted[fox_query(address)] = (200, {"query_status": "ok", "data": [ioc(f"{address}:8080", "ip:port")]})

    def factory(self: object) -> object:  # collect decides from the settings whether the secret exists
        return lambda info: PluginContext(config={}, secrets=SECRETS, timeout_seconds=5, user_agent="t", http=http)

    monkeypatch.setattr(_plugins_runtime.Runtime, "context_factory", factory)
    return http


def test_without_the_secret_the_plugins_are_skipped_and_refused_by_name(run: Run, abusech: FakeHttp) -> None:
    assert run("investigation", "create", *SCOPE).exit_code == 0
    result = run("collect", "1")
    assert result.exit_code != 0 and "a secret is missing: threatfox (abusech_auth_key)" in result.output
    assert run("collect", "1", "-p", "urlhaus").exit_code == ExitCode.CONFIG
    assert "config secret set abusech_auth_key" in run("collect", "1", "-p", "urlhaus").output
    assert abusech.sent == []


def test_with_the_secret_a_shared_family_is_inferred_and_the_key_is_kept_nowhere(  # type: ignore[no-untyped-def]
    run: Run, run_json, abusech: FakeHttp, isolated: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VELTRIX_SECRET_ABUSECH_AUTH_KEY", KEY)
    assert run("investigation", "create", *SCOPE).exit_code == 0
    code, report = run_json("collect", "1")
    assert code == 0 and report["failed"] == 0, report
    assert all(headers == {"Auth-Key": KEY} for _u, _b, headers in abusech.sent)
    _code, relations = run_json("relations", "list", "1")
    shared = [r for r in relations if r["relation"] == "shares_malware_family"]
    assert len(shared) == 1 and "does not prove a common operator" in shared[0]["reason"]
    assert run("evidence", "verify", "1").exit_code == 0
    stored = [p for p in isolated.rglob("*") if p.is_file()]
    assert stored and all(KEY.encode() not in p.read_bytes() for p in stored)
