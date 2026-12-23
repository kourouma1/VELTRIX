"""Threat module: public lists compared locally, GreyNoise and Shodan InternetDB. Synthetic data only."""

import json
import sqlite3
import stat
from contextlib import closing
from datetime import UTC, datetime, timedelta
from importlib.metadata import EntryPoint
from pathlib import Path

import httpx
import pytest

from conftest import Run
from fakes import FakeHttp
from veltrix_cli.commands import _plugins_runtime
from veltrix_cli.domain.scope import Scope
from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import NetworkError
from veltrix_cli.net import HttpResponse, SafeHttpClient
from veltrix_cli.plugins import registry
from veltrix_cli.plugins.base import PluginContext
from veltrix_cli.plugins.builtin import threat_feeds
from veltrix_cli.plugins.builtin.greynoise import GreyNoisePlugin
from veltrix_cli.plugins.builtin.internetdb import InternetDbPlugin
from veltrix_cli.plugins.builtin.threat_feeds import FEEDS, ThreatFeedsPlugin
from veltrix_cli.services.evidence import Recorder, RecordingHttp
from veltrix_cli.services.guard import ScopedHttp

DOWNLOADED = datetime(2026, 12, 23, 9, 0, tzinfo=UTC)
TOR = b"# exit relays\n192.0.2.44\n198.51.100.250\nnot-an-address\n"
FEODO = json.dumps(
    [
        {
            "ip_address": "203.0.113.7",
            "port": 443,
            "status": "online",
            "malware": "Emotet",
            "first_seen": "2026-12-01 10:00:00",
            "last_online": "2026-12-22",
        },
        {"ip_address": "not-an-address"},
    ]
).encode()
DROP_V4 = (
    b'{"cidr":"203.0.113.0/25","sblid":"SBL000001","rir":"arin"}\n{"cidr":"bad"}\n'
    b'{"type":"metadata","timestamp":1798016400,"records":1}\n'
)
DROP_V6 = b'{"cidr":"2001:db8:1::/48","sblid":"SBL000002","rir":"ripencc"}\n'
OPENPHISH = b"https://login.example.org/secure\nhttps://other.example.net/a\nftp://not-a-web-url\n"
BODIES = {
    "tor-exit": TOR,
    "feodo": FEODO,
    "spamhaus-drop-v4": DROP_V4,
    "spamhaus-drop-v6": DROP_V6,
    "openphish": OPENPHISH,
}


def feeds(*, missing: tuple[str, ...] = (), cached: bool = False) -> FakeHttp:
    return FakeHttp(
        feeds={
            feed.url: HttpResponse(
                feed.url, 200, None, BODIES[feed.id], "text/plain", fetched_at=DOWNLOADED, cached=cached
            )
            for feed in FEEDS
            if feed.id not in missing
        }
    )


def context(http: FakeHttp) -> PluginContext:
    return PluginContext(config={}, secrets={}, timeout_seconds=5, user_agent="test", http=http)


def by_feed(observations: list) -> dict[str, tuple[str, dict]]:  # type: ignore[type-arg]
    return {o.extra["feed"]: (o.type, o.extra) for o in observations}


# -- lists ------------------------------------------------------------------------------------


def test_parsers_skip_invalid_entries() -> None:
    assert len(threat_feeds.parse_address_list(TOR).addresses) == 2
    assert threat_feeds.parse_address_list(TOR).skipped == 1
    feodo = threat_feeds.parse_feodo(FEODO)
    assert feodo.skipped == 1 and next(iter(feodo.addresses.values()))["malware"] == "Emotet"
    drop = threat_feeds.parse_drop(DROP_V4)
    assert drop.skipped == 1 and len(drop.networks) == 1
    assert drop.published == "2026-12-23T09:00:00+00:00"
    phish = threat_feeds.parse_url_list(OPENPHISH)
    assert phish.skipped == 1 and set(phish.urls) == {"login.example.org", "other.example.net"}
    with pytest.raises(NetworkError):
        threat_feeds.parse_feodo(b"<html>maintenance</html>")


def test_an_address_listed_by_two_lists_and_absent_from_the_others() -> None:
    http = feeds()
    found = by_feed(ThreatFeedsPlugin().execute(Target(TargetType.IP, "203.0.113.7"), context(http)))
    assert set(found) == {"tor-exit", "feodo", "spamhaus-drop-v4", "spamhaus-drop-v6"}  # openphish: web targets only
    assert found["tor-exit"][0] == "threat.not_listed"
    kind, feodo = found["feodo"]
    assert (
        kind == "threat.listed" and feodo["malware"] == "Emotet" and feodo["category"] == "botnet command and control"
    )
    kind, drop = found["spamhaus-drop-v4"]
    assert kind == "threat.listed" and drop["network"] == "203.0.113.0/25" and drop["sbl"] == "SBL000001"
    assert found["spamhaus-drop-v6"][0] == "threat.not_listed"
    assert drop["feed_downloaded_at"] == DOWNLOADED.isoformat() and len(drop["feed_sha256"]) == 64


def test_observations_carry_their_reason_and_validity() -> None:
    [*_, ipv6] = ThreatFeedsPlugin().execute(Target(TargetType.IP, "2001:db8:1::5"), context(feeds()))
    assert ipv6.type == "threat.listed" and ipv6.extra["feed"] == "spamhaus-drop-v6"
    assert ipv6.valid_until == DOWNLOADED + timedelta(hours=24)
    assert ipv6.confidence == 0.6 and "not this address in particular" in (ipv6.confidence_reason or "")
    [tor, *_] = ThreatFeedsPlugin().execute(Target(TargetType.IP, "192.0.2.44"), context(feeds()))
    assert tor.type == "threat.listed" and "no sign of malice by itself" in (tor.confidence_reason or "")


def test_domains_and_urls_are_matched_on_phishing_lists_only() -> None:
    http = feeds()
    [domain] = ThreatFeedsPlugin().execute(Target(TargetType.DOMAIN, "example.org"), context(http))
    assert domain.type == "threat.listed" and domain.extra["match"] == "host"
    assert domain.extra["urls"] == ["https://login.example.org/secure"]
    assert "does not mean the owner" in (domain.confidence_reason or "")
    [url] = ThreatFeedsPlugin().execute(Target(TargetType.URL, "https://login.example.org/secure/"), context(http))
    assert url.type == "threat.listed" and url.extra["match"] == "url"
    [clean] = ThreatFeedsPlugin().execute(Target(TargetType.DOMAIN, "example.com"), context(http))
    assert clean.type == "threat.not_listed" and "absence is not proof" in (clean.confidence_reason or "")
    assert all(u.startswith("https://openphish.com/") for u in http.asked)


def test_a_list_that_fails_is_reported_and_the_others_still_count() -> None:
    observations = ThreatFeedsPlugin().execute(Target(TargetType.IP, "203.0.113.7"), context(feeds(missing=("feodo",))))
    found = by_feed(observations)
    assert found["feodo"][0] == "threat.unchecked" and "unexpected URL" in found["feodo"][1]["error"]
    assert found["spamhaus-drop-v4"][0] == "threat.listed"
    with pytest.raises(NetworkError):
        ThreatFeedsPlugin().execute(Target(TargetType.DOMAIN, "example.org"), context(feeds(missing=("openphish",))))


def test_the_target_is_never_in_a_list_request() -> None:
    http = feeds()
    ThreatFeedsPlugin().execute(Target(TargetType.IP, "203.0.113.7"), context(http))
    assert http.asked and all("203.0.113" not in url for url in http.asked)


# -- cached download --------------------------------------------------------------------------


def test_a_feed_is_downloaded_once_then_reused_from_a_private_copy(tmp_path: Path) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, content=TOR, headers={"content-type": "text/plain"})

    http = SafeHttpClient(
        timeout=5,
        user_agent="test",
        min_interval=0,
        resolve=lambda host: ["93.184.215.14"],
        transport=httpx.MockTransport(handler),
    )
    url = "https://lists.example/tor"
    first = http.get_feed(url, cache_dir=tmp_path / "cache", max_age=timedelta(hours=1))
    again = http.get_feed(url, cache_dir=tmp_path / "cache", max_age=timedelta(hours=1))
    assert (first.cached, again.cached, len(calls)) == (False, True, 1)
    assert again.body == TOR and again.fetched_at == first.fetched_at
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in (tmp_path / "cache").iterdir())
    assert stat.S_IMODE((tmp_path / "cache").stat().st_mode) == 0o700

    [copy] = (tmp_path / "cache").glob("*.feed")
    copy.write_bytes(b"203.0.113.7\n")  # a modified copy is not trusted: downloaded again
    assert not http.get_feed(url, cache_dir=tmp_path / "cache", max_age=timedelta(hours=1)).cached
    assert len(calls) == 2
    [meta] = (tmp_path / "cache").glob("*.json")
    old = json.loads(meta.read_text()) | {"fetched_at": (datetime.now(UTC) - timedelta(hours=2)).isoformat()}
    meta.write_text(json.dumps(old))  # too old for the plugin: downloaded again
    assert not http.get_feed(url, cache_dir=tmp_path / "cache", max_age=timedelta(hours=1)).cached
    assert len(calls) == 3


def test_an_error_page_is_not_kept(tmp_path: Path) -> None:
    http = SafeHttpClient(
        timeout=5,
        user_agent="test",
        min_interval=0,
        resolve=lambda host: ["93.184.215.14"],
        transport=httpx.MockTransport(lambda r: httpx.Response(503, content=b"busy")),
    )
    assert http.get_feed("https://lists.example/x", cache_dir=tmp_path, max_age=timedelta(hours=1)).status == 503
    assert list(tmp_path.iterdir()) == []


def test_a_list_on_a_target_host_is_refused() -> None:
    scope = Scope(
        owner="analyst",
        purpose="Synthetic test of threat lists",
        expires_at=datetime.now(UTC) + timedelta(days=1),
        targets=(Target(TargetType.DOMAIN, "example.org"),),
    )
    guarded = ScopedHttp(feeds(), scope, direct=False)
    with pytest.raises(NetworkError, match="it is a target"):
        guarded.get_feed("https://example.org/feed", cache_dir=None, max_age=timedelta(hours=1))


def test_a_list_from_the_copy_is_kept_as_evidence_with_its_download_time() -> None:
    recorder = Recorder()
    url = FEEDS[0].url
    RecordingHttp(feeds(cached=True), recorder, lambda _u, body: body).get_feed(
        url, cache_dir=None, max_age=timedelta(hours=1)
    )
    [item] = recorder.items
    assert (item.locator, item.body, item.retrieved_at) == (url, TOR, DOWNLOADED)


# -- GreyNoise --------------------------------------------------------------------------------

GREYNOISE = "https://api.greynoise.io/v3/community/{ip}"


def test_greynoise_scanning_classification_and_name() -> None:
    ip = "203.0.113.7"
    seen = {
        "ip": ip,
        "noise": True,
        "riot": False,
        "classification": "malicious",
        "name": "unknown",
        "last_seen": "2026-12-22",
    }
    http = FakeHttp({GREYNOISE.format(ip=ip): (200, seen)})
    found = {o.type: o for o in GreyNoisePlugin().execute(Target(TargetType.IP, ip), context(http))}
    assert found["greynoise.noise"].value == "seen scanning"
    assert found["greynoise.classification"].value == "malicious"
    assert found["greynoise.classification"].extra["last_seen"] == "2026-12-22"
    assert "not the owner" in (found["greynoise.classification"].confidence_reason or "")
    assert "greynoise.name" not in found and "greynoise.riot" not in found


def test_greynoise_not_observed_rate_limit_and_foreign_answer() -> None:
    ip = "198.51.100.9"
    url = GREYNOISE.format(ip=ip)

    class Answer(FakeHttp):
        def __init__(self, status: int, body: dict) -> None:  # type: ignore[type-arg]
            super().__init__()
            self.response = HttpResponse(url, status, None, json.dumps(body).encode(), "application/json")

        def get_json(self, url: str, **_limits: object) -> HttpResponse:
            return self.response

    quiet = Answer(404, {"ip": ip, "noise": False, "riot": False, "message": "IP not observed scanning the internet."})
    [fact] = GreyNoisePlugin().execute(Target(TargetType.IP, ip), context(quiet))
    assert (fact.type, fact.value) == ("greynoise.noise", "not seen scanning")
    with pytest.raises(NetworkError, match="daily limit"):
        GreyNoisePlugin().execute(Target(TargetType.IP, ip), context(Answer(429, {})))
    with pytest.raises(NetworkError):  # an answer about another address is not used
        GreyNoisePlugin().execute(Target(TargetType.IP, ip), context(Answer(200, {"ip": "192.0.2.1", "noise": True})))


# -- Shodan InternetDB ------------------------------------------------------------------------

INTERNETDB = "https://internetdb.shodan.io/{ip}"


def test_internetdb_ports_names_products_and_vulnerabilities() -> None:
    ip = "203.0.113.7"
    data = {
        "ip": ip,
        "ports": [443, 80, "22", 70000, True],
        "hostnames": ["www.example.org", "not a name", "localhost"],
        "cpes": ["cpe:/a:nginx:nginx:1.18.0"],
        "tags": ["cloud"],
        "vulns": ["cve-2021-23017"],
    }
    http = FakeHttp({INTERNETDB.format(ip=ip): (200, data)})
    observations = InternetDbPlugin().execute(Target(TargetType.IP, ip), context(http))
    values = {(o.type, o.value) for o in observations}
    assert {v for t, v in values if t == "internetdb.port"} == {"80", "443"}  # untrusted junk dropped
    assert {v for t, v in values if t == "internetdb.hostname"} == {"www.example.org"}
    assert ("internetdb.vuln", "CVE-2021-23017") in values and ("internetdb.tag", "cloud") in values
    vuln = next(o for o in observations if o.type == "internetdb.vuln")
    assert vuln.confidence == 0.3 and "without testing it" in (vuln.confidence_reason or "")
    assert all(o.source == "shodan" for o in observations)


def test_internetdb_without_data() -> None:
    ip = "198.51.100.9"
    http = FakeHttp({INTERNETDB.format(ip=ip): (404, {"detail": "No information available"})})
    [fact] = InternetDbPlugin().execute(Target(TargetType.IP, ip), context(http))
    assert fact.type == "internetdb.no_data"
    with pytest.raises(NetworkError):
        InternetDbPlugin().execute(
            Target(TargetType.IP, ip), context(FakeHttp({INTERNETDB.format(ip=ip): (500, None)}))
        )


# -- through collect ----------------------------------------------------------------------------


@pytest.fixture
def threat(monkeypatch: pytest.MonkeyPatch) -> FakeHttp:
    classes = (ThreatFeedsPlugin, GreyNoisePlugin, InternetDbPlugin)
    points = [EntryPoint(c.name, f"{c.__module__}:{c.__name__}", registry.GROUP) for c in classes]
    monkeypatch.setattr(registry, "entry_points", lambda group: points)
    http = feeds()
    ip = "203.0.113.7"
    http.pages[GREYNOISE.format(ip=ip)] = (200, {"ip": ip, "noise": True, "riot": False, "classification": "unknown"})
    http.pages[INTERNETDB.format(ip=ip)] = (
        200,
        {"ip": ip, "ports": [443], "hostnames": ["www.example.org"], "vulns": []},
    )

    def factory(self: object) -> object:
        return lambda info: PluginContext(config={}, secrets={}, timeout_seconds=5, user_agent="test", http=http)

    monkeypatch.setattr(_plugins_runtime.Runtime, "context_factory", factory)
    return http


def test_collect_links_listings_to_the_list_kept_as_evidence(
    run: Run, run_json, threat: FakeHttp, isolated: Path
) -> None:  # type: ignore[no-untyped-def]
    scope = ["-n", "Threat check", "-p", "Synthetic engagement, written authorization", "-t", "ip:203.0.113.7"]
    assert run("investigation", "create", *scope).exit_code == 0
    code, report = run_json("collect", "1")
    assert code == 0 and report["failed"] == 0, report
    assert sorted(r["plugin"] for r in report["runs"]) == ["greynoise", "internetdb", "threat-feeds"]
    _code, items = run_json("observations", "list", "1")
    listed = {i["value"] for i in items if i["type"] == "threat.listed"}
    assert listed == {"Feodo Tracker botnet C2 (abuse.ch)", "Spamhaus DROP (IPv4)"}
    with closing(sqlite3.connect(isolated / "data" / "veltrix.db")) as db:
        links = db.execute(
            "select type, evidence_id is not null from observations where plugin = 'threat-feeds'"
        ).fetchall()
    assert len(links) == 4 and all(linked for _type, linked in links)
    _code, kept = run_json("evidence", "list", "1")
    assert {e["locator"] for e in kept} >= {feed.url for feed in FEEDS if feed.id != "openphish"}
    _code, relations = run_json("relations", "list", "1")
    names = {(r["relation"], r["target"]) for r in relations}
    assert ("listed_in", "threat_list:Feodo Tracker botnet C2 (abuse.ch)") in names
    assert ("hostname_seen", "domain:www.example.org") in names
    assert run("evidence", "verify", "1").exit_code == 0
    assert "an absent one is not proven harmless" in run("report", "1", "-F", "md").stdout
