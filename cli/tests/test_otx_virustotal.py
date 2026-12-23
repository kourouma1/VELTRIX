"""AlienVault OTX and VirusTotal: keyed lookups, the key in a header only and never kept. Synthetic data only."""

import json
from importlib.metadata import EntryPoint
from pathlib import Path

import httpx
import pytest

from conftest import Run
from fakes import FakeHttp
from veltrix_cli.commands import _plugins_runtime
from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import ConfigError, NetworkError
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.net import SafeHttpClient
from veltrix_cli.plugins import registry
from veltrix_cli.plugins.base import HealthStatus, PluginContext
from veltrix_cli.plugins.builtin import otx, virustotal
from veltrix_cli.plugins.builtin.otx import OtxPlugin
from veltrix_cli.plugins.builtin.virustotal import VirusTotalPlugin
from veltrix_cli.services.evidence import Recorder, RecordingHttp

OTX_KEY = "synthetic-otx-key-0123456789abcdef"  # not real keys
VT_KEY = "synthetic-vt-key-0123456789abcdef"
SECRETS = {"otx_api_key": OTX_KEY, "virustotal_api_key": VT_KEY}

IP = Target(TargetType.IP, "203.0.113.7")
DOMAIN = Target(TargetType.DOMAIN, "example.org")


def context(http: FakeHttp, secrets: dict[str, str] | None = None) -> PluginContext:
    return PluginContext(
        config={}, secrets=SECRETS if secrets is None else secrets, timeout_seconds=5, user_agent="t", http=http
    )


def client(handler: object, sleep: object = None) -> SafeHttpClient:
    return SafeHttpClient(
        timeout=5,
        user_agent="test",
        min_interval=0,
        resolve=lambda h: ["93.184.215.14"],
        transport=httpx.MockTransport(handler),  # type: ignore[arg-type]
        **({"sleep": sleep} if sleep else {}),  # type: ignore[arg-type]
    )


# -- the HTTP client ----------------------------------------------------------------------------


def test_get_json_sends_the_key_header_and_refuses_reserved_headers() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    http = client(handler)
    response = http.get_json("https://api.example/v1/x", headers={"x-apikey": VT_KEY})
    assert response.status == 200 and seen[0].headers["x-apikey"] == VT_KEY
    assert seen[0].headers["user-agent"] == "test"
    for headers in ({"User-Agent": "spoof"}, {"Host": "other.example"}, {"x-apikey": "a\r\nX-Injected: 1"}):
        with pytest.raises(NetworkError, match="refused"):
            http.get_json("https://api.example/v1/x", headers=headers)
    assert len(seen) == 1


def test_a_request_with_a_key_never_follows_a_redirect() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(302, headers={"Location": "https://elsewhere.example/steal"})

    http = client(handler)
    assert http.get_json("https://api.example/v1/x", headers={"x-apikey": VT_KEY}).status == 302
    assert seen == ["https://api.example/v1/x"]


def test_virustotal_requests_are_spaced_by_host() -> None:
    waits: list[float] = []
    http = client(lambda request: httpx.Response(200, json={}), sleep=waits.append)
    http.get_json("https://www.virustotal.com/api/v3/domains/example.org", headers={"x-apikey": VT_KEY})
    http.get_json("https://www.virustotal.com/api/v3/domains/example.net", headers={"x-apikey": VT_KEY})
    http.get_json("https://api.example/v1/x")
    assert len(waits) == 1 and 14 < waits[0] <= 15


# -- the shared key handling --------------------------------------------------------------------


@pytest.mark.parametrize("plugin", [OtxPlugin(), VirusTotalPlugin()])
def test_without_a_valid_key_nothing_is_sent(plugin: OtxPlugin | VirusTotalPlugin) -> None:
    http = FakeHttp()
    with pytest.raises(ConfigError, match="key is missing"):
        plugin.validate(IP, context(http, {}))
    with pytest.raises(ConfigError, match="not valid"):
        plugin.validate(IP, context(http, {plugin.required_configuration[0]: "a b"}))
    assert plugin.health_check(context(http, {})).status is HealthStatus.UNAVAILABLE
    assert http.asked == []


@pytest.mark.parametrize(
    ("status", "message"),
    [(401, "refused the key"), (403, "refused the key"), (429, "quota"), (301, "redirect"), (500, "HTTP 500")],
)
def test_refusals_are_explained(status: int, message: str) -> None:
    url, _page = virustotal.endpoint(DOMAIN)
    http = FakeHttp(pages={url: (status, None)})
    with pytest.raises(NetworkError, match=message):
        VirusTotalPlugin().execute(DOMAIN, context(http))
    health = VirusTotalPlugin().health_check(
        context(FakeHttp(pages={f"{virustotal.BASE}/domains/example.com": (status, None)}))
    )
    assert health.status is HealthStatus.UNAVAILABLE


# -- AlienVault OTX -----------------------------------------------------------------------------


def pulse(n: int, **fields: object) -> dict[str, object]:
    return {
        "id": f"{n:024x}",
        "name": f"Synthetic campaign {n}",
        "created": "2026-03-01T10:00:00",
        "modified": "2026-03-02T10:00:00",
        "TLP": "white",
        "author": {"username": "someone"},
        "description": "free text written by a member",
        "tags": ["phishing", "phishing"],
        **fields,
    }


OTX_ANSWER = {
    "indicator": "203.0.113.7",
    "type": "IPv4",
    "whois": "https://example.org/whois",
    "validation": [],
    "pulse_info": {
        "count": 2,
        "pulses": [
            pulse(
                1, malware_families=[{"id": "AgentTesla", "display_name": "AgentTesla"}], attack_ids=[{"id": "T1566"}]
            ),
            pulse(2, adversary="Synthetic Actor", malware_families=["AgentTesla"], attack_ids=[{"id": "T1071"}]),
        ],
    },
}


@pytest.mark.parametrize(
    ("target", "path"),
    [
        (IP, "IPv4/203.0.113.7"),
        (Target(TargetType.IP, "2001:db8::7"), "IPv6/2001%3Adb8%3A%3A7"),
        (DOMAIN, "domain/example.org"),
        (Target(TargetType.DOMAIN, "www.example.org"), "hostname/www.example.org"),
        (Target(TargetType.URL, "https://example.org/a?b=1"), "url/https%3A%2F%2Fexample.org%2Fa%3Fb%3D1"),
    ],
)
def test_otx_asks_the_right_indicator_section(target: Target, path: str) -> None:
    assert otx.endpoint(target) == f"{otx.BASE}/{path}/general"


def test_otx_pulses_families_and_techniques_are_low_confidence_leads() -> None:
    url = otx.endpoint(IP)
    http = FakeHttp(pages={url: (200, OTX_ANSWER)})
    observations = OtxPlugin().execute(IP, context(http))
    assert http.got == [{"X-OTX-API-KEY": OTX_KEY}]
    by_type: dict[str, list[str]] = {}
    for o in observations:
        by_type.setdefault(o.type, []).append(o.value)
        assert o.source == "otx" and o.source_url == url and o.confidence <= 0.6
    assert by_type == {
        "otx.pulse": ["Synthetic campaign 1", "Synthetic campaign 2"],
        "otx.malware": ["AgentTesla"],
        "otx.attack": ["T1071", "T1566"],
    }
    second = next(o for o in observations if o.value == "Synthetic campaign 2")
    assert second.extra["adversary"] == "Synthetic Actor" and second.extra["tags"] == ["phishing"]
    assert second.extra["link"] == f"https://otx.alienvault.com/pulse/{2:024x}"
    assert "not a verdict" in second.confidence_reason


def test_otx_benign_validation_and_absence_are_kept() -> None:
    url = otx.endpoint(DOMAIN)
    answer = {
        "validation": [{"source": "alexa", "message": "Alexa rank: 12"}],
        "pulse_info": {"count": 0, "pulses": []},
    }
    observations = OtxPlugin().execute(DOMAIN, context(FakeHttp(pages={url: (200, answer)})))
    assert [(o.type, o.value) for o in observations] == [
        ("otx.benign", "Alexa rank: 12"),
        ("otx.not_listed", "no pulse"),
    ]
    assert "proves nothing" in observations[1].confidence_reason
    refused = OtxPlugin().execute(DOMAIN, context(FakeHttp(pages={url: (400, None)})))
    assert [o.type for o in refused] == ["otx.not_listed"]


def test_otx_families_of_a_benign_indicator_are_not_findings() -> None:
    url = otx.endpoint(DOMAIN)
    answer = {**OTX_ANSWER, "validation": [{"source": "whitelist", "message": "Whitelisted domain example.org"}]}
    observations = OtxPlugin().execute(DOMAIN, context(FakeHttp(pages={url: (200, answer)})))
    assert [o.type for o in observations] == ["otx.benign", "otx.pulse", "otx.pulse"]
    assert all("not kept as findings" in o.confidence_reason for o in observations[1:])
    assert observations[1].extra["malware_families"] == ["AgentTesla"]  # still visible on the pulse


def test_otx_families_are_ranked_by_pulses_and_capped() -> None:
    url = otx.endpoint(IP)
    pulses = [pulse(n, malware_families=["Common", f"Rare{n:02d}"]) for n in range(40)]
    observations = OtxPlugin().execute(IP, context(FakeHttp(pages={url: (200, {"pulse_info": {"pulses": pulses}})})))
    families = [o for o in observations if o.type == "otx.malware"]
    assert len(families) == otx.MAX_TAGS and families[0].value == "Common" and families[0].extra == {"pulses": 40}


def test_otx_health_checks_the_key_on_the_account_page() -> None:
    plugin = OtxPlugin()
    assert plugin.health_check(context(FakeHttp(pages={otx.ME: (403, None)}))).status is HealthStatus.UNAVAILABLE
    assert plugin.health_check(context(FakeHttp(pages={otx.ME: (200, {"username": "x"})}))).status is HealthStatus.OK


def test_otx_keeps_at_most_fifty_pulses() -> None:
    url = otx.endpoint(IP)
    answer = {"pulse_info": {"pulses": [pulse(n) for n in range(80)]}}
    observations = OtxPlugin().execute(IP, context(FakeHttp(pages={url: (200, answer)})))
    assert sum(o.type == "otx.pulse" for o in observations) == otx.MAX_PULSES


def test_otx_evidence_keeps_the_pulse_fields_only_and_never_the_key() -> None:
    url = otx.endpoint(IP)
    recorder = Recorder()
    plugin = OtxPlugin()
    RecordingHttp(FakeHttp(pages={url: (200, OTX_ANSWER)}), recorder, plugin.redact_evidence).get_json(
        url, headers={"X-OTX-API-KEY": OTX_KEY}
    )
    [item] = recorder.items
    assert OTX_KEY.encode() not in item.body
    kept = json.loads(item.body)
    assert set(kept["pulse_info"]["pulses"][0]) <= set(otx.KEEP_PULSE)
    assert b"someone" not in item.body and b"free text" not in item.body and b"whois" not in item.body
    assert plugin.redact_evidence(url, b"not json") == b"not json"


# -- VirusTotal ---------------------------------------------------------------------------------


VT_ANSWER = {
    "data": {
        "id": "example.org",
        "type": "domain",
        "attributes": {
            "last_analysis_date": 1767225600,
            "last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 60, "undetected": 7, "timeout": 0},
            "last_analysis_results": {
                "EngineB": {"category": "malicious", "result": "phishing"},
                "EngineA": {"category": "suspicious", "result": None},
                "EngineC": {"category": "harmless", "result": "clean"},
                "EngineD": {"category": "malicious", "result": "malware"},
            },
            "categories": {"VendorA": "Phishing", "VendorB": "phishing", "VendorC": "Business"},
            "reputation": -12,
            "total_votes": {"harmless": 1, "malicious": 9},
            "tags": ["synthetic"],
            "whois": "Registrant Name: Jane Synthetic\nRegistrant Email: jane@example.org",
            "last_https_certificate": {"subject": {"CN": "example.org"}},
        },
    }
}


def test_virustotal_url_identifier_is_unpadded_base64url() -> None:
    assert virustotal.url_id("https://example.org/") == "aHR0cHM6Ly9leGFtcGxlLm9yZy8"
    api, page = virustotal.endpoint(Target(TargetType.URL, "https://example.org/"))
    assert api.endswith("/urls/aHR0cHM6Ly9leGFtcGxlLm9yZy8") and page.endswith("/url/aHR0cHM6Ly9leGFtcGxlLm9yZy8")
    assert virustotal.endpoint(IP)[0] == f"{virustotal.BASE}/ip_addresses/203.0.113.7"


def test_virustotal_detections_engines_categories_and_reputation() -> None:
    url, page = virustotal.endpoint(DOMAIN)
    http = FakeHttp(pages={url: (200, VT_ANSWER)})
    observations = VirusTotalPlugin().execute(DOMAIN, context(http))
    assert http.got == [{"x-apikey": VT_KEY}]
    values = [(o.type, o.value) for o in observations]
    assert values == [
        ("virustotal.detections", "2 malicious, 1 suspicious of 70 engines"),
        ("virustotal.engine", "EngineA: suspicious"),
        ("virustotal.engine", "EngineB: phishing"),
        ("virustotal.engine", "EngineD: malware"),
        ("virustotal.category", "business"),
        ("virustotal.category", "phishing"),
        ("virustotal.reputation", "-12"),
    ]
    detections = observations[0]
    assert detections.extra["link"] == page and detections.extra["last_analysis"] == "2026-01-01T00:00:00+00:00"
    assert "false positives" in detections.confidence_reason
    assert observations[-1].extra == {"votes_harmless": 1, "votes_malicious": 9}
    assert all(o.confidence <= 0.6 for o in observations)


def test_virustotal_unknown_is_reported_and_nothing_is_submitted() -> None:
    target = Target(TargetType.URL, "https://example.org/never-seen")
    url, page = virustotal.endpoint(target)
    http = FakeHttp(pages={url: (404, None)})
    [absent] = VirusTotalPlugin().execute(target, context(http))
    assert absent.type == "virustotal.not_found" and absent.extra["link"] == page
    assert "nothing was submitted" in absent.confidence_reason
    assert http.asked == [url] and http.sent == []  # one lookup, no POST


def test_virustotal_evidence_drops_whois_and_clean_engines() -> None:
    url, _page = virustotal.endpoint(DOMAIN)
    recorder = Recorder()
    plugin = VirusTotalPlugin()
    RecordingHttp(FakeHttp(pages={url: (200, VT_ANSWER)}), recorder, plugin.redact_evidence).get_json(
        url, headers={"x-apikey": VT_KEY}
    )
    [item] = recorder.items
    assert VT_KEY.encode() not in item.body and b"Jane" not in item.body and b"certificate" not in item.body
    attributes = json.loads(item.body)["data"]["attributes"]
    assert set(attributes["last_analysis_results"]) == {"EngineA", "EngineB", "EngineD"}
    assert attributes["reputation"] == -12


# -- through collect ----------------------------------------------------------------------------


SCOPE = ["-n", "Keyed lookups", "-p", "Synthetic engagement, written authorization", "-t", "domain:example.org"]


@pytest.fixture
def keyed(monkeypatch: pytest.MonkeyPatch) -> FakeHttp:
    classes = (OtxPlugin, VirusTotalPlugin)
    points = [EntryPoint(c.name, f"{c.__module__}:{c.__name__}", registry.GROUP) for c in classes]
    monkeypatch.setattr(registry, "entry_points", lambda group: points)
    http = FakeHttp(pages={otx.endpoint(DOMAIN): (200, OTX_ANSWER), virustotal.endpoint(DOMAIN)[0]: (200, VT_ANSWER)})

    def factory(self: object) -> object:
        return lambda info: PluginContext(config={}, secrets=SECRETS, timeout_seconds=5, user_agent="t", http=http)

    monkeypatch.setattr(_plugins_runtime.Runtime, "context_factory", factory)
    return http


def test_without_the_secrets_the_plugins_are_skipped_and_refused_by_name(run: Run, keyed: FakeHttp) -> None:
    assert run("investigation", "create", *SCOPE).exit_code == 0
    result = run("collect", "1")
    assert "otx (otx_api_key)" in result.output and "virustotal (virustotal_api_key)" in result.output
    refused = run("collect", "1", "-p", "virustotal")
    assert refused.exit_code == ExitCode.CONFIG and "config secret set virustotal_api_key" in refused.output
    assert keyed.asked == []


def test_with_the_secrets_the_findings_are_stored_and_the_keys_kept_nowhere(  # type: ignore[no-untyped-def]
    run: Run, run_json, keyed: FakeHttp, isolated: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VELTRIX_SECRET_OTX_API_KEY", OTX_KEY)
    monkeypatch.setenv("VELTRIX_SECRET_VIRUSTOTAL_API_KEY", VT_KEY)
    assert run("investigation", "create", *SCOPE).exit_code == 0
    code, report = run_json("collect", "1")
    assert code == 0 and report["failed"] == 0, report
    _code, observations = run_json("observations", "list", "1")
    types = {o["type"] for o in observations}
    assert {"otx.pulse", "otx.malware", "virustotal.detections", "virustotal.engine"} <= types
    _code, relations = run_json("relations", "list", "1")
    assert any(r["relation"] == "reported_for_malware" for r in relations)
    assert run("evidence", "verify", "1").exit_code == 0
    stored = [p for p in isolated.rglob("*") if p.is_file()]
    assert stored and all(k.encode() not in p.read_bytes() for p in stored for k in (OTX_KEY, VT_KEY))
