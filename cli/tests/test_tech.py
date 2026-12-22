"""Lot 5: direct contact authorized by the scope, web technologies, TLS certificates. Synthetic data only."""

import hashlib
import socket
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from conftest import SCOPE, Run
from fakes import NOW, DirectPlugin, EchoPlugin, FakeHttp, FakeTls, SneakyPlugin, certificate, entry_points
from veltrix_cli.commands import _plugins_runtime
from veltrix_cli.domain.scope import Method, Scope
from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import NetworkError
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.net import HttpResponse, SafeHttpClient, SafeTlsClient, TlsInfo
from veltrix_cli.plugins import registry
from veltrix_cli.plugins.base import PluginContext
from veltrix_cli.plugins.builtin import tls_cert, web_tech
from veltrix_cli.services.evidence import http_message
from veltrix_cli.services.guard import ScopedHttp, ScopedTls, guarded

HEADERS = (
    ("server", "nginx/1.25.3"),
    ("x-powered-by", "PHP/8.2.1"),
    ("content-type", "text/html; charset=utf-8"),
    ("set-cookie", "PHPSESSID=s3cr3t-session-value; Path=/; Secure; HttpOnly; SameSite=Lax"),
    ("set-cookie", "theme=dark"),
    ("strict-transport-security", "max-age=31536000"),
    ("x-content-type-options", "nosniff"),
)
PAGE = (
    b"<html><head><title>Example &amp; Co</title>"
    b'<meta name="generator" content="WordPress 6.4.2">'
    b'<script src="/wp-content/themes/x/jquery-3.7.1.min.js"></script></head><body>hello</body></html>'
)


def page(status: int = 200, headers: tuple[tuple[str, str], ...] = HEADERS, body: bytes = PAGE) -> HttpResponse:
    return HttpResponse("https://example.org/", status, None, body, "text/html", headers)


def by_type(observations: list, kind: str) -> dict:  # type: ignore[type-arg]
    return {o.value: o for o in observations if o.type == kind}


def test_web_analysis_detects_technologies_with_their_signal() -> None:
    found = web_tech.analyse(page(), NOW)
    tech = by_type(found, "web.technology")
    assert set(tech) == {"nginx", "PHP", "WordPress", "jQuery"}
    assert tech["nginx"].extra == {"category": "web server", "version": "1.25.3", "signal": "server: nginx/1.25.3"}
    assert tech["PHP"].confidence == 0.6 and tech["PHP"].extra["version"] == "8.2.1"  # the header beats the cookie
    assert tech["WordPress"].extra["version"] == "6.4.2" and tech["WordPress"].confidence == 0.6  # generator tag
    assert tech["jQuery"].confidence == 0.3 and "pattern" in (tech["jQuery"].confidence_reason or "")
    assert all(o.method == "direct" and o.source_url == "https://example.org/" for o in found)
    assert by_type(found, "web.title").keys() == {"Example & Co"}
    assert by_type(found, "web.response").keys() == {"HTTP 200"}


def test_web_analysis_keeps_cookie_names_never_values() -> None:
    found = web_tech.analyse(page(), NOW)
    cookies = by_type(found, "web.cookie")
    assert cookies["PHPSESSID"].extra == {"secure": True, "httponly": True, "samesite": "Lax"}
    assert cookies["theme"].extra == {"secure": False, "httponly": False, "samesite": None}
    assert "s3cr3t" not in repr(found)


def test_web_analysis_reports_protective_headers_present_and_absent() -> None:
    headers = by_type(web_tech.analyse(page(), NOW), "web.security_header")
    assert "strict-transport-security: present" in headers
    assert headers["strict-transport-security: present"].extra == {"value": "max-age=31536000"}
    assert "content-security-policy: absent" in headers and "x-frame-options: absent" in headers
    assert len(headers) == len(web_tech.SECURITY_HEADERS)


def test_web_analysis_records_a_redirect_it_did_not_follow() -> None:
    response = page(301, (("location", "https://www.example.org/"),), b"")
    found = web_tech.analyse(response, NOW)
    assert by_type(found, "web.redirect")["https://www.example.org/"].extra["followed"] is False
    assert not by_type(found, "web.technology") and not by_type(found, "web.title")


def test_page_evidence_has_cookie_values_replaced() -> None:
    original = http_message(page(), redact_cookies=False)
    stored = http_message(page(), redact_cookies=True)
    assert b"s3cr3t-session-value" in original and b"s3cr3t" not in stored
    assert b"set-cookie: PHPSESSID=<redacted>; Path=/; Secure; HttpOnly; SameSite=Lax" in stored
    assert stored.endswith(PAGE) and stored.startswith(b"HTTP 200\r\nx-veltrix-url: https://example.org/\r\n")


def tls_info(der: bytes, *, trusted: bool = True, error: str | None = None) -> TlsInfo:
    return TlsInfo("example.org", "192.0.2.10", "TLSv1.3", "TLS_AES_128_GCM_SHA256", trusted, error, der)


def test_tls_analysis_of_a_synthetic_certificate() -> None:
    der = certificate()
    found = tls_cert.analyse(tls_info(der, trusted=False, error="self-signed certificate"), NOW)
    cert = by_type(found, "tls.certificate")[hashlib.sha256(der).hexdigest()]
    assert cert.valid_until == datetime(2027, 3, 1, tzinfo=UTC)
    assert cert.extra | {"days_left": None} == {
        "evidence_locator": "tls://example.org:443",
        "subject": "example.org",
        "issuer": "Synthetic Test CA",
        "serial": "1234abcd",
        "not_before": "2026-12-01T00:00:00+00:00",
        "not_after": "2027-03-01T00:00:00+00:00",
        "days_left": None,
        "key": "EC secp256r1",
        "signature": "sha256",
        "self_issued": True,
        "names": 3,
        "ip_addresses": 1,
    }
    assert cert.extra["days_left"] == 68
    trust = by_type(found, "tls.trust")["untrusted"]
    assert trust.extra["reason"] == "self-signed certificate" and trust.confidence == 0.6
    assert set(by_type(found, "tls.san")) == {"*.example.org", "example.org", "www.example.org"}
    assert by_type(found, "tls.protocol")["TLSv1.3"].extra["cipher"] == "TLS_AES_128_GCM_SHA256"
    assert set(by_type(found, "tls.issuer")) == {"Synthetic Test CA"}
    assert all(o.method == "direct" for o in found)


def test_tls_analysis_refuses_an_unreadable_certificate() -> None:
    with pytest.raises(NetworkError, match="cannot be read"):
        tls_cert.analyse(tls_info(b"not a certificate"), NOW)


SCOPE_OBJ = Scope(
    owner="analyst",
    purpose="Engagement ENG-2026-014, written authorization",
    expires_at=datetime(2027, 1, 1, tzinfo=UTC),
    targets=(Target(TargetType.DOMAIN, "example.org"), Target(TargetType.CIDR, "203.0.113.0/24")),
    methods=frozenset({Method.PASSIVE, Method.DIRECT}),
)


def test_scope_hosts() -> None:
    assert SCOPE_OBJ.allows_host("example.org") and SCOPE_OBJ.allows_host("203.0.113.7")
    assert not SCOPE_OBJ.allows_host("www.example.org") and not SCOPE_OBJ.allows_host("rdap.example")


def test_guard_keeps_passive_plugins_away_from_targets() -> None:
    http = ScopedHttp(FakeHttp(pages={"https://rdap.example/x": (200, {})}), SCOPE_OBJ, direct=False)
    assert http.get_json("https://rdap.example/x").status == 200
    with pytest.raises(NetworkError, match="it is a target"):
        http.get_json("https://example.org/api")
    with pytest.raises(NetworkError, match="only a direct plugin"):
        http.get_page("https://example.org/")


def test_guard_keeps_direct_plugins_inside_the_scope() -> None:
    http = ScopedHttp(FakeHttp(web={"https://example.org/": page()}), SCOPE_OBJ, direct=True)
    assert http.get_page("https://example.org/").status == 200
    with pytest.raises(NetworkError, match="not a target of the scope"):
        http.get_page("https://www.example.org/")
    tls = ScopedTls(FakeTls({"example.org": tls_info(b"")}), SCOPE_OBJ)
    with pytest.raises(NetworkError, match="not a target of the scope"):
        tls.probe("other.example")


def test_guarded_context_gives_tls_to_authorized_direct_plugins_only() -> None:
    base = PluginContext(config={}, secrets={}, timeout_seconds=5, user_agent="t", http=FakeHttp(), tls=FakeTls())
    passive_only = Scope(
        owner="analyst", purpose=SCOPE_OBJ.purpose, expires_at=SCOPE_OBJ.expires_at, targets=SCOPE_OBJ.targets
    )
    assert guarded(base, SCOPE_OBJ, "direct").tls is not None
    assert guarded(base, SCOPE_OBJ, "passive").tls is None
    assert guarded(base, passive_only, "direct").tls is None


PUBLIC = {"example.org": ["93.184.215.14"], "www.example.org": ["93.184.215.14"], "inside.example": ["10.1.2.3"]}


def http_client(handler) -> SafeHttpClient:  # type: ignore[no-untyped-def]
    return SafeHttpClient(
        timeout=5,
        user_agent="test",
        min_interval=0,
        resolve=lambda host: PUBLIC[host],
        transport=httpx.MockTransport(handler),
    )


def test_get_page_returns_status_headers_and_body_as_received() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert "text/html" in request.headers["accept"]
        return httpx.Response(404, headers={"server": "nginx", "content-type": "text/html"}, content=b"<p>no</p>")

    response = http_client(handler).get_page("https://example.org/")
    assert (response.status, response.body, response.media_type) == (404, b"<p>no</p>", "text/html")
    assert ("server", "nginx") in response.headers


def test_a_redirect_to_a_refused_host_is_returned_not_followed() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(301, headers={"location": "https://www.example.org/"})

    response = http_client(handler).get_page("https://example.org/", allow_host=lambda host: host == "example.org")
    assert response.status == 301 and calls == ["https://example.org/"]
    with pytest.raises(NetworkError, match="outside what this plugin may reach"):
        http_client(handler).get_page("https://www.example.org/", allow_host=lambda host: host == "example.org")


def test_tls_client_refuses_non_public_addresses_before_connecting() -> None:
    def connect(address: tuple[str, int], timeout: float) -> socket.socket:
        raise AssertionError("must not connect")

    client = SafeTlsClient(timeout=5, min_interval=0, resolve=lambda host: PUBLIC[host], connect=connect)
    for host in ("inside.example", "127.0.0.1", "10.0.0.1"):
        with pytest.raises(NetworkError, match="non-public"):
            client.probe(host)


def test_tls_client_connects_to_the_checked_address() -> None:
    seen: list[tuple[str, int]] = []

    def connect(address: tuple[str, int], timeout: float) -> socket.socket:
        seen.append(address)
        raise ConnectionRefusedError

    client = SafeTlsClient(timeout=5, min_interval=0, resolve=lambda host: PUBLIC[host], connect=connect)
    with pytest.raises(NetworkError, match=r"cannot connect to example\.org on port 443"):
        client.probe("example.org")
    assert seen == [("93.184.215.14", 443)]


@pytest.fixture
def direct(monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    points = entry_points(EchoPlugin, DirectPlugin, SneakyPlugin)
    monkeypatch.setattr(registry, "entry_points", lambda group: points)
    clients: dict[str, object] = {
        "http": FakeHttp(web={"https://example.org/": page()}),
        "tls": FakeTls({"example.org": tls_info(certificate())}),
    }

    def factory(self: object) -> object:
        def build(info: registry.PluginInfo) -> PluginContext:
            return PluginContext(
                config={},
                secrets={},
                timeout_seconds=5,
                user_agent="test",
                http=clients["http"],  # type: ignore[arg-type]
                tls=clients["tls"] if info.method == "direct" else None,  # type: ignore[arg-type]
            )

        return build

    monkeypatch.setattr(_plugins_runtime.Runtime, "context_factory", factory)
    return clients


def test_a_passive_scope_skips_direct_plugins(run: Run, run_json, direct: dict) -> None:  # type: ignore[no-untyped-def, type-arg]
    assert run("investigation", "create", *SCOPE).exit_code == 0
    result = run("collect", "1", "-p", "echo")
    assert result.exit_code == 0
    assert run_json("investigation", "show", "1")[1]["methods"] == ["passive"]
    assert direct["http"].asked == [] and direct["tls"].asked == []  # type: ignore[attr-defined]


def test_naming_a_direct_plugin_in_a_passive_scope_is_refused_and_audited(run: Run, run_json, direct: dict) -> None:  # type: ignore[no-untyped-def, type-arg]
    assert run("investigation", "create", *SCOPE).exit_code == 0
    result = run("collect", "1", "-p", "direct-probe")
    assert result.exit_code == ExitCode.VALIDATION
    assert "authorizes passive collection only" in result.output and "--allow-direct" in result.output
    events = run_json("audit", "list")[1]  # newest first
    assert events[0]["action"] == "collection.refused" and events[0]["details"] == {"reason": "method"}
    assert direct["http"].asked == []  # type: ignore[attr-defined]


def test_an_authorized_scope_runs_direct_plugins(run: Run, run_json, direct: dict, isolated: Path) -> None:  # type: ignore[no-untyped-def, type-arg]
    assert run("investigation", "create", *SCOPE, "--allow-direct").exit_code == 0
    assert run_json("investigation", "show", "1")[1]["methods"] == ["direct", "passive"]
    assert run("collect", "1", "-p", "direct-probe", "-t", "example.org").exit_code == 0
    observations = run_json("observations", "list", "1")[1]
    assert {(o["type"], o["method"]) for o in observations} == {("test.page", "direct"), ("test.tls", "direct")}
    kinds = sorted(e["kind"] for e in run_json("evidence", "list", "1")[1])
    assert kinds == ["http", "tls"]
    tls = next(e for e in run_json("evidence", "list", "1")[1] if e["kind"] == "tls")
    assert tls["locator"] == "tls://example.org:443" and tls["media_type"] == "application/pkix-cert"


def test_a_passive_plugin_reaching_for_a_target_fails_its_run(run: Run, run_json, direct: dict) -> None:  # type: ignore[no-untyped-def, type-arg]
    assert run("investigation", "create", *SCOPE, "--allow-direct").exit_code == 0
    result = run("collect", "1", "-p", "sneaky", "-t", "example.org")
    assert result.exit_code == ExitCode.COLLECTION_FAILED
    runs = run_json("runs", "list", "1")[1]
    assert "it is a target" in runs[0]["error"]
