from importlib.metadata import EntryPoint
from typing import ClassVar

import pytest

from conftest import Run
from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.plugins import registry
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext


class FakeDnsPlugin(Plugin):
    """Synthetic plugin used only by the tests; it collects nothing."""

    name: ClassVar[str] = "fake-dns"
    version: ClassVar[str] = "0.0.1"
    description: ClassVar[str] = "Test double"
    author: ClassVar[str] = "tests"
    module: ClassVar[str] = "domain"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.DOMAIN})

    def validate(self, target: Target, context: PluginContext) -> None:
        return None

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        return []

    def health_check(self, context: PluginContext) -> Health:
        return Health(HealthStatus.OK, "fine")


class NotAPlugin:
    pass


POINTS = [
    EntryPoint("fake-dns", f"{__name__}:FakeDnsPlugin", registry.GROUP),
    EntryPoint("broken", f"{__name__}:NotAPlugin", registry.GROUP),
    EntryPoint("missing", "veltrix_tests_nowhere:Plugin", registry.GROUP),
]


@pytest.fixture
def fake_plugins(monkeypatch: pytest.MonkeyPatch) -> None:
    original = registry.discover
    monkeypatch.setattr(registry, "entry_points", lambda group: POINTS if group == registry.GROUP else [])
    assert original is registry.discover


def test_discover_reports_failures() -> None:
    plugins, failures = registry.discover([], POINTS)
    assert [p.name for p in plugins] == ["fake-dns"]
    assert plugins[0].supported_targets == ("domain",)
    assert len(failures) == 2


def test_disabled_plugins() -> None:
    plugins, _ = registry.discover(["fake-dns"], POINTS)
    assert plugins[0].enabled is False


def test_plugin_commands(run: Run, run_json, fake_plugins: None) -> None:  # type: ignore[no-untyped-def]
    code, data = run_json("plugins", "list")
    assert code == 0
    assert [p["name"] for p in data["plugins"]] == ["fake-dns"]
    assert len(data["failures"]) == 2
    assert run_json("plugins", "info", "fake-dns")[1]["module"] == "domain"
    assert run("plugins", "info", "nope").exit_code == ExitCode.NOT_FOUND

    modules = {m["name"]: m for m in run_json("modules", "list")[1]}
    assert modules["domain"]["status"] == "available"
    assert modules["ip"]["status"] == "not implemented"

    assert run("plugins", "disable", "fake-dns").exit_code == 0
    assert "already disabled" in run("plugins", "disable", "fake-dns").stderr
    assert run_json("plugins", "info", "fake-dns")[1]["enabled"] is False
    assert run_json("modules", "info", "domain")[1]["status"] == "not implemented"
    assert run("plugins", "enable", "fake-dns").exit_code == 0
    assert run_json("plugins", "info", "fake-dns")[1]["enabled"] is True


def test_builtin_plugins_provide_their_modules(run_json) -> None:  # type: ignore[no-untyped-def]
    code, data = run_json("modules", "list")
    assert code == 0 and len(data) == 12
    available = {m["name"]: m["plugins"] for m in data if m["status"] == "available"}
    assert available == {
        "domain": ["ct-subdomains", "dns-records", "rdap-domain", "tls-cert"],
        "email": ["email-auth"],
        "ip": ["internetdb", "rdap-ip", "reverse-dns"],
        "threat": ["greynoise", "otx", "threat-feeds", "threatfox", "urlhaus", "virustotal"],
        "people": ["username-presence", "username-sites"],
        "social": ["identity-links"],
        "image": ["image-meta"],
        "document": ["document-meta"],
        "geo": ["image-gps"],
        "technology": ["web-tech"],
        "relationship": ["veltrix relations"],
        "reporting": ["veltrix report"],
    }
    assert run_json("modules", "info", "nope")[0] == ExitCode.NOT_FOUND


def test_doctor(run: Run, run_json, isolated) -> None:  # type: ignore[no-untyped-def]
    code, data = run_json("doctor")
    assert code == 0
    statuses = {c["check"]: c["status"] for c in data["checks"]}
    assert statuses["python"] == "ok"
    assert statuses["configuration"] == "warn"
    assert statuses["database"] == "warn"
    assert run("db", "upgrade").exit_code == 0
    assert run_json("db", "status")[1]["state"] == "up to date"
    assert {c["check"]: c["status"] for c in run_json("doctor")[1]["checks"]}["database"] == "ok"


def test_doctor_fails_on_readable_secrets(run: Run, isolated) -> None:  # type: ignore[no-untyped-def]
    assert run("config", "secret", "set", "shodan_api_key", "--stdin", stdin="synthetic\n").exit_code == 0
    (isolated / "config" / "config.yaml").chmod(0o644)
    result = run("doctor")
    assert result.exit_code == ExitCode.CHECK_FAILED


def test_version(run: Run, run_json) -> None:  # type: ignore[no-untyped-def]
    code, data = run_json("version")
    assert code == 0 and data["name"] == "veltrix"
    assert run("version").stdout.startswith("veltrix ")


def test_usage_errors(run: Run) -> None:
    assert run("investigation", "create", "--bogus").exit_code == ExitCode.USAGE
    assert run("--output", "xml", "version").exit_code == ExitCode.USAGE
