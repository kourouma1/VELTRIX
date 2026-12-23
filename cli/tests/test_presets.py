import pytest

from conftest import Run
from fakes import DirectPlugin, EchoPlugin, GarbagePlugin, entry_points
from veltrix_cli.config.model import Preset
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.plugins import registry
from veltrix_cli.services import presets

SCOPE = ["investigation", "create", "-n", "Preset test", "-p", "Engagement ENG-3, written authorization"]
SCOPE += ["-t", "example.org", "-t", "198.51.100.7"]


@pytest.fixture
def plugins(monkeypatch: pytest.MonkeyPatch) -> None:
    points = entry_points(EchoPlugin, GarbagePlugin, DirectPlugin)
    monkeypatch.setattr(registry, "entry_points", lambda group: points)


def test_builtin_presets_name_real_plugins_and_modules() -> None:
    found, failures = registry.discover([])
    assert failures == []
    installed = {p.name for p in found}
    for name, preset in presets.BUILTIN.items():
        presets.check(preset, found)  # no typo in a module or plugin name
        assert set(preset.plugins) <= installed, name
        assert presets.resolve(presets.find(name, {}), found), name
    threat = presets.resolve(presets.find("threat", {}), found)
    assert threat == {"threat-feeds", "greynoise", "internetdb", "urlhaus", "threatfox", "otx", "virustotal"}
    discreet = presets.resolve(presets.find("discreet", {}), found)
    # No lookup service receives the targets: no crt.sh, GreyNoise, Shodan, abuse.ch or account platforms.
    assert not discreet & {"ct-subdomains", "greynoise", "internetdb", "urlhaus", "threatfox", "username-presence"}
    assert not discreet & {"otx", "virustotal"}
    assert not discreet & {"identity-links", "web-tech", "tls-cert"}


def test_list_and_show(run_json, plugins: None) -> None:  # type: ignore[no-untyped-def]
    code, rows = run_json("presets", "list")
    assert code == 0
    assert [r["name"] for r in rows] == list(presets.BUILTIN)
    assert all(r["kind"] == "builtin" and r["description"] for r in rows)
    code, shown = run_json("presets", "show", "infrastructure")
    assert code == 0 and shown["modules"] == ["domain", "ip", "email", "technology"]
    assert set(shown["selects"]) == {"echo", "garbage", "direct-probe"} and shown["direct"] == ["direct-probe"]
    assert run_json("presets", "show", "nope")[0] == ExitCode.NOT_FOUND


def test_custom_preset_lifecycle(run: Run, run_json, plugins: None) -> None:  # type: ignore[no-untyped-def]
    result = run("presets", "set", "mine", "-p", "echo", "-d", "Echo only")
    assert result.exit_code == 0 and "added" in result.stderr
    assert "replaced" in run("presets", "set", "mine", "-p", "echo", "-p", "echo", "-m", "ip").stderr
    custom = [r for r in run_json("presets", "list")[1] if r["kind"] == "custom"]
    assert custom == [{"name": "mine", "kind": "custom", "description": "", "modules": ["ip"], "plugins": ["echo"]}]
    assert run("presets", "remove", "mine").exit_code == 0
    assert run("presets", "remove", "mine").exit_code == ExitCode.NOT_FOUND


@pytest.mark.parametrize(
    "args",
    [
        ["threat", "-p", "echo"],  # a built-in name
        ["mine", "-p", "missing"],  # no such plugin
        ["mine", "-m", "reporting"],  # an analysis module, not a collection one
        ["mine", "-m", "nowhere"],
        ["mine"],  # nothing chosen
        ["Mine", "-p", "echo"],  # not a valid name
        ["mine", "-p", "echo", "-d", "x" * 201],
    ],
)
def test_invalid_presets_are_refused(run: Run, plugins: None, args: list[str]) -> None:
    assert run("presets", "set", *args).exit_code == ExitCode.VALIDATION


def test_builtin_preset_cannot_be_removed(run: Run, plugins: None) -> None:
    assert run("presets", "remove", "threat").exit_code == ExitCode.VALIDATION


def test_collect_with_a_preset(run: Run, run_json, plugins: None) -> None:  # type: ignore[no-untyped-def]
    assert run(*SCOPE).exit_code == 0
    assert run("presets", "set", "ip-only", "-m", "ip").exit_code == 0
    code, report = run_json("collect", "1", "--preset", "ip-only")
    assert code == 0 and {r["plugin"] for r in report["runs"]} == {"garbage"}
    event = run_json("audit", "list", "--action", "collection.run")[1][0]
    assert event["details"]["preset"] == "ip-only" and event["details"]["plugins"] == ["garbage"]

    # A direct plugin in a preset is skipped on a passive scope, never run and never a refusal.
    code, report = run_json("collect", "1", "--preset", "infrastructure")
    assert code == 0 and {r["plugin"] for r in report["runs"]} == {"echo", "garbage"}

    # -m, -p and -t still narrow a preset; outside it, nothing is left to run.
    code, report = run_json("collect", "1", "--preset", "infrastructure", "-p", "echo")
    assert code == 0 and {r["plugin"] for r in report["runs"]} == {"echo"}
    assert run("collect", "1", "--preset", "ip-only", "-p", "echo").exit_code == ExitCode.VALIDATION
    assert run("collect", "1", "--preset", "nope").exit_code == ExitCode.NOT_FOUND


def test_custom_preset_naming_a_removed_plugin_is_refused(  # type: ignore[no-untyped-def]
    run: Run, plugins: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert run(*SCOPE).exit_code == 0
    assert run("presets", "set", "mine", "-p", "garbage").exit_code == 0
    points = entry_points(EchoPlugin)
    monkeypatch.setattr(registry, "entry_points", lambda group: points)
    result = run("collect", "1", "--preset", "mine")
    assert result.exit_code == ExitCode.VALIDATION and "garbage" in result.stderr


def test_preset_model_limits() -> None:
    with pytest.raises(ValueError):
        Preset(plugins=["Bad Name"])
