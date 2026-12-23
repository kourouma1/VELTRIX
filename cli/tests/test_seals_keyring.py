"""Lot 6: signed seals of the evidence, and secrets in the system keyring. Synthetic data only."""

import json
import sqlite3
import stat
from contextlib import closing
from pathlib import Path

import pytest

from conftest import SCOPE, MemoryKeyring, Run
from fakes import SOURCE_URL, FakeDns, FakeHttp, FetchPlugin, entry_points
from veltrix_cli.commands import _plugins_runtime
from veltrix_cli.config.store import ConfigStore
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.net import DnsAnswer
from veltrix_cli.plugins import registry
from veltrix_cli.plugins.base import PluginContext
from veltrix_cli.services import seals


@pytest.fixture
def fetch(monkeypatch: pytest.MonkeyPatch) -> None:
    points = entry_points(FetchPlugin)
    monkeypatch.setattr(registry, "entry_points", lambda group: points)

    def factory(self: object) -> object:
        def build(info: object) -> PluginContext:
            return PluginContext(
                config={},
                secrets={},
                timeout_seconds=5,
                user_agent="test",
                http=FakeHttp({SOURCE_URL: (200, {"value": "seen", "contact": "secret-contact"})}),
                dns=FakeDns({("example.org", "A"): DnsAnswer(("192.0.2.10",), 300)}),
            )

        return build

    monkeypatch.setattr(_plugins_runtime.Runtime, "context_factory", factory)


def _sql(isolated: Path, statement: str) -> list[tuple[object, ...]]:
    """Run one statement on the local database, as an attacker with file access would."""
    with closing(sqlite3.connect(isolated / "data" / "veltrix.db")) as db, db:
        return db.execute(statement).fetchall()


def _collected(run: Run) -> None:
    assert run("investigation", "create", *SCOPE).exit_code == 0
    assert run("collect", "1", "-t", "example.org").exit_code == 0


def test_collect_seals_its_evidence_and_chains_the_seals(run: Run, run_json, fetch: None, isolated: Path) -> None:  # type: ignore[no-untyped-def]
    _collected(run)
    key = isolated / "data" / "keys" / "seal-ed25519.pem"
    assert stat.S_IMODE(key.stat().st_mode) == 0o600 and stat.S_IMODE(key.parent.stat().st_mode) == 0o700
    assert run("collect", "1", "-t", "example.org").exit_code == 0  # new evidence: a new seal
    assert run("evidence", "seal", "1").exit_code == 0  # on request, even unchanged
    code, items = run_json("evidence", "seals", "1")
    assert code == 0
    assert [(s["ref"], s["reason"], s["items"]) for s in items] == [
        ("S-0001", "collect", 2),
        ("S-0002", "collect", 4),
        ("S-0003", "manual", 4),
    ]
    assert items[0]["previous_sha256"] is None
    assert items[1]["previous_sha256"] == items[0]["manifest_sha256"]
    assert items[2]["previous_sha256"] == items[1]["manifest_sha256"]
    code, report = run_json("evidence", "verify", "1")
    assert code == 0 and report["seals_failed"] == 0 and {s["status"] for s in report["seals"]} == {"ok"}
    events = [e for e in run_json("audit", "list")[1] if e["action"] == "evidence.seal"]
    assert len(events) == 3 and "secret-contact" not in json.dumps(events)


def test_a_seal_lists_every_hash_in_a_canonical_signed_manifest(run: Run, fetch: None, isolated: Path) -> None:  # type: ignore[no-untyped-def]
    _collected(run)
    [(manifest, digest)] = _sql(isolated, "select manifest, manifest_sha256 from seals")
    content = json.loads(manifest)
    assert manifest.encode() == seals.canonical(content)
    assert content["format"] == "veltrix-seal/1" and content["investigation"] == "INV-0001"
    assert [e["ref"] for e in content["evidence"]] == ["EV-000001", "EV-000002"]
    assert all(len(e["sha256"]) == 64 for e in content["evidence"])
    assert seals._sha256(manifest.encode()) == digest


@pytest.mark.parametrize(
    ("tamper", "status"),
    [
        ("update seals set manifest = replace(manifest, 'INV-0001', 'INV-0009')", "altered"),
        ("update evidence set sha256 = '" + "0" * 64 + "' where number = 1", "evidence_changed"),
        ("update seals set signature = 'AAAA'", "bad_signature"),
        ("update seals set key_fingerprint = '" + "f" * 64 + "'", "unknown_key"),
    ],
)
def test_verify_detects_a_tampered_seal(
    run: Run, run_json, fetch: None, isolated: Path, tamper: str, status: str
) -> None:  # type: ignore[no-untyped-def]
    _collected(run)
    _sql(isolated, tamper)
    code, report = run_json("evidence", "verify", "1")
    assert code == ExitCode.CHECK_FAILED
    assert report["seals"][0]["status"] == status


def test_verify_detects_a_seal_removed_from_the_chain(run: Run, run_json, fetch: None, isolated: Path) -> None:  # type: ignore[no-untyped-def]
    _collected(run)
    assert run("evidence", "seal", "1").exit_code == 0
    assert run("evidence", "seal", "1").exit_code == 0
    _sql(isolated, "delete from seals where number = 2")
    code, report = run_json("evidence", "verify", "1")
    assert code == ExitCode.CHECK_FAILED
    assert [(s["ref"], s["status"]) for s in report["seals"]] == [("S-0001", "ok"), ("S-0003", "broken_chain")]


def test_a_lost_key_is_reported(run: Run, run_json, fetch: None, isolated: Path) -> None:  # type: ignore[no-untyped-def]
    _collected(run)
    (isolated / "data" / "keys" / "seal-ed25519.pem").unlink()
    code, report = run_json("evidence", "verify", "1")
    assert code == ExitCode.CHECK_FAILED and report["seals"][0]["status"] == "unknown_key"
    assert run("evidence", "seal-export", "S-0001", "-f", str(isolated / "s.json")).exit_code == ExitCode.STORAGE


def test_exported_seal_is_checkable_on_its_own(run: Run, run_json, fetch: None, isolated: Path, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    _collected(run)
    exported = tmp_path / "seal.json"
    assert run("evidence", "seal-export", "S-0001", "-f", str(exported)).exit_code == 0
    assert stat.S_IMODE(exported.stat().st_mode) == 0o600
    document = json.loads(exported.read_text())
    assert set(document) == {
        "format",
        "algorithm",
        "manifest",
        "manifest_sha256",
        "signature",
        "public_key",
        "key_fingerprint",
        "timestamps",
    }
    assert document["timestamps"] == []
    assert "PRIVATE" not in exported.read_text()
    code, result = run_json("evidence", "seal-check", str(exported))
    _key_code, key = run_json("evidence", "key")
    assert code == 0 and result["valid"] is True and result["items"] == 2
    assert result["key_fingerprint"] == key["fingerprint"] == document["key_fingerprint"]

    document["manifest"] = document["manifest"].replace("EV-000001", "EV-000099")
    document.pop("manifest_sha256")
    exported.write_text(json.dumps(document))
    code, result = run_json("evidence", "seal-check", str(exported))
    assert code == ExitCode.CHECK_FAILED and result["reason"] == "the signature does not match the manifest"

    exported.write_text("{not json")
    code, result = run_json("evidence", "seal-check", str(exported))
    assert code == ExitCode.CHECK_FAILED and result["reason"] == "not a VELTRIX seal document"


def test_seal_without_evidence_and_unknown_seal(run: Run) -> None:
    assert run("investigation", "create", *SCOPE).exit_code == 0
    assert run("evidence", "seal", "1").exit_code == ExitCode.VALIDATION
    assert run("evidence", "seal-export", "S-0042", "-f", "x.json").exit_code == ExitCode.NOT_FOUND
    assert run("evidence", "key").exit_code == ExitCode.VALIDATION


def test_report_lists_the_seals(run: Run, fetch: None, isolated: Path, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    _collected(run)
    target = tmp_path / "report.md"
    assert run("report", "1", "-F", "md", "-f", str(target)).exit_code == 0
    text = target.read_text()
    assert "## Seals" in text and "S-0001" in text and "local clock" in text


# -- keyring ------------------------------------------------------------------------------------

VALUE = "sk-synthetic-0123456789"


@pytest.fixture
def keyring_on(memory_keyring: MemoryKeyring) -> MemoryKeyring:
    memory_keyring.priority = 1  # type: ignore[misc]  # usable from now on
    return memory_keyring


def test_secrets_go_to_the_keyring_when_one_is_usable(
    run: Run, run_json, keyring_on: MemoryKeyring, isolated: Path
) -> None:  # type: ignore[no-untyped-def]
    result = run("config", "secret", "set", "shodan_api_key", "--stdin", stdin=VALUE + "\n")
    assert result.exit_code == 0 and "system keyring" in result.output
    assert keyring_on.values == {("veltrix-osint", "default/shodan_api_key"): VALUE}
    text = (isolated / "config" / "config.yaml").read_text()
    assert VALUE not in text and "shodan_api_key" in text  # the name only
    assert ConfigStore().effective().secret("shodan_api_key") == VALUE
    assert run_json("config", "secret", "list")[1] == [
        {"name": "shodan_api_key", "source": "keyring", "value": "********"}
    ]
    for args in (("config", "show"), ("--json", "config", "show"), ("doctor",)):
        assert VALUE not in run(*args).output
    assert run("config", "secret", "remove", "shodan_api_key").exit_code == 0
    assert keyring_on.values == {} and run_json("config", "secret", "list")[1] == []


def test_the_environment_still_wins(keyring_on: MemoryKeyring, run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    assert run("config", "secret", "set", "shodan_api_key", "--stdin", stdin=VALUE + "\n").exit_code == 0
    monkeypatch.setenv("VELTRIX_SECRET_SHODAN_API_KEY", "from-env")
    assert ConfigStore().effective().secret("shodan_api_key") == "from-env"
    assert ConfigStore().effective().secret_sources() == {"shodan_api_key": "env"}


def test_file_store_when_asked_or_when_no_keyring(
    run: Run, run_json, keyring_on: MemoryKeyring, isolated: Path
) -> None:  # type: ignore[no-untyped-def]
    assert run("config", "set", "secret_store", "file").exit_code == 0
    assert run("config", "secret", "set", "censys_token", "--stdin", stdin=VALUE + "\n").exit_code == 0
    assert keyring_on.values == {} and VALUE in (isolated / "config" / "config.yaml").read_text()
    assert run_json("config", "secret", "list")[1][0]["source"] == "file"


def test_keyring_required_but_absent_is_a_config_error(run: Run) -> None:
    assert run("config", "set", "secret_store", "keyring").exit_code == 0
    result = run("config", "secret", "set", "censys_token", "--stdin", stdin=VALUE + "\n")
    assert result.exit_code == ExitCode.CONFIG and "no usable system keyring" in result.output
    assert run("config", "secret", "migrate").exit_code == ExitCode.CONFIG


def test_auto_falls_back_to_the_file_without_keyring(run: Run, run_json, memory_keyring: MemoryKeyring) -> None:  # type: ignore[no-untyped-def]
    assert run("config", "secret", "set", "censys_token", "--stdin", stdin=VALUE + "\n").exit_code == 0
    assert memory_keyring.values == {} and run_json("config", "secret", "list")[1][0]["source"] == "file"
    statuses = {c["check"]: c["status"] for c in run_json("doctor")[1]["checks"]}
    assert statuses["keyring"] == "warn"


def test_migrate_moves_file_secrets_into_the_keyring(
    run: Run, run_json, memory_keyring: MemoryKeyring, isolated: Path
) -> None:  # type: ignore[no-untyped-def]
    assert run("config", "secret", "set", "censys_token", "--stdin", stdin=VALUE + "\n").exit_code == 0  # file
    memory_keyring.priority = 1  # type: ignore[misc]
    code, data = run_json("config", "secret", "migrate")
    assert code == 0 and data == {"moved": ["censys_token"]}
    assert VALUE not in (isolated / "config" / "config.yaml").read_text()
    assert memory_keyring.values == {("veltrix-osint", "default/censys_token"): VALUE}
    assert ConfigStore().effective().secret("censys_token") == VALUE
    statuses = {c["check"]: c["status"] for c in run_json("doctor")[1]["checks"]}
    assert statuses["keyring"] == "ok"
