import hashlib
import json
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest

from conftest import SCOPE, Run
from fakes import SOURCE_URL, FakeDns, FakeHttp, FetchPlugin, entry_points
from veltrix_cli.commands import _plugins_runtime
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.net import DnsAnswer
from veltrix_cli.plugins import registry
from veltrix_cli.plugins.base import PluginContext
from veltrix_cli.plugins.builtin.rdap import RdapDomainPlugin, _without_contacts
from veltrix_cli.services import evidence
from veltrix_cli.services.evidence import RawResponse, Recorder, dns_text

PAGE = {"value": "seen", "contact": "secret-contact"}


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
                http=FakeHttp({SOURCE_URL: (200, PAGE)}),
                dns=FakeDns({("example.org", "A"): DnsAnswer(("192.0.2.10",), 300)}),
            )

        return build

    monkeypatch.setattr(_plugins_runtime.Runtime, "context_factory", factory)


def _store(isolated: Path) -> Path:
    return isolated / "data" / "evidence"


def test_collect_keeps_raw_responses_with_their_hash(run: Run, run_json, fetch: None, isolated: Path) -> None:  # type: ignore[no-untyped-def]
    assert run("investigation", "create", *SCOPE).exit_code == 0
    assert run("collect", "1").exit_code == 0
    code, items = run_json("evidence", "list", "1")
    assert code == 0 and [(i["ref"], i["kind"]) for i in items] == [("EV-000001", "http"), ("EV-000002", "dns")]
    http, dns = items
    assert http["locator"] == SOURCE_URL and http["status"] == 200 and http["media_type"] == "application/json"
    assert http["redacted"] is True  # the plugin removed the contact before storage
    original = json.dumps(PAGE).encode()
    assert http["original_sha256"] == hashlib.sha256(original).hexdigest() != http["sha256"]
    stored = _store(isolated) / http["sha256"][:2] / http["sha256"]
    assert b"secret-contact" not in stored.read_bytes() and b"[removed]" in stored.read_bytes()
    assert hashlib.sha256(stored.read_bytes()).hexdigest() == http["sha256"]
    assert stat.S_IMODE(stored.stat().st_mode) == 0o600 and stat.S_IMODE(stored.parent.stat().st_mode) == 0o700
    assert dns["locator"] == "example.org A" and dns["redacted"] is False and dns["target"] == "domain:example.org"
    shown = run_json("evidence", "show", "EV-000001")[1]
    assert shown["observations_linked"] == 1 and shown["investigation"] == "INV-0001"  # linked by its URL


def test_export_and_verify(run: Run, run_json, fetch: None, isolated: Path, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    assert run("investigation", "create", *SCOPE).exit_code == 0
    assert run("collect", "1").exit_code == 0
    out = tmp_path / "ev.txt"
    assert run("evidence", "export", "2", "-f", str(out)).exit_code == 0
    assert out.read_text().startswith("; VELTRIX OSINT - DNS answer\n; query: example.org A\n; result: answer")
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert run("evidence", "export", "2", "-f", str(out)).exit_code == ExitCode.VALIDATION
    assert run_json("audit", "list", "--action", "evidence.export")[1][0]["object_ref"] == "EV-000002"

    code, report = run_json("evidence", "verify", "1")
    assert code == 0 and report["checked"] == 2 and report["failed"] == 0
    items = run_json("evidence", "list", "1")[1]
    first = _store(isolated) / items[0]["sha256"][:2] / items[0]["sha256"]
    first.write_bytes(b"tampered")
    second = _store(isolated) / items[1]["sha256"][:2] / items[1]["sha256"]
    second.unlink()
    result = run("--json", "evidence", "verify", "1")
    assert result.exit_code == ExitCode.CHECK_FAILED
    assert {r["status"] for r in json.loads(result.stdout)["results"]} == {"modified", "missing"}
    assert run("evidence", "export", "1", "-f", str(tmp_path / "x")).exit_code == ExitCode.STORAGE


def test_no_evidence_when_disabled(run: Run, run_json, fetch: None) -> None:  # type: ignore[no-untyped-def]
    assert run("config", "set", "store_evidence", "false").exit_code == 0
    assert run("investigation", "create", *SCOPE).exit_code == 0
    assert run("collect", "1").exit_code == 0
    assert run_json("evidence", "list", "1")[1] == []


def test_deleting_an_investigation_removes_unshared_files(run: Run, run_json, fetch: None, isolated: Path) -> None:  # type: ignore[no-untyped-def]
    for _ in range(2):
        assert run("investigation", "create", *SCOPE).exit_code == 0
    assert run("collect", "1").exit_code == 0
    assert run("collect", "2").exit_code == 0  # same content: same files
    files = sorted(p.name for p in _store(isolated).glob("??/*"))
    assert len(files) == 2
    assert run("investigation", "delete", "1", "--yes").exit_code == 0
    assert sorted(p.name for p in _store(isolated).glob("??/*")) == files  # still used by INV-0002
    assert run("investigation", "delete", "2", "--yes").exit_code == 0
    assert list(_store(isolated).glob("??/*")) == []
    assert run("investigation", "create", *SCOPE).exit_code == 0
    assert run("collect", "3").exit_code == 0
    assert run_json("evidence", "list", "3")[1][0]["ref"] == "EV-000005"  # numbers are never given twice


def test_references_and_errors(run: Run) -> None:
    assert run("evidence", "show", "nope").exit_code == ExitCode.VALIDATION
    assert run("evidence", "show", "EV-000042").exit_code == ExitCode.NOT_FOUND
    assert run("evidence", "list").exit_code == ExitCode.VALIDATION


def test_recorder_limits() -> None:
    recorder = Recorder()
    item = RawResponse("dns", "x A", None, None, b"x", "0" * 64, False, datetime.now(UTC))
    for _ in range(evidence.MAX_ITEMS_PER_RUN + 3):
        recorder.add(item)
    assert len(recorder.items) == evidence.MAX_ITEMS_PER_RUN and recorder.dropped == 3


def test_dns_text_does_not_name_the_resolver() -> None:
    text = dns_text("example.org", "MX", DnsAnswer((), None, exists=False)).decode()
    assert "; result: nxdomain" in text and "192.0.2.53" not in text


def test_rdap_evidence_keeps_the_registrar_only() -> None:
    document = {
        "ldhName": "example.org",
        "entities": [
            {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Jane Doe"]]]},
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]],
                "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "a@example.net"]]]}],
            },
        ],
        "nameservers": [{"ldhName": "ns1.example.net", "entities": [{"roles": ["technical"]}]}],
    }
    cleaned = _without_contacts(document)
    assert [e["roles"] for e in cleaned["entities"]] == [["registrar"]] and "entities" not in cleaned["entities"][0]
    assert cleaned["nameservers"][0]["entities"] == []
    body = RdapDomainPlugin().redact_evidence("https://rdap.example/", json.dumps(document).encode())
    assert b"Jane Doe" not in body and b"a@example.net" not in body and b"Example Registrar" in body
    assert RdapDomainPlugin().redact_evidence("https://rdap.example/", b"<html>") == b"<html>"
    untouched = b'{"services": [[["org"], ["https://rdap.example/"]]]}'  # nothing to remove: same bytes
    assert RdapDomainPlugin().redact_evidence("https://data.iana.org/rdap/dns.json", untouched) == untouched
