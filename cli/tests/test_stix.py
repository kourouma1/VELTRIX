import json
import stat
from pathlib import Path
from typing import Any

import pytest
import stix2

from conftest import Run
from fakes import GraphPlugin, entry_points
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.plugins import registry
from veltrix_cli.services import stix

SCOPE = ["investigation", "create", "-n", "STIX test", "-p", "Engagement ENG-7, written authorization"]
SCOPE += ["--owner", "Analyst Owner", "-t", "example.org", "-t", "example.net", "-t", "198.51.100.7"]


@pytest.fixture
def collected(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    points = entry_points(GraphPlugin)
    monkeypatch.setattr(registry, "entry_points", lambda group: points)
    assert run(*SCOPE).exit_code == 0
    assert run("--json", "collect", "1").exit_code == 0


def bundle(run: Run, *args: str) -> dict[str, Any]:
    result = run("report", "1", "-F", "stix", *args)
    assert result.exit_code == 0, result.stderr
    data: dict[str, Any] = json.loads(result.stdout)
    return data


def by_type(data: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    return [o for o in data["objects"] if o["type"] == kind]


def test_bundle_is_valid_stix(run: Run, collected: None) -> None:
    data = bundle(run)
    parsed = stix2.parse(json.dumps(data), allow_custom=True)
    assert parsed.type == "bundle" and len(parsed.objects) == len(data["objects"])
    for item in data["objects"]:  # every object also parses alone, as a consumer would read it
        stix2.parse(item, allow_custom=True)
    assert len({o["id"] for o in data["objects"]}) == len(data["objects"])


def test_observable_ids_are_the_standard_ones(run: Run, collected: None) -> None:
    data = bundle(run)
    domain = next(o for o in by_type(data, "domain-name") if o["value"] == "example.org")
    assert domain["id"] == stix2.DomainName(value="example.org").id
    address = next(o for o in by_type(data, "ipv4-addr") if o["value"] == "198.51.100.7")
    assert address["id"] == stix2.IPv4Address(value="198.51.100.7").id
    assert stix.sco_id("user-account", {"account_login": "alice"}) == stix2.UserAccount(account_login="alice").id
    assert stix.sco_id("file", {"hashes": {"SHA-256": "ab" * 32}}) == stix2.File(hashes={"SHA-256": "ab" * 32}).id
    assert by_type(data, "domain-name")[0]["id"] == bundle(run)["objects"][2]["id"]  # same data, same ids


def test_only_observed_facts_leave(run: Run, collected: None) -> None:
    data = bundle(run)
    text = json.dumps(data)
    assert "Analyst Owner" not in text and "ENG-7" not in text  # owner and purpose stay in the CLI
    assert "shares-ip" not in text and "shares_ip" not in text  # inferred relations are not exported
    assert not by_type(data, "indicator")
    kinds = {r["relationship_type"] for r in by_type(data, "relationship")}
    assert {"resolves-to", "mail-server", "has-subdomain", "reverse-name"} <= kinds
    assert all(0 <= r["confidence"] <= 100 for r in by_type(data, "relationship"))

    observed = {o["object_refs"][0]: o for o in by_type(data, "observed-data")}
    target = stix2.DomainName(value="example.org").id
    facts = observed[target]["x_veltrix_facts"]
    assert len(facts) == 7 and all(f["source"] == "synthetic" and f["confidence"] == 90 for f in facts)
    assert observed[target]["first_observed"] <= observed[target]["last_observed"]

    grouping = by_type(data, "grouping")[0]
    assert grouping["name"] == "INV-0001 — STIX test" and "not exported" in grouping["description"]
    assert "registrar" not in json.dumps(by_type(data, "domain-name"))  # no STIX type for a registrar
    assert "left out" in grouping["description"]
    exported = {o["id"] for o in data["objects"]} - {grouping["id"], by_type(data, "identity")[0]["id"]}
    assert set(grouping["object_refs"]) == exported


@pytest.mark.parametrize("level", list(stix.Tlp))
def test_tlp_marking_on_every_object(run: Run, collected: None, level: stix.Tlp) -> None:
    data = bundle(run, "--tlp", level.value)
    marked = [o for o in data["objects"] if o["type"] != "identity"]
    assert all(o["object_marking_refs"] == [stix.TLP_IDS[level]] for o in marked)
    assert stix.TLP_IDS[level] == getattr(stix2, f"TLP_{level.value.upper()}").id


def test_unknown_tlp_is_refused(run: Run, collected: None) -> None:
    assert run("report", "1", "-F", "stix", "--tlp", "purple").exit_code != 0


def test_stix_file_is_private_and_audited(run: Run, run_json, collected: None, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    target = tmp_path / "bundle.json"
    assert run("report", "1", "-F", "stix", "--tlp", "green", "--file", str(target)).exit_code == 0
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    stix2.parse(target.read_text(encoding="utf-8"), allow_custom=True)
    assert run("report", "1", "-F", "stix", "--file", str(target)).exit_code == ExitCode.VALIDATION
    events = run_json("audit", "list", "--action", "report.generate")[1]
    assert {(e["details"]["format"], e["details"]["tlp"]) for e in events} == {("stix", "green"), ("stix", "amber")}
    assert "example.org" not in str(events)


def sample() -> dict[str, Any]:
    fact = {
        "type": "x",
        "value": "v",
        "source": "synthetic",
        "source_url": "https://source.example/x",
        "method": "passive",
        "confidence": 0.3,
        "confidence_reason": "r",
        "first_seen_at": "2026-03-01T10:00:00.123456+00:00",
        "last_seen_at": "2026-03-02T10:00:00+00:00",
        "valid_until": None,
    }
    entities = [
        ("username", "alice"),
        ("profile", "https://social.example/@alice"),
        ("url", "https://bad.example/payload"),
        ("email", "contact@example.org"),
        ("ip", "2001:db8::7"),
        ("file", "cd" * 32),
        ("malware", "SyntheticBot"),
        ("vulnerability", "cve-2026-0001"),
        ("vulnerability", "not-a-cve"),
        ("ip", "not-an-ip"),
    ]
    proof = {
        "ref": "EV-0001",
        "plugin": "synthetic",
        "kind": "http",
        "locator": "https://source.example/x",
        "sha256": "ef" * 32,
        "redacted": True,
        "target": "username:alice",
    }
    local = {**proof, "ref": "EV-0002", "locator": "file:///tmp/a", "redacted": False}
    return {
        "report": {"generated_at": "2026-03-03T08:00:00+00:00", "generator": "VELTRIX OSINT CLI test"},
        "investigation": {"ref": "INV-0009", "name": "Sample", "created_at": "2026-03-01T09:00:00+00:00"},
        "entities": [{"id": f"{t}:{v}", "type": t, "value": v} for t, v in entities],
        "observations": {"username:alice": [fact], "malware:SyntheticBot": [fact], "unknown:x": [fact]},
        "relations": {
            "observed": [
                {
                    "source": "username:alice",
                    "relation": "has_account",
                    "target": "profile:https://social.example/@alice",
                    "confidence": 0.6,
                    "reason": "found",
                },
                {"source": "username:alice", "relation": "x", "target": "nothing:here", "confidence": 1, "reason": ""},
            ],
            "inferred": [
                {"source": "a", "relation": "shares_ip", "target": "b", "confidence": 0.3, "reason": "lead"},
            ],
        },
        "evidence": [proof, local, {**proof, "ref": "EV-0003", "target": None}],
    }


def test_each_entity_type_maps_to_stix() -> None:
    data = stix.build(sample(), stix.Tlp.RED)
    stix2.parse(json.dumps(data), allow_custom=True)
    kinds = {o["type"] for o in data["objects"]}
    assert {"user-account", "url", "email-addr", "ipv6-addr", "file", "malware", "vulnerability"} <= kinds
    vulnerability = by_type(data, "vulnerability")
    assert len(vulnerability) == 1 and vulnerability[0]["name"] == "CVE-2026-0001"
    assert vulnerability[0]["external_references"] == [{"source_name": "cve", "external_id": "CVE-2026-0001"}]
    assert by_type(data, "malware")[0]["is_family"] is True
    assert "left out" in by_type(data, "grouping")[0]["description"]  # "not-a-cve" and "not-an-ip"

    observed = {o["object_refs"][0]: o for o in by_type(data, "observed-data")}
    assert len(observed) == 1  # facts about a malware family stay out: observed-data points to observables only
    account = stix2.UserAccount(account_login="alice").id
    assert observed[account]["first_observed"] == "2026-03-01T10:00:00.123Z"
    assert observed[account]["x_veltrix_facts"][0]["confidence"] == 30
    references = observed[account]["external_references"]
    assert [r["external_id"] for r in references] == ["EV-0001", "EV-0002"]
    assert (
        references[0]["url"] == "https://source.example/x" and "personal data removed" in references[0]["description"]
    )
    assert "url" not in references[1]  # a local locator is not a link a consumer could follow
    assert references[0]["hashes"] == {"SHA-256": "ef" * 32}

    relations = by_type(data, "relationship")
    assert len(relations) == 1 and relations[0]["relationship_type"] == "has-account"
    assert relations[0]["confidence"] == 60


def test_timestamp_format() -> None:
    assert stix.timestamp("2026-03-01T10:00:00") == "2026-03-01T10:00:00.000Z"
    assert stix.timestamp("2026-03-01T12:00:00.987654+02:00") == "2026-03-01T10:00:00.987Z"
    assert stix.timestamp(None) is None
