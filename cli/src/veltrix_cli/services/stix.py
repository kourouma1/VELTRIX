"""STIX 2.1 export of an investigation, built from the same stored data as the reports.

What is exported, and how:

- each entity that STIX can describe becomes a Cyber-observable object (domain-name, ipv4-addr,
  ipv6-addr, url, email-addr, user-account, file) or, for a malware family or a CVE, a malware or
  vulnerability object. Cyber-observable ids are the deterministic ones of the specification,
  so another tool exporting the same value gives the same id;
- the facts observed on each target become one observed-data object, which keeps every fact with
  its source, dates, confidence and reason (`x_veltrix_facts`) and the evidence it rests on
  (SHA-256 hashes, as external references);
- observed relations become relationship objects, with their confidence (0-100) and reason;
- everything is grouped, attributed to the VELTRIX OSINT CLI and marked with a TLP level
  (TLP:AMBER unless another is asked).

What is not: inferred relations, hypotheses and notes (leads and analyst words, not facts), the
owner and purpose of the investigation, and indicators. A listing in a threat feed is exported
as the fact it is, never as an indicator that would assert malice.
"""

import ipaddress
import json
import uuid
from collections import defaultdict
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")  # fixed by STIX 2.1 for observable ids
VELTRIX_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/kourouma1/VELTRIX")
SPEC = "2.1"


class Tlp(StrEnum):
    WHITE = "white"
    GREEN = "green"
    AMBER = "amber"
    RED = "red"


# The TLP 1.0 marking definitions STIX 2.1 predefines (section 7.2.1.4).
TLP_IDS = {
    Tlp.WHITE: "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    Tlp.GREEN: "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    Tlp.AMBER: "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    Tlp.RED: "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}


def timestamp(value: datetime | str | None) -> str | None:
    """A STIX timestamp: UTC, millisecond precision, with a Z."""
    if value is None:
        return None
    moment = datetime.fromisoformat(value) if isinstance(value, str) else value
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def _canonical(value: dict[str, Any]) -> str:
    """JSON canonical form (RFC 8785) of the simple values used for observable ids."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sco_id(kind: str, contributing: dict[str, Any]) -> str:
    return f"{kind}--{uuid.uuid5(SCO_NAMESPACE, _canonical(contributing))}"


def _sdo_id(kind: str, *key: str) -> str:
    return f"{kind}--{uuid.uuid5(VELTRIX_NAMESPACE, '/'.join(key))}"


def observable(entity_type: str, value: str) -> dict[str, Any] | None:
    """The STIX object for one VELTRIX entity, or None when STIX has nothing fitting."""
    match entity_type:
        case "domain":
            fields: dict[str, Any] = {"value": value}
            kind = "domain-name"
        case "ip":
            try:
                kind = "ipv6-addr" if ipaddress.ip_address(value).version == 6 else "ipv4-addr"
            except ValueError:
                return None
            fields = {"value": value}
        case "url" | "profile":
            fields, kind = {"value": value}, "url"
        case "email":
            fields, kind = {"value": value}, "email-addr"
        case "username":
            fields, kind = {"account_login": value}, "user-account"
        case "file":
            fields, kind = {"hashes": {"SHA-256": value}}, "file"
        case _:
            return None
    return {"type": kind, "spec_version": SPEC, "id": sco_id(kind, fields), **fields}


def _domain_object(entity_type: str, value: str, common: dict[str, Any], ref: str) -> dict[str, Any] | None:
    if entity_type == "malware":
        return {"type": "malware", "id": _sdo_id("malware", ref, value), **common, "name": value, "is_family": True}
    if entity_type == "vulnerability" and value.upper().startswith("CVE-"):
        return {
            "type": "vulnerability",
            "id": _sdo_id("vulnerability", ref, value),
            **common,
            "name": value.upper(),
            "external_references": [{"source_name": "cve", "external_id": value.upper()}],
        }
    return None


def _split(entity: str) -> tuple[str, str]:
    kind, _, value = entity.partition(":")
    return kind, value


def _fact(item: dict[str, Any]) -> dict[str, Any]:
    confidence = item.get("confidence")
    return {
        "type": item["type"],
        "value": item["value"],
        "source": item["source"],
        "source_url": item.get("source_url"),
        "method": item.get("method"),
        "confidence": round(confidence * 100) if isinstance(confidence, int | float) else None,
        "confidence_reason": item.get("confidence_reason"),
        "first_seen": timestamp(item.get("first_seen_at")),
        "last_seen": timestamp(item.get("last_seen_at")),
        "valid_until": timestamp(item.get("valid_until")),
    }


def _evidence_refs(proofs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    refs = []
    for proof in proofs:
        ref: dict[str, Any] = {
            "source_name": "veltrix-evidence",
            "external_id": proof["ref"],
            "description": f"{proof['kind']} evidence from {proof['plugin']}"
            + (" (personal data removed before storage)" if proof.get("redacted") else ""),
            "hashes": {"SHA-256": proof["sha256"]},
        }
        if str(proof.get("locator", "")).startswith("https://"):
            ref["url"] = proof["locator"]
        refs.append(ref)
    return refs


def build(data: dict[str, Any], tlp: Tlp = Tlp.AMBER) -> dict[str, Any]:
    """The bundle, as a dictionary. `data` is what `report.build` returns."""
    investigation = data["investigation"]
    ref = investigation["ref"]
    generated = timestamp(data["report"]["generated_at"]) or ""
    created = timestamp(investigation.get("created_at")) or generated
    marking = TLP_IDS[tlp]
    producer = {
        "type": "identity",
        "spec_version": SPEC,
        "id": _sdo_id("identity", "veltrix-osint-cli"),
        "created": "2026-01-01T00:00:00.000Z",
        "modified": "2026-01-01T00:00:00.000Z",
        "name": "VELTRIX OSINT CLI",
        "identity_class": "system",
    }
    common: dict[str, Any] = {
        "spec_version": SPEC,
        "created": created,
        "modified": generated,
        "created_by_ref": producer["id"],
        "object_marking_refs": [marking],
    }

    objects: dict[str, dict[str, Any]] = {}
    ids: dict[str, str] = {}  # VELTRIX entity id -> STIX id
    observables: set[str] = set()  # the entities observed-data can point to: STIX allows only observables
    for entity in data["entities"]:
        stix = observable(entity["type"], entity["value"])
        if stix is not None:
            stix["object_marking_refs"] = [marking]
            observables.add(entity["id"])
        else:
            stix = _domain_object(entity["type"], entity["value"], common, ref)
        if stix is not None:
            ids[entity["id"]] = stix["id"]
            objects.setdefault(stix["id"], stix)

    proofs: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for proof in data["evidence"]:
        if proof.get("target"):
            proofs[proof["target"]].append(proof)
    for entity, facts in data["observations"].items():
        if entity not in observables or not facts:
            continue
        seen = [timestamp(f["first_seen_at"]) or generated for f in facts] + [
            timestamp(f["last_seen_at"]) or generated for f in facts
        ]
        observed: dict[str, Any] = {
            "type": "observed-data",
            "id": _sdo_id("observed-data", ref, entity),
            **common,
            "first_observed": min(seen),
            "last_observed": max(seen),
            "number_observed": 1,
            "object_refs": [ids[entity]],
            "x_veltrix_facts": [_fact(f) for f in facts],
        }
        if evidence := _evidence_refs(proofs.get(entity, [])):
            observed["external_references"] = evidence
        objects[observed["id"]] = observed

    for relation in data["relations"]["observed"]:
        source, target = ids.get(relation["source"]), ids.get(relation["target"])
        if source is None or target is None or source == target:
            continue
        sro: dict[str, Any] = {
            "type": "relationship",
            "id": _sdo_id("relationship", ref, relation["source"], relation["relation"], relation["target"]),
            **common,
            "relationship_type": relation["relation"].replace("_", "-"),
            "source_ref": source,
            "target_ref": target,
            "description": relation["reason"],
            "confidence": round(relation["confidence"] * 100),
        }
        objects[sro["id"]] = sro

    exported = sorted(objects)
    left_out = len(data["entities"]) - len(ids)
    grouping = {
        "type": "grouping",
        "id": _sdo_id("grouping", ref),
        **common,
        "name": f"{ref} — {investigation['name']}",
        "context": "unspecified",
        "description": (
            f"Exported by {data['report']['generator']} from stored investigation data. Observed facts and "
            "observed relations only: inferred relations, hypotheses and notes are not exported, and no "
            "indicator is asserted. Confidence values describe how direct the evidence is, not probabilities."
            + (f" {left_out} entities without a STIX equivalent are left out." if left_out else "")
        ),
        "object_refs": exported or [producer["id"]],
    }
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": [producer, grouping, *(objects[i] for i in exported)],
    }


def to_stix(data: dict[str, Any], tlp: Tlp = Tlp.AMBER) -> str:
    return json.dumps(build(data, tlp), indent=2, ensure_ascii=False) + "\n"
