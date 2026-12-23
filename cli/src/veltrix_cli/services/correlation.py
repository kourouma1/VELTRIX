"""Entities and relations computed from the stored observations of an investigation.

Nothing new is collected here, and nothing is stored: the graph is rebuilt from the observed
facts each time, so it always matches them.

- An OBSERVED relation restates what an observation says (example.org resolves to 192.0.2.10)
  and keeps that observation as evidence.
- An INFERRED relation is calculated from several observed ones (two domains on the same IP).
  It always has a low confidence and a reason saying what it does not prove.
- No hypothesis is generated automatically: that is the analyst's work.
"""

import ipaddress
from collections import defaultdict
from dataclasses import dataclass, field
from itertools import combinations
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from veltrix_cli.domain.scope import Scope
from veltrix_cli.domain.targets import Target, TargetType, normalize_domain
from veltrix_cli.errors import ValidationError
from veltrix_cli.services.investigations import get_row, scope_of
from veltrix_cli.storage.models import ObservationRow

INFERRED_CONFIDENCE = 0.3
MAX_GROUP = 50  # a shared resource with more members says nothing useful about any pair of them
MAX_INFERRED = 2000

# observation type -> (relation, type of the related entity)
OBSERVED: dict[str, tuple[str, str]] = {
    "dns.a": ("resolves_to", "ip"),
    "dns.aaaa": ("resolves_to", "ip"),
    "dns.cname": ("alias_of", "domain"),
    "dns.mx": ("mail_server", "domain"),
    "email.mx": ("mail_server", "domain"),
    "dns.ns": ("name_server", "domain"),
    "rdap.nameserver": ("name_server", "domain"),
    "dns.ptr": ("reverse_name", "domain"),
    "ct.subdomain": ("has_subdomain", "domain"),
    "rdap.network_name": ("in_network", "network"),
    "rdap.registrar": ("registered_with", "registrar"),
    "ct.issuer": ("certified_by", "issuer"),
    "tls.issuer": ("certified_by", "issuer"),
    "tls.san": ("certificate_covers", "domain"),
    "web.technology": ("uses_technology", "technology"),
    "image.camera": ("taken_with", "device"),
    "image.author": ("authored_by", "person"),
    "document.author": ("authored_by", "person"),
    "document.last_modified_by": ("modified_by", "person"),
    "image.software": ("made_with", "software"),
    "document.creator_tool": ("made_with", "software"),
    "document.producer": ("made_with", "software"),
    "document.application": ("made_with", "software"),
    "document.company": ("attributed_to", "organization"),
    "geo.coordinates": ("located_at", "place"),
    "threat.listed": ("listed_in", "threat_list"),
    "internetdb.hostname": ("hostname_seen", "domain"),
    "internetdb.vuln": ("reported_vulnerability", "vulnerability"),
    "threatfox.malware": ("reported_for_malware", "malware"),
    "otx.malware": ("reported_for_malware", "malware"),
    "urlhaus.malware_url": ("serves_reported_malware_url", "url"),
    "account.found": ("has_account", "profile"),
    "social.profile_link": ("links_to_profile", "profile"),
    "social.link": ("links_to", "url"),
}

# observed relation shared by several entities -> (inferred relation, reason)
INFERRED: dict[str, tuple[str, str]] = {
    "resolves_to": (
        "shares_ip",
        "Both resolve to the same IP address. Shared hosting, CDNs and load balancers put unrelated "
        "sites on one address: this does not prove a common owner.",
    ),
    "name_server": (
        "shares_name_server",
        "Both use the same name server. DNS providers serve many unrelated customers: "
        "this does not prove a common owner.",
    ),
    "mail_server": (
        "shares_mail_server",
        "Both use the same mail server. Mail providers serve many unrelated customers: "
        "this does not prove a common owner.",
    ),
    "certificate_covers": (
        "shares_certificate_name",
        "The certificates of both cover the same name. CDNs and hosting providers put many unrelated "
        "customers on shared certificates: this does not prove a common owner.",
    ),
    "authored_by": (
        "shares_author",
        "Both files name the same author in their metadata. Names are not unique, and metadata can be "
        "edited or copied from a template: this does not prove a common author.",
    ),
    "taken_with": (
        "shares_camera_model",
        "Both images name the same camera model. Many people own the same model: this does not prove "
        "the same device or the same photographer.",
    ),
    "attributed_to": (
        "shares_organization",
        "Both documents name the same company in their metadata. It often comes from a software licence "
        "or a template: this does not prove a common origin.",
    ),
    "located_at": (
        "shares_location",
        "Both images carry the same GPS position in their metadata. Positions can be edited or copied: "
        "this does not prove they were taken together.",
    ),
    "reported_for_malware": (
        "shares_malware_family",
        "Both are reported to ThreatFox for the same malware family. A family is used by many unrelated "
        "operators, and reports can be wrong: this does not prove a common operator.",
    ),
    "links_to": (
        "shares_declared_link",
        "The accounts of both link to the same page. Colleagues, members of an organization and fans link to the "
        "same sites: this does not prove the same holder.",
    ),
    "in_network": (
        "shares_network",
        "Both addresses are in the same registered network. Hosting providers and ISPs hold networks "
        "used by many customers: this does not prove a common owner.",
    ),
}


@dataclass(frozen=True)
class Entity:
    id: str
    type: str
    value: str
    origin: str  # target | observed
    in_scope: bool | None  # None for entities a scope cannot cover (network, registrar, issuer)
    observations: int

    def as_dict(self) -> dict[str, object]:
        return self.__dict__.copy()


@dataclass(frozen=True)
class Relation:
    source: str
    relation: str
    target: str
    kind: str  # observed | inferred
    confidence: float
    reason: str
    evidence: tuple[dict[str, Any], ...]

    def as_dict(self) -> dict[str, object]:
        return {**self.__dict__, "evidence": list(self.evidence)}


@dataclass
class Graph:
    entities: list[Entity] = field(default_factory=list)
    relations: list[Relation] = field(default_factory=list)
    truncated: bool = False

    def observed(self) -> list[Relation]:
        return [r for r in self.relations if r.kind == "observed"]

    def inferred(self) -> list[Relation]:
        return [r for r in self.relations if r.kind == "inferred"]


def filter_entities(
    graph: Graph,
    *,
    kind: str | None = None,
    origin: str | None = None,
    in_scope: bool | None = None,
    search: str | None = None,
) -> list[Entity]:
    words = (search or "").strip().lower()
    return [
        e
        for e in graph.entities
        if (kind is None or e.type == kind.strip().lower())
        and (origin is None or e.origin == origin)
        and (in_scope is None or e.in_scope is in_scope)
        and (not words or words in e.value.lower())
    ]


def filter_relations(
    graph: Graph,
    *,
    kind: str | None = None,
    relation: str | None = None,
    entity: str | None = None,
    min_confidence: float | None = None,
) -> list[Relation]:
    """Relations kept by the filters of `relations list`. `entity` matches an id (domain:example.org)
    or a bare value (example.org) at either end of the relation."""
    wanted = (entity or "").strip().lower()

    def touches(entity_id: str) -> bool:
        return entity_id.lower() == wanted or entity_id.lower().partition(":")[2] == wanted

    return [
        r
        for r in graph.relations
        if (kind is None or r.kind == kind)
        and (relation is None or r.relation == relation.strip().lower())
        and (not wanted or touches(r.source) or touches(r.target))
        and (min_confidence is None or r.confidence >= min_confidence)
    ]


def _host(value: str) -> str | None:
    """A host name out of a record value; None for the null MX ('0 .') and anything invalid."""
    name = value.strip().lower().rstrip(".")
    name = name.removeprefix("*.")
    try:
        return normalize_domain(name)
    except ValidationError:
        return None


def _address(value: str) -> str | None:
    try:
        return ipaddress.ip_address(value.strip()).compressed
    except ValueError:
        return None


def _related(kind: str, value: str) -> str | None:
    if kind == "ip":
        return _address(value)
    if kind == "domain":
        # MX values are "<preference> <host>"
        parts = value.split()
        return _host(parts[-1]) if parts else None
    if kind == "profile":  # these platforms ignore the case of names: GitHub/Mozilla is github/mozilla
        return " ".join(value.split())[:300].lower() or None
    return " ".join(value.split())[:200] or None


def _evidence(row: ObservationRow) -> dict[str, Any]:
    return {
        "entity": f"{row.entity_type}:{row.entity_value}",
        "type": row.type,
        "value": row.value,
        "source": row.source,
        "source_url": row.source_url,
        "last_seen_at": row.last_seen_at,
    }


def _in_scope(scope: Scope, kind: str, value: str) -> bool | None:
    if kind not in {"domain", "ip", "email"}:
        return None
    return scope.allows(Target(TargetType(kind), value))


def correlate(session: Session, ref: str) -> Graph:
    investigation = get_row(session, ref)
    scope = scope_of(investigation)
    rows = list(session.scalars(select(ObservationRow).where(ObservationRow.investigation_id == investigation.id)))

    counts: dict[str, int] = defaultdict(int)
    origins: dict[str, str] = {}
    for entry in scope.targets:
        if entry.type in {TargetType.DOMAIN, TargetType.IP, TargetType.EMAIL} and not entry.value.startswith("*."):
            origins[str(entry)] = "target"

    links: dict[tuple[str, str, str], list[ObservationRow]] = defaultdict(list)
    for row in rows:
        entity = f"{row.entity_type}:{row.entity_value}"
        counts[entity] += 1
        origins.setdefault(entity, "target" if row.entity_type == "file" else "observed")
        mapping = OBSERVED.get(row.type)
        if mapping is None:
            continue
        relation, kind = mapping
        value = _related(kind, row.value)
        if value is None:
            continue
        other = f"{kind}:{value}"
        if other == entity:
            continue  # crt.sh lists the domain itself among its names
        origins.setdefault(other, "observed")
        links[(entity, relation, other)].append(row)

    graph = Graph()
    for entity_id in sorted(origins):
        kind, value = entity_id.split(":", 1)
        graph.entities.append(
            Entity(entity_id, kind, value, origins[entity_id], _in_scope(scope, kind, value), counts.get(entity_id, 0))
        )
    for (source, relation, target), evidence in sorted(links.items()):
        best = max(evidence, key=lambda r: r.confidence or 0.0)
        graph.relations.append(
            Relation(
                source,
                relation,
                target,
                "observed",
                best.confidence or 0.0,
                best.confidence_reason or "",
                tuple(_evidence(r) for r in evidence),
            )
        )
    _infer(graph)
    return graph


LINKED_REASON = (
    "An account of one links to a profile found for the other username. The link may be verified "
    "(see the observation) or only declared, and profiles change hands: this is a lead that both may "
    "have the same holder, not proof."
)


def _linked_accounts(graph: Graph) -> list[Relation]:
    """A username whose account links to a profile that another username holds."""
    holders: dict[str, list[Relation]] = defaultdict(list)
    for link in graph.observed():
        if link.relation == "has_account":
            holders[link.target].append(link)
    found = []
    for link in graph.observed():
        if link.relation != "links_to_profile":
            continue
        for holder in holders.get(link.target, []):
            if holder.source != link.source:
                found.append(
                    Relation(
                        link.source,
                        "links_to_account_of",
                        holder.source,
                        "inferred",
                        INFERRED_CONFIDENCE,
                        f"{LINKED_REASON} Linked: {link.target}.",
                        link.evidence + holder.evidence,
                    )
                )
    return found


def _infer(graph: Graph) -> None:
    members: dict[tuple[str, str], list[Relation]] = defaultdict(list)
    for link in graph.observed():
        if link.relation in INFERRED:
            members[(link.relation, link.target)].append(link)
    inferred: list[Relation] = []
    for (relation, shared), group in sorted(members.items()):
        if len(group) < 2 or len(group) > MAX_GROUP:
            continue
        name, reason = INFERRED[relation]
        for left, right in combinations(sorted(group, key=lambda r: r.source), 2):
            inferred.append(
                Relation(
                    left.source,
                    name,
                    right.source,
                    "inferred",
                    INFERRED_CONFIDENCE,
                    f"{reason} Shared: {shared}.",
                    left.evidence + right.evidence,
                )
            )
    inferred += _linked_accounts(graph)
    graph.truncated = len(inferred) > MAX_INFERRED
    graph.relations.extend(inferred[:MAX_INFERRED])


def _dot_id(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ") + '"'


def to_dot(graph: Graph, title: str) -> str:
    """Graphviz DOT: observed relations solid, inferred ones dashed and grey."""
    lines = [f"digraph {_dot_id(title)} {{", "  rankdir=LR;", '  node [shape=box, fontname="monospace"];']
    shapes = {"ip": "ellipse", "network": "folder", "registrar": "note", "issuer": "note", "email": "component"}
    for entity in graph.entities:
        style = ', style="bold"' if entity.origin == "target" else ""
        lines.append(f"  {_dot_id(entity.id)} [shape={shapes.get(entity.type, 'box')}{style}];")
    for relation in graph.relations:
        extra = ', style="dashed", color="grey", dir="none"' if relation.kind == "inferred" else ""
        lines.append(
            f"  {_dot_id(relation.source)} -> {_dot_id(relation.target)} [label={_dot_id(relation.relation)}{extra}];"
        )
    lines.append("}")
    return "\n".join(lines) + "\n"


def summary(graph: Graph) -> dict[str, int]:
    return {
        "entities": len(graph.entities),
        "observed_relations": len(graph.observed()),
        "inferred_relations": len(graph.inferred()),
    }


__all__ = ["Entity", "Graph", "Relation", "correlate", "summary", "to_dot"]
