"""Investigation reports, built only from what is stored: scope, runs, observations, graph.

A report never adds a finding. Observed facts, inferred relations and the limits of the
collection are kept apart, so a reader cannot take an inference for a fact.
"""

import os
import tempfile
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape
from sqlalchemy.orm import Session

from veltrix_cli import __version__
from veltrix_cli.errors import StorageError, ValidationError
from veltrix_cli.i18n import _, language
from veltrix_cli.output import to_json
from veltrix_cli.services import (
    annotations,
    audit,
    correlation,
    evidence,
    investigations,
    observations,
    scope_changes,
    seals,
    stix,
    timestamps,
)
from veltrix_cli.services.annotations import Kind

MAX_OBSERVATIONS = 100_000
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; form-action 'none'; base-uri 'none'"


class ReportFormat(StrEnum):
    JSON = "json"
    MARKDOWN = "md"
    HTML = "html"
    STIX = "stix"


@dataclass(frozen=True)
class Report:
    data: dict[str, Any]
    text: str
    format: ReportFormat


THREAT_TYPES = ("threat.", "greynoise.", "internetdb.", "urlhaus.", "threatfox.", "otx.", "virustotal.")
PEOPLE_TYPES = ("account.",)
SOCIAL_TYPES = ("social.",)


def _limitations(
    methods: tuple[str, ...],
    files: bool = False,
    stamped: bool = False,
    threat: bool = False,
    people: bool = False,
    social: bool = False,
) -> list[str]:
    reach = (
        _(
            "Passive and direct collection: public sources were queried, and the targets received ordinary "
            "requests (one page, one TLS handshake), as a visitor's. Web and TLS facts describe one response."
        )
        if "direct" in methods
        else _("Passive collection only: public sources were queried, nothing was sent to the targets.")
    )
    local = (
        [
            _(
                "Files added by the analyst were analysed offline, in an isolated process. Their metadata is "
                "written by software and anyone can edit it: authors, dates and GPS positions are leads, not "
                "proof. The files were not scanned for malware."
            )
        ]
        if files
        else []
    )
    attested = (
        [
            _(
                "Timestamps: an RFC 3161 authority attests that a seal's manifest existed at its time, as far as that "
                "authority is trusted. Their status is the one checked when this report was generated."
            )
        ]
        if stamped
        else []
    )
    reputation = (
        [
            _(
                "Threat lists and reputation services describe what their maintainers saw, at the time given: a "
                "listed address can be a Tor relay, a shared or compromised machine, or out of date, and an absent "
                "one is not proven harmless. Reported vulnerabilities are inferred from banners, never tested."
            )
        ]
        if threat
        else []
    )
    accounts = (
        [
            _(
                "Accounts found for a username show that an account with that name exists on a platform, not who "
                "holds it: unrelated people share usernames, and accounts are renamed or impersonated. Only the "
                "profile address, the name, the creation date and the type were kept."
            )
        ]
        if people
        else []
    )
    links = (
        [
            _(
                "Links found on accounts are what their holders declared, or what a platform verified (Mastodon "
                "rel=me, Keybase proofs) at a given time. A verified link shows one holder controlled both ends "
                "then, never who that holder is. No posts were collected."
            )
        ]
        if social
        else []
    )
    return [
        reach,
        *local,
        *attested,
        *reputation,
        *accounts,
        *links,
        _("Each fact is true at its collection time; DNS, RDAP and certificate data change over time."),
        _("A source can be wrong, incomplete or out of date: verify an important fact with a second source."),
        _("Inferred relations are calculated from observed facts; they are leads to verify, not findings."),
        _("Confidence levels describe how direct the evidence is; they are not probabilities."),
        _("Notes and hypotheses are the analyst's words, not collected facts."),
        _("Redacted evidence had personal data removed before storage; the hash of the original is kept."),
        _(
            "Seals are signed with the analyst's local key and dated by the local clock: they show the evidence did "
            "not change after sealing, not when it was received. Check them with `veltrix evidence verify`."
        ),
    ]


def build(session: Session, ref: str, *, now: datetime | None = None, tsa_roots: Path | None = None) -> dict[str, Any]:
    investigation = investigations.show(session, ref)
    runs = observations.list_runs(session, ref, limit=MAX_OBSERVATIONS)
    facts = observations.list_observations(session, ref, limit=MAX_OBSERVATIONS)
    graph = correlation.correlate(session, ref)
    proofs = evidence.list_evidence(session, ref, limit=MAX_OBSERVATIONS)
    notes = annotations.list_all(session, ref, Kind.NOTE)
    hypotheses = annotations.list_all(session, ref, Kind.HYPOTHESIS)
    sealed = seals.list_seals(session, ref)
    history = investigations.history(session, ref)
    stamps = timestamps.check(session, tsa_roots, investigations.get_row(session, ref)) if tsa_roots is not None else []
    by_entity: dict[str, list[dict[str, object]]] = defaultdict(list)
    for fact in facts:
        by_entity[fact.entity].append(fact.as_dict())
    statuses: dict[str, int] = defaultdict(int)
    for run in runs:
        statuses[run.status] += 1
    return {
        "report": {
            "generated_at": now or datetime.now(UTC),
            "generator": f"VELTRIX OSINT CLI {__version__}",
            "complete": len(facts) < MAX_OBSERVATIONS and len(proofs) < MAX_OBSERVATIONS and not graph.truncated,
        },
        "investigation": investigation.as_dict(),
        "scope_history": [c.as_dict() | {"label": c.label(), "summary": c.summary()} for c in history],
        "summary": {
            "observations": len(facts),
            "entities": len(graph.entities),
            "observed_relations": len(graph.observed()),
            "inferred_relations": len(graph.inferred()),
            "runs": len(runs),
            "runs_by_status": dict(sorted(statuses.items())),
            "evidence": len(proofs),
            "notes": len(notes),
            "hypotheses": len(hypotheses),
            "seals": len(sealed),
            "timestamps": len(stamps),
            "scope_changes": sum(1 for c in history if c.kind != scope_changes.CREATED),
        },
        "runs": [r.as_dict() for r in runs],
        "observations": dict(sorted(by_entity.items())),
        "entities": [e.as_dict() for e in graph.entities],
        "relations": {
            "observed": [r.as_dict() for r in graph.observed()],
            "inferred": [r.as_dict() for r in graph.inferred()],
        },
        "hypotheses": [h.as_dict() for h in hypotheses],
        "notes": [n.as_dict() for n in notes],
        "evidence": [e.as_dict() for e in proofs],
        "seals": [s.as_dict() for s in sealed],
        "timestamps": [s.as_dict() for s in stamps],
        "limitations": _limitations(
            investigation.methods,
            any(p.kind == "file" for p in proofs),
            bool(stamps),
            any(str(f["type"]).startswith(THREAT_TYPES) for facts in by_entity.values() for f in facts),
            any(str(f["type"]).startswith(PEOPLE_TYPES) for facts in by_entity.values() for f in facts),
            any(str(f["type"]).startswith(SOCIAL_TYPES) for facts in by_entity.values() for f in facts),
        ),
    }


# -- Markdown ---------------------------------------------------------------------------------

_MD_SPECIAL = str.maketrans({c: "\\" + c for c in "\\`*_{}[]<>()#!|~"})


def md(value: object) -> str:
    """Escape a value for Markdown: no link, image, HTML or table break can come from the data."""
    if value is None:
        return "—"
    if isinstance(value, datetime):
        value = value.isoformat(timespec="seconds")
    return " ".join(str(value).split()).translate(_MD_SPECIAL)


def _md_table(headers: list[str], rows: list[list[object]]) -> list[str]:
    lines = ["| " + " | ".join(md(h) for h in headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(md(c) for c in row) + " |" for row in rows]
    return [*lines, ""]


def _confidence(value: object) -> str:
    if not isinstance(value, float | int):
        return "—"
    return _("high") if value >= 0.8 else _("medium") if value >= 0.5 else _("low")


def to_markdown(data: dict[str, Any]) -> str:
    inv = data["investigation"]
    summary = data["summary"]
    out = [f"# {md(inv['ref'])} — {md(inv['name'])}", ""]
    out += [f"*{md(_('Generated'))} {md(data['report']['generated_at'])} · {md(data['report']['generator'])}*", ""]
    if not data["report"]["complete"]:
        out += [f"> **{md(_('Incomplete report'))}** — {md(_('some limits were reached; see the JSON export.'))}", ""]
    out += [f"## {md(_('Scope'))}", ""]
    out += _md_table(
        [_("Field"), _("Value")],
        [
            [_("Owner"), inv["owner"]],
            [_("Purpose"), inv["purpose"]],
            [_("Status"), _(inv["status"])],
            [_("Methods"), ", ".join(inv["methods"])],
            [_("Targets"), ", ".join(inv["targets"])],
            [_("Created"), inv["created_at"]],
            [_("Expires"), inv["expires_at"]],
        ],
    )
    out += [f"## {md(_('Scope history'))}", ""]
    out += (
        _md_table(
            ["#", _("Date"), _("Change"), _("Details"), _("By"), _("Reason")],
            [
                [c["number"], c["changed_at"], c["label"], c["summary"], c["actor"], c["reason"]]
                for c in data["scope_history"]
            ],
        )
        if data["scope_history"]
        else [md(_("No change recorded: this investigation was created before the scope history existed.")), ""]
    )
    out += [f"## {md(_('Summary'))}", ""]
    out += _md_table(
        [_("Item"), _("Count")],
        [
            [_("Observations"), summary["observations"]],
            [_("Entities"), summary["entities"]],
            [_("Observed relations"), summary["observed_relations"]],
            [_("Inferred relations"), summary["inferred_relations"]],
            [_("Collection runs"), summary["runs"]],
            [_("Evidence"), summary["evidence"]],
            [_("Hypotheses"), summary["hypotheses"]],
            [_("Notes"), summary["notes"]],
        ],
    )
    out += [f"## {md(_('Collection runs'))}", ""]
    out += _md_table(
        [_("Started"), _("Plugin"), _("Target"), _("Status"), _("Observations"), _("Error")],
        [
            [r["started_at"], r["plugin"], r["target"], _(r["status"]), r["observations"], r["error"]]
            for r in data["runs"]
        ],
    )
    out += [f"## {md(_('Observed facts'))}", ""]
    for entity, facts in data["observations"].items():
        out += [f"### {md(entity)}", ""]
        out += _md_table(
            [_("Type"), _("Value"), _("Source"), _("Method"), _("Confidence"), _("Last seen")],
            [
                [f["type"], f["value"], f["source"], _(f["method"]), _confidence(f["confidence"]), f["last_seen_at"]]
                for f in facts
            ],
        )
    out += [f"## {md(_('Entities'))}", ""]
    out += _md_table(
        [_("Type"), _("Value"), _("Origin"), _("In scope"), _("Observations")],
        [[e["type"], e["value"], _(e["origin"]), _yes_no(e["in_scope"]), e["observations"]] for e in data["entities"]],
    )
    out += [f"## {md(_('Observed relations'))}", ""]
    out += _relations_md(data["relations"]["observed"])
    out += [f"## {md(_('Inferred relations — to verify'))}", ""]
    out += [md(_("Calculated from several observed facts. They are leads, not findings.")), ""]
    out += _relations_md(data["relations"]["inferred"], reasons=True)
    out += [f"## {md(_('Hypotheses — analyst assessments, not facts'))}", ""]
    out += (
        _md_table(
            [_("Ref"), _("Status"), _("About"), _("Hypothesis"), _("Reason"), _("Author")],
            [
                [h["ref"], _(h["status"]), h["about"], h["text"], h["status_reason"], h["author"]]
                for h in data["hypotheses"]
            ],
        )
        if data["hypotheses"]
        else [md(_("None.")), ""]
    )
    out += [f"## {md(_('Analyst notes'))}", ""]
    out += (
        _md_table(
            [_("Ref"), _("About"), _("Note"), _("Author"), _("Created")],
            [[n["ref"], n["about"], n["text"], n["author"], n["created_at"]] for n in data["notes"]],
        )
        if data["notes"]
        else [md(_("None.")), ""]
    )
    out += [f"## {md(_('Evidence'))}", ""]
    out += (
        _md_table(
            [_("Ref"), _("Plugin"), _("Source"), _("Status"), _("Size"), "SHA-256", _("Redacted")],
            [
                [e["ref"], e["plugin"], e["locator"], e["status"], e["size"], e["sha256"], _yes_no(e["redacted"])]
                for e in data["evidence"]
            ],
        )
        if data["evidence"]
        else [md(_("None.")), ""]
    )
    out += [f"## {md(_('Seals'))}", ""]
    out += (
        _md_table(
            [_("Seal"), _("Sealed"), _("Reason"), _("Evidence"), _("Manifest"), _("Key")],
            [
                [s["ref"], s["sealed_at"], _(s["reason"]), s["items"], s["manifest_sha256"], s["key_fingerprint"]]
                for s in data["seals"]
            ],
        )
        if data["seals"]
        else [md(_("None.")), ""]
    )
    if data["timestamps"]:
        out += [f"## {md(_('Timestamps'))}", ""]
        out += _md_table(
            [_("Seal"), _("Authority"), _("Authority time"), _("Status"), _("Root")],
            [
                [t["seal"], t["tsa"], t["gen_time"], _(timestamps.LABELS[t["status"]]), t["root_sha256"] or "—"]
                for t in data["timestamps"]
            ],
        )
    out += [f"## {md(_('Limitations'))}", ""]
    out += [f"- {md(item)}" for item in data["limitations"]]
    return "\n".join(out) + "\n"


def _relations_md(relations: list[dict[str, Any]], *, reasons: bool = False) -> list[str]:
    if not relations:
        return [md(_("None.")), ""]
    headers = [_("From"), _("Relation"), _("To"), _("Confidence"), _("Evidence")]
    rows: list[list[object]] = [
        [r["source"], r["relation"], r["target"], f"{r['confidence']:.1f}", len(r["evidence"])] for r in relations
    ]
    if reasons:
        headers.append(_("Why"))
        for row, relation in zip(rows, relations, strict=True):
            row.append(relation["reason"])
    return _md_table(headers, rows)


def _yes_no(value: object) -> str:
    return "—" if value is None else _("yes") if value else _("no")


# -- HTML -------------------------------------------------------------------------------------


def to_html(data: dict[str, Any]) -> str:
    env = Environment(
        loader=PackageLoader("veltrix_cli", "templates"),
        autoescape=select_autoescape(["html", "j2"], default=True),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["when"] = lambda v: (
        "—" if v is None else v.isoformat(timespec="seconds") if isinstance(v, datetime) else v
    )
    env.globals.update(_=_, confidence=_confidence, yes_no=_yes_no, labels=timestamps.LABELS)
    return env.get_template("report.html.j2").render(data=data, csp=CSP, lang=language())


# -- output -----------------------------------------------------------------------------------


def generate(
    session: Session,
    ref: str,
    fmt: ReportFormat,
    tsa_roots: Path | None = None,
    tlp: stix.Tlp = stix.Tlp.AMBER,
) -> Report:
    data = build(session, ref, tsa_roots=tsa_roots)
    if fmt is ReportFormat.JSON:
        text = to_json(data) + "\n"
    elif fmt is ReportFormat.MARKDOWN:
        text = to_markdown(data)
    elif fmt is ReportFormat.STIX:
        text = stix.to_stix(data, tlp)
    else:
        text = to_html(data)
    details: dict[str, object] = {"format": fmt.value}
    if fmt is ReportFormat.STIX:
        details["tlp"] = tlp.value
    details.update({k: v for k, v in data["summary"].items() if k != "runs_by_status"})
    audit.record(session, "report.generate", object_ref=data["investigation"]["ref"], details=details)
    return Report(data, text, fmt)


def write(content: str | bytes, path: Path, *, force: bool = False) -> Path:
    """Write a file atomically, readable by its owner only, never replacing a file unless asked."""
    path = path.expanduser()
    if path.is_dir():
        raise ValidationError("{path} is a directory", hint="Give a file name, e.g. report.html.", path=path)
    if path.exists() and not force:
        raise ValidationError(
            "{path} already exists", hint="Choose another name or pass --force to replace it.", path=path
        )
    if not path.parent.is_dir():
        raise ValidationError("the folder {path} does not exist", path=path.parent)
    try:
        descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".veltrix-report-", suffix=".tmp")
        try:
            data = content.encode("utf-8") if isinstance(content, str) else content
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
            Path(temporary).chmod(0o600)
            Path(temporary).replace(path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise
    except OSError as exc:
        raise StorageError("cannot write {path}: {details}", path=path, details=exc.strerror) from exc
    return path
