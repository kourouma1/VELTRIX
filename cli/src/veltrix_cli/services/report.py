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
from veltrix_cli.services import audit, correlation, investigations, observations

MAX_OBSERVATIONS = 100_000
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; form-action 'none'; base-uri 'none'"


class ReportFormat(StrEnum):
    JSON = "json"
    MARKDOWN = "md"
    HTML = "html"


@dataclass(frozen=True)
class Report:
    data: dict[str, Any]
    text: str
    format: ReportFormat


def _limitations() -> list[str]:
    return [
        _("Passive collection only: public sources were queried, nothing was sent to the targets."),
        _("Each fact is true at its collection time; DNS, RDAP and certificate data change over time."),
        _("A source can be wrong, incomplete or out of date: verify an important fact with a second source."),
        _("Inferred relations are calculated from observed facts; they are leads to verify, not findings."),
        _("Confidence levels describe how direct the evidence is; they are not probabilities."),
    ]


def build(session: Session, ref: str, *, now: datetime | None = None) -> dict[str, Any]:
    investigation = investigations.show(session, ref)
    runs = observations.list_runs(session, ref, limit=MAX_OBSERVATIONS)
    facts = observations.list_observations(session, ref, limit=MAX_OBSERVATIONS)
    graph = correlation.correlate(session, ref)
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
            "complete": len(facts) < MAX_OBSERVATIONS and not graph.truncated,
        },
        "investigation": investigation.as_dict(),
        "summary": {
            "observations": len(facts),
            "entities": len(graph.entities),
            "observed_relations": len(graph.observed()),
            "inferred_relations": len(graph.inferred()),
            "runs": len(runs),
            "runs_by_status": dict(sorted(statuses.items())),
        },
        "runs": [r.as_dict() for r in runs],
        "observations": dict(sorted(by_entity.items())),
        "entities": [e.as_dict() for e in graph.entities],
        "relations": {
            "observed": [r.as_dict() for r in graph.observed()],
            "inferred": [r.as_dict() for r in graph.inferred()],
        },
        "limitations": _limitations(),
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
    out += [f"## {md(_('Summary'))}", ""]
    out += _md_table(
        [_("Item"), _("Count")],
        [
            [_("Observations"), summary["observations"]],
            [_("Entities"), summary["entities"]],
            [_("Observed relations"), summary["observed_relations"]],
            [_("Inferred relations"), summary["inferred_relations"]],
            [_("Collection runs"), summary["runs"]],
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
            [_("Type"), _("Value"), _("Source"), _("Confidence"), _("Last seen")],
            [[f["type"], f["value"], f["source"], _confidence(f["confidence"]), f["last_seen_at"]] for f in facts],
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
    env.globals.update(_=_, confidence=_confidence, yes_no=_yes_no)
    return env.get_template("report.html.j2").render(data=data, csp=CSP, lang=language())


# -- output -----------------------------------------------------------------------------------


def generate(session: Session, ref: str, fmt: ReportFormat) -> Report:
    data = build(session, ref)
    if fmt is ReportFormat.JSON:
        text = to_json(data) + "\n"
    elif fmt is ReportFormat.MARKDOWN:
        text = to_markdown(data)
    else:
        text = to_html(data)
    audit.record(
        session,
        "report.generate",
        object_ref=data["investigation"]["ref"],
        details={"format": fmt.value, **{k: v for k, v in data["summary"].items() if k != "runs_by_status"}},
    )
    return Report(data, text, fmt)


def write(text: str, path: Path, *, force: bool = False) -> Path:
    """Write the report atomically, readable by its owner only, never replacing a file unless asked."""
    path = path.expanduser()
    if path.is_dir():
        raise ValidationError(f"{path} is a directory", hint="Give a file name, e.g. report.html.")
    if path.exists() and not force:
        raise ValidationError(f"{path} already exists", hint="Choose another name or pass --force to replace it.")
    if not path.parent.is_dir():
        raise ValidationError(f"the folder {path.parent} does not exist")
    try:
        descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".veltrix-report-", suffix=".tmp")
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(text)
            Path(temporary).chmod(0o600)
            Path(temporary).replace(path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise
    except OSError as exc:
        raise StorageError(f"cannot write {path}: {exc.strerror}") from exc
    return path
