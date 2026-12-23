"""Collection: run the enabled plugins on targets inside an investigation's scope, and on its files.

Files the analyst added (`veltrix file add`) are analysed by local plugins, with no network client.

Plugin output is untrusted: every observation is checked and cleaned before it is stored.
Network calls happen outside database transactions; each run is stored as soon as it ends.
"""

import dataclasses
import logging
import queue
import re
import threading
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from veltrix_cli.domain.scope import Scope
from veltrix_cli.domain.targets import Target, TargetType, parse_target
from veltrix_cli.errors import NotFoundError, ValidationError, VeltrixError
from veltrix_cli.i18n import N_
from veltrix_cli.plugins.base import Observation, Plugin, PluginContext
from veltrix_cli.plugins.registry import PluginInfo
from veltrix_cli.sanitize import clean_text
from veltrix_cli.services import audit, evidence, files, investigations
from veltrix_cli.services.evidence import MAX_ITEMS_PER_RUN, Recorder, RecordingDns, RecordingHttp, RecordingTls
from veltrix_cli.services.guard import Budget, bounded, guarded
from veltrix_cli.storage.database import Database
from veltrix_cli.storage.models import CollectionRunRow, InvestigationRow, ObservationRow

log = logging.getLogger("veltrix.collection")
MAX_OBSERVATIONS_PER_RUN = 500
MAX_JOBS = 16
_TYPE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_SOURCE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,99}$")


@dataclass(frozen=True)
class RunResult:
    plugin: str
    target: str
    status: str  # success | failed
    observations: int
    new: int
    error: str | None
    duration_ms: int

    def as_dict(self) -> dict[str, object]:
        return self.__dict__.copy()


@dataclass(frozen=True)
class CollectionReport:
    ref: str
    runs: list[RunResult] = field(default_factory=list)

    @property
    def failed(self) -> int:
        return sum(1 for r in self.runs if r.status == "failed")

    def as_dict(self) -> dict[str, object]:
        return {
            "investigation": self.ref,
            "runs": [r.as_dict() for r in self.runs],
            "observations": sum(r.observations for r in self.runs),
            "new": sum(r.new for r in self.runs),
            "failed": self.failed,
        }


ContextFactory = Callable[[PluginInfo], PluginContext]
ResultCallback = Callable[[RunResult], None]


class CollectionRefused(ValidationError):
    """A collection the scope does not authorize. `code` goes to the audit trail, never the target."""

    def __init__(self, message: str, code: str, *, hint: str | None = None, **values: object) -> None:
        super().__init__(message, hint=hint, **values)
        self.code = code


def _scope(item: investigations.Investigation) -> Scope:
    return Scope(owner=item.owner, purpose=item.purpose, expires_at=item.expires_at, targets=item.targets)


def collectable(target: Target) -> bool:
    return target.type is not TargetType.CIDR and not target.value.startswith("*.")


def _file_target(text: str, shas: Sequence[str]) -> Target:
    """An imported file of the investigation, from `file:<SHA-256 or 8+ characters of it>`."""
    value = text.strip().lower().removeprefix("file:")
    matches = [sha for sha in shas if len(value) >= 8 and sha.startswith(value)]
    if len(matches) != 1:
        raise NotFoundError(
            "no single file of this investigation matches '{text}'",
            hint="Use `veltrix file list` and give 8+ characters of its SHA-256.",
            text=text,
        )
    return Target(TargetType.FILE, matches[0])


def _chosen_targets(item: investigations.Investigation, targets: Sequence[str], shas: Sequence[str]) -> list[Target]:
    if not targets:
        return [t for t in item.targets if collectable(t)] + [Target(TargetType.FILE, sha) for sha in shas]
    scope = _scope(item)
    chosen = []
    for text in targets:
        if text.strip().lower().startswith("file:"):
            chosen.append(_file_target(text, shas))
            continue
        target = parse_target(text)
        if not collectable(target):
            raise CollectionRefused(
                "{target} cannot be collected",
                "not_collectable",
                hint="Give a concrete domain, IP or email.",
                target=target,
            )
        if not scope.allows(target):
            raise CollectionRefused(
                "{target} is outside the authorized scope of {ref}", "outside_scope", target=target, ref=item.ref
            )
        chosen.append(target)
    return chosen


def plan(
    item: investigations.Investigation,
    plugins: Sequence[PluginInfo],
    *,
    targets: Sequence[str] = (),
    modules: Sequence[str] = (),
    names: Sequence[str] = (),
    files: Mapping[str, str] | None = None,
    allowed: Collection[str] | None = None,
) -> list[tuple[PluginInfo, Target]]:
    """Pairs (plugin, target) to run. Refuses targets outside the scope and unknown filters.

    `allowed`, the plugins of a preset, narrows the choice like `modules` and `names`, except that
    a direct plugin it holds is skipped on a passive scope instead of refusing the collection.

    `files` maps the SHA-256 of each file added to the investigation to its media type: files are
    targets too, for the local plugins that read their type.
    """
    files = files or {}
    if item.status != "active":
        template = (
            N_("{ref} is closed: its scope authorizes no collection")
            if item.status == "closed"
            else N_("{ref} has expired: its scope authorizes no collection")
        )
        raise CollectionRefused(template, "inactive", ref=item.ref)
    chosen = _chosen_targets(item, targets, list(files))
    enabled = [p for p in plugins if p.enabled and p.plugin_class is not None]
    known_modules = {p.module for p in plugins}
    known_names = {p.name for p in plugins}
    for module in modules:
        if module not in known_modules:
            raise ValidationError("no installed plugin provides the module '{module}'", module=module)
    for name in names:
        if name not in known_names:
            raise ValidationError("no installed plugin named '{name}'", name=name)
    if allowed is not None:
        enabled = [p for p in enabled if p.name in allowed]
    if modules:
        enabled = [p for p in enabled if p.module in modules]
    if names:
        enabled = [p for p in enabled if p.name in names]
    if "direct" not in item.methods:
        named_direct = sorted(p.name for p in enabled if p.method == "direct" and p.name in names)
        if named_direct:
            raise CollectionRefused(
                N_("{plugin} contacts the targets directly: the scope of {ref} authorizes passive collection only"),
                "method",
                hint=N_("Create the investigation with --allow-direct when direct contact is authorized."),
                plugin=named_direct[0],
                ref=item.ref,
            )
        enabled = [p for p in enabled if p.method != "direct"]
    pairs = [
        (p, t)
        for t in dict.fromkeys(chosen)
        for p in enabled
        if t.type.value in p.supported_targets and (t.type is not TargetType.FILE or _reads(p, files[t.value]))
    ]
    if not pairs:
        raise ValidationError("no enabled plugin supports these targets", hint="See `veltrix plugins list`.")
    return pairs


def _reads(info: PluginInfo, media_type: str) -> bool:
    return info.plugin_class is not None and media_type in info.plugin_class.media_types


def unconfigured(plugins: Sequence[PluginInfo], has_secret: Callable[[str], bool]) -> dict[str, list[str]]:
    """Enabled plugins missing a secret they need, with the names of the missing secrets."""
    return {
        p.name: missing
        for p in plugins
        if p.enabled and (missing := [name for name in p.required_configuration if not has_secret(name)])
    }


def without(plugins: Sequence[PluginInfo], names: Mapping[str, object]) -> list[PluginInfo]:
    """The same plugins, those named left out of collection (kept known, so filters still resolve)."""
    return [dataclasses.replace(p, enabled=False) if p.name in names else p for p in plugins]


def skipped_direct(item: investigations.Investigation, plugins: Sequence[PluginInfo]) -> list[str]:
    """Enabled direct plugins left out because the scope authorizes passive collection only."""
    if "direct" in item.methods:
        return []
    return sorted(p.name for p in plugins if p.enabled and p.plugin_class is not None and p.method == "direct")


def _checked(raw: object, plugin: str, method: str = "passive") -> Observation:
    """Validate one plugin output item; raise ValueError when it cannot be trusted at all."""
    if not isinstance(raw, Observation):
        raise ValueError("not an Observation")
    if not _TYPE.match(raw.type) or not _SOURCE.match(raw.source):
        raise ValueError(f"invalid type or source name from {plugin}")
    if raw.collected_at.tzinfo is None:
        raise ValueError("naive collection time")
    url = clean_text(raw.source_url, limit=2048) if raw.source_url else None
    if url is not None and not url.startswith("https://"):
        url = None
    confidence = raw.confidence if raw.confidence is None or 0.0 <= raw.confidence <= 1.0 else None
    value = clean_text(raw.value)
    if not value:
        raise ValueError("empty value")
    return Observation(
        type=raw.type,
        value=value,
        source=raw.source,
        source_url=url,
        collected_at=raw.collected_at,
        method=method,  # what the plugin declared and the guards enforced, not what it claims
        confidence=confidence,
        confidence_reason=clean_text(raw.confidence_reason, limit=500) if raw.confidence_reason else None,
        valid_until=raw.valid_until if raw.valid_until is None or raw.valid_until.tzinfo else None,
        extra={str(k)[:64]: v for k, v in raw.extra.items() if isinstance(v, str | int | float | bool | list | None)},
    )


def _store(
    session: Session,
    investigation_id: str,
    run: CollectionRunRow,
    target: Target,
    observations: list[Observation],
    raw: tuple[Path, Recorder] | None = None,
) -> int:
    session.add(run)
    session.flush()
    links = evidence.store(session, raw[0], investigation_id, run, raw[1]) if raw else {}
    file_evidence = (
        files.evidence_id(session, investigation_id, target.value) if target.type is TargetType.FILE else None
    )
    new = 0
    for obs in observations:
        existing = session.scalar(
            select(ObservationRow).where(
                ObservationRow.investigation_id == investigation_id,
                ObservationRow.plugin == run.plugin,
                ObservationRow.entity_type == target.type.value,
                ObservationRow.entity_value == target.value,
                ObservationRow.type == obs.type,
                ObservationRow.value == obs.value,
            )
        )
        locator = obs.source_url or obs.extra.get("evidence_locator")
        evidence_id = file_evidence or (links.get(locator) if isinstance(locator, str) else None)
        if existing is not None:
            existing.last_seen_at = obs.collected_at
            existing.valid_until = obs.valid_until
            existing.run_id = run.id
            existing.evidence_id = evidence_id or existing.evidence_id
            continue
        new += 1
        session.add(
            ObservationRow(
                investigation_id=investigation_id,
                run_id=run.id,
                entity_type=target.type.value,
                entity_value=target.value,
                type=obs.type,
                value=obs.value,
                source=obs.source,
                source_url=obs.source_url,
                plugin=run.plugin,
                method=obs.method,
                confidence=obs.confidence,
                confidence_reason=obs.confidence_reason,
                first_seen_at=obs.collected_at,
                last_seen_at=obs.collected_at,
                valid_until=obs.valid_until,
                extra=obs.extra,
                evidence_id=evidence_id,
            )
        )
    return new


def _recording(context: PluginContext, recorder: Recorder, plugin: Plugin) -> PluginContext:
    """The same context, with clients that keep every raw response as evidence."""
    return dataclasses.replace(
        context,
        http=RecordingHttp(context.http, recorder, plugin.redact_evidence) if context.http else None,
        dns=RecordingDns(context.dns, recorder) if context.dns else None,
        tls=RecordingTls(context.tls, recorder) if context.tls else None,
    )


def _run_one(
    info: PluginInfo,
    target: Target,
    context: PluginContext,
    recorder: Recorder | None,
    scope: Scope,
    stop: threading.Event | None = None,
) -> tuple[list[Observation], str | None]:
    if info.plugin_class is None:  # filtered out by plan(); kept for safety
        return [], "plugin class not loaded"
    if info.method == "direct" and not scope.allows_method("direct"):  # refused by plan(); kept for safety
        return [], "direct contact is not authorized by the scope"
    plugin = info.plugin_class()
    if target.type is TargetType.FILE or info.method == "local":
        if info.method != "local" or context.file is None:  # kept for safety: plan() pairs them
            return [], "file targets are analysed by local plugins only"
        context = dataclasses.replace(context, http=None, dns=None, tls=None)
    else:
        context = guarded(dataclasses.replace(context, file=None), scope, info.method)
        if recorder is not None:
            context = _recording(context, recorder, plugin)
        context = bounded(context, Budget(plugin.time_budget_seconds, stop))
    try:
        plugin.validate(target, context)
        raw = plugin.execute(target, context)
    except VeltrixError as exc:
        return [], exc.message
    except Exception as exc:  # a plugin can fail in any way; the run records it
        log.debug("plugin %s failed", info.name, exc_info=True)
        return [], f"plugin error ({exc.__class__.__name__})"
    kept: list[Observation] = []
    for item in list(raw)[:MAX_OBSERVATIONS_PER_RUN]:
        try:
            kept.append(_checked(item, info.name, info.method))
        except ValueError as exc:
            log.warning("observation from %s dropped: %s", info.name, exc)
    return kept, None


def _with_file(
    database: Database, context: PluginContext, root: Path | None, investigation_id: str, sha256: str
) -> tuple[PluginContext, str | None]:
    if root is None:
        return context, "no file store given"
    try:
        with database.session() as session:
            local = files.load(session, root, investigation_id, sha256)
    except VeltrixError as exc:
        return context, exc.message
    return dataclasses.replace(context, file=local), None


def run(
    database: Database,
    ref: str,
    pairs: list[tuple[PluginInfo, Target]],
    context_for: ContextFactory,
    on_result: ResultCallback | None = None,
    evidence_dir: Path | None = None,
    files_dir: Path | None = None,
    preset: str | None = None,
    jobs: int = 1,
) -> CollectionReport:
    """Run each (plugin, target) pair. With `evidence_dir`, raw responses are kept as evidence.

    File targets are read from `files_dir` (the evidence store), after checking their hash.
    With `jobs` above 1, network runs go in parallel; two runs of one plugin never do. Each run
    is stored as soon as it ends: an interruption (Ctrl+C) keeps the finished ones.
    """
    with database.session() as session:
        row = session.scalar(select(InvestigationRow).where(InvestigationRow.number == investigations.parse_ref(ref)))
        if row is None:
            raise ValidationError("{ref} disappeared", ref=ref)
        investigation_id, inv_ref, scope = row.id, row.ref, investigations.scope_of(row)
    report = CollectionReport(inv_ref)
    stop = threading.Event()
    order: dict[int, int] = {}  # position of each stored run in the plan

    def prepare(info: PluginInfo, target: Target, index: int) -> _Job:  # in this thread: it may read the database
        recorder = (
            Recorder(max_items=info.plugin_class.max_evidence_items if info.plugin_class else MAX_ITEMS_PER_RUN)
            if evidence_dir is not None and target.type is not TargetType.FILE
            else None
        )
        context, error = context_for(info), None
        if target.type is TargetType.FILE:
            context, error = _with_file(database, context, files_dir, investigation_id, target.value)
        return _Job(info, target, context, error, recorder, index)

    def execute(job: _Job) -> _Done:  # may run in a worker thread: no database access here
        started, clock = datetime.now(UTC), time.monotonic()
        observations, error = (
            ([], job.error) if job.error else _run_one(job.info, job.target, job.context, job.recorder, scope, stop)
        )
        return _Done(job, observations, error, started, int((time.monotonic() - clock) * 1000))

    def keep(done: _Done) -> None:  # in this thread: writes go through one connection
        job = done.job
        run_row = CollectionRunRow(
            investigation_id=investigation_id,
            plugin=job.info.name,
            plugin_version=job.info.version,
            target_type=job.target.type.value,
            target_value=job.target.value,
            started_at=done.started,
            finished_at=datetime.now(UTC),
            status="failed" if done.error else "success",
            error=clean_text(done.error, limit=500) if done.error else None,
            observation_count=len(done.observations),
        )
        with database.session() as session:
            raw = (evidence_dir, job.recorder) if evidence_dir is not None and job.recorder is not None else None
            new = _store(session, investigation_id, run_row, job.target, done.observations, raw)
        target = job.target
        shown = f"file:{target.value[:12]}" if target.type is TargetType.FILE else str(target)
        result = RunResult(job.info.name, shown, run_row.status, len(done.observations), new, run_row.error, done.ms)
        order[id(result)] = job.index
        report.runs.append(result)
        if on_result is not None:
            on_result(result)

    try:
        if jobs <= 1:
            for index, (info, target) in enumerate(pairs):
                keep(execute(prepare(info, target, index)))
        else:
            _in_parallel(pairs, prepare, execute, keep, stop, min(jobs, MAX_JOBS))
    except KeyboardInterrupt:
        report.runs.sort(key=lambda r: order[id(r)])
        _record_run(database, inv_ref, pairs, report, preset, interrupted=True)
        raise
    report.runs.sort(key=lambda r: order[id(r)])  # the order of the plan, whatever ended first
    _record_run(database, inv_ref, pairs, report, preset)
    return report


@dataclass(frozen=True)
class _Job:
    info: PluginInfo
    target: Target
    context: PluginContext
    error: str | None
    recorder: Recorder | None
    index: int


@dataclass(frozen=True)
class _Done:
    job: _Job
    observations: list[Observation]
    error: str | None
    started: datetime
    ms: int


def _in_parallel(
    pairs: list[tuple[PluginInfo, Target]],
    prepare: Callable[[PluginInfo, Target, int], _Job],
    execute: Callable[[_Job], _Done],
    keep: Callable[[_Done], None],
    stop: threading.Event,
    jobs: int,
) -> None:
    """Files first, in this thread (they are read from the evidence store and parsed in their own
    process). Then one chain per plugin, its targets one after the other, `jobs` chains at a time:
    two runs of one plugin never overlap, so a plugin's own pacing still holds. The results come
    back to this thread, which alone writes to the database, as soon as each run ends."""
    chains: dict[str, list[_Job]] = {}
    for index, (info, target) in enumerate(pairs):
        if target.type is TargetType.FILE:
            keep(execute(prepare(info, target, index)))
        else:
            chains.setdefault(info.name, []).append(prepare(info, target, index))
    if not chains:
        return
    results: queue.Queue[_Done] = queue.Queue()

    def work(chain: list[_Job]) -> None:
        for job in chain:
            if stop.is_set():
                return
            results.put(execute(job))

    pool = ThreadPoolExecutor(max_workers=min(jobs, len(chains)), thread_name_prefix="collect")
    futures = [pool.submit(work, chain) for chain in chains.values()]

    def broken() -> None:
        for future in futures:
            if future.done() and (failure := future.exception()) is not None:
                raise failure from None  # a chain that broke (Ctrl+C in a plugin): its own traceback is kept

    try:
        while not (all(f.done() for f in futures) and results.empty()):
            try:
                keep(results.get(timeout=0.1))
            except queue.Empty:
                broken()
        broken()
    except BaseException:
        stop.set()  # the running plugins fail at their next network call, the chains stop
        pool.shutdown(wait=True, cancel_futures=True)
        while not results.empty():
            keep(results.get_nowait())  # what ended before the stop is kept
        raise
    pool.shutdown()


def _record_run(
    database: Database,
    inv_ref: str,
    pairs: list[tuple[PluginInfo, Target]],
    report: CollectionReport,
    preset: str | None,
    *,
    interrupted: bool = False,
) -> None:
    result = "interrupted" if interrupted else "success" if report.failed == 0 else "partial"
    with database.session() as session:
        audit.record(
            session,
            "collection.run",
            object_ref=inv_ref,
            result=result,
            details={
                "runs": len(report.runs),
                "planned": len(pairs),
                "failed": report.failed,
                "observations": sum(r.observations for r in report.runs),
                "plugins": sorted({info.name for info, _ in pairs}),
                "methods": sorted({info.method for info, _ in pairs}),
                "kinds": sorted({t.type.value for _, t in pairs}),
            }
            | ({"preset": preset} if preset else {}),
        )


def recent_successes(session: Session, ref: str, since: datetime) -> set[tuple[str, str, str]]:
    """(plugin, target type, target value) of the runs that succeeded since then."""
    investigation = investigations.get_row(session, ref)
    rows = session.execute(
        select(CollectionRunRow.plugin, CollectionRunRow.target_type, CollectionRunRow.target_value).where(
            CollectionRunRow.investigation_id == investigation.id,
            CollectionRunRow.status == "success",
            CollectionRunRow.started_at >= since,
        )
    )
    return {(plugin, kind, value) for plugin, kind, value in rows}


def record_refusal(database: Database, ref: str, code: str) -> None:
    """Keep a trace of a refused collection (target outside scope, inactive investigation)."""
    with database.session() as session:
        audit.record(session, "collection.refused", object_ref=ref, result="refused", details={"reason": code})


def cache_dir(base: Path, plugin: str) -> Path:
    return base / "cache" / re.sub(r"[^a-z0-9_.-]", "_", plugin.lower())
