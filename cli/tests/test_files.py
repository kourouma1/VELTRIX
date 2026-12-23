"""Lot 7: files added by the analyst, analysed offline in an isolated process. Synthetic data only."""

import hashlib
import sqlite3
import stat
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import ClassVar

import pytest

import isolated_jobs
import samples
from conftest import SCOPE, Run
from fakes import entry_points
from veltrix_cli.domain.media import sniff
from veltrix_cli.domain.scope import Scope
from veltrix_cli.domain.targets import Target, TargetType, parse_target
from veltrix_cli.errors import AnalysisError, ValidationError
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.plugins import registry
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin import documents, images
from veltrix_cli.plugins.builtin._isolated import run_isolated

NOW = datetime(2026, 1, 1, tzinfo=UTC).isoformat()
DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
SYNTHETIC_PASSWORD = "synthetic-test-only"  # noqa: S105 - protects a generated test PDF


def _facts(observations: list[Observation]) -> dict[str, str]:
    return {o.type: o.value for o in observations}


def _write(folder: Path, name: str, content: bytes) -> Path:
    path = folder / name
    path.write_bytes(content)
    return path


def _sql(isolated: Path, statement: str) -> list[tuple[object, ...]]:
    with closing(sqlite3.connect(isolated / "data" / "veltrix.db")) as db, db:
        return db.execute(statement).fetchall()


# --- content sniffing -------------------------------------------------------------------------


def test_the_type_is_read_from_the_content_never_the_name() -> None:
    assert sniff(samples.jpeg()) == "image/jpeg"
    assert sniff(samples.png()) == "image/png"
    assert sniff(samples.pdf()) == "application/pdf"
    assert sniff(samples.docx()) == DOCX
    assert sniff(b"plain text that claims to be a .jpg") is None
    assert sniff(b"PK\x03\x04 not really an archive") is None
    assert sniff(b"MZ\x90\x00 an executable") is None


# --- image analysis (called directly; the isolation is tested below) ---------------------------


def test_image_metadata_is_read_with_a_medium_confidence() -> None:
    found = images.analyse_image(samples.jpeg(), NOW)
    facts = _facts(found)
    assert facts["image.format"] == "JPEG" and facts["image.dimensions"] == "64x48"
    assert facts["image.camera"] == "ExampleCam X100"  # the make is not repeated
    assert facts["image.software"] == "Example Editor 2.1" and facts["image.author"] == samples.AUTHOR
    assert facts["image.taken_at"] == "2024-05-17T14:03:22" and facts["image.has_gps"] == "true"
    assert len(facts["image.dhash"]) == 16
    by_type = {o.type: o for o in found}
    assert by_type["image.author"].confidence == 0.6 and "edit" in (by_type["image.author"].confidence_reason or "")
    assert by_type["image.format"].confidence == 0.9
    assert all(o.method == "local" and o.source_url is None for o in found)


def test_similar_images_have_close_perceptual_hashes() -> None:
    first = _facts(images.analyse_image(samples.jpeg(color=40), NOW))["image.dhash"]
    second = _facts(images.analyse_image(samples.jpeg(color=44), NOW))["image.dhash"]
    distance = bin(int(first, 16) ^ int(second, 16)).count("1")
    assert distance <= 4


def test_gps_position_is_converted_and_signed() -> None:
    [position] = images.analyse_gps(samples.jpeg(gps=(48.858333, 2.294444)), NOW)
    assert position.type == "geo.coordinates" and position.value == "48.858333,2.294444"
    assert position.extra["altitude_m"] == 35.0
    assert "not necessarily the subject" in (position.confidence_reason or "")
    [south_west] = images.analyse_gps(samples.jpeg(gps=(-33.5, -70.25)), NOW)
    assert south_west.value == "-33.500000,-70.250000"


def test_images_without_a_usable_position_give_none() -> None:
    assert images.analyse_gps(samples.jpeg(gps=None), NOW) == []
    assert images.analyse_gps(samples.jpeg(gps=(0.0, 0.0)), NOW) == []  # the blank position of some devices
    assert images.analyse_gps(samples.png(), NOW) == []


def test_an_image_too_large_to_decode_is_refused() -> None:
    bomb = samples.png(8_000, 8_000, mode="1")  # 64 million pixels in a small file
    assert len(bomb) < 2_000_000
    with pytest.raises(AnalysisError, match="too large"):
        images.analyse_image(bomb, NOW)


# --- document analysis -------------------------------------------------------------------------


def test_pdf_metadata() -> None:
    facts = _facts(documents.analyse_document(samples.pdf(), "application/pdf", NOW))
    assert facts["document.format"] == "PDF" and facts["document.pages"] == "2"
    assert facts["document.author"] == samples.AUTHOR and facts["document.title"] == "Synthetic report"
    assert facts["document.creator_tool"] == "Example Writer" and facts["document.producer"] == "Example PDF 1.0"
    assert facts["document.created_at"].startswith("2024-01-02T03:04:05")
    assert facts["document.encrypted"] == "false"


def test_a_password_protected_pdf_says_so_and_nothing_more() -> None:
    protected = samples.pdf(password=SYNTHETIC_PASSWORD)
    facts = _facts(documents.analyse_document(protected, "application/pdf", NOW))
    assert facts["document.encrypted"] == "true"
    assert "document.author" not in facts and "document.pages" not in facts


def test_office_metadata_and_macros_are_listed_not_run() -> None:
    facts = _facts(documents.analyse_document(samples.docx(macros=True), DOCX, NOW))
    assert facts["document.format"] == "DOCX" and facts["document.author"] == samples.AUTHOR
    assert facts["document.last_modified_by"] == "Bob Example" and facts["document.revision"] == "4"
    assert facts["document.company"] == "Example Corp" and facts["document.application"] == "Example Office 16.0"
    assert facts["document.pages"] == "3" and facts["document.macros"] == "true"
    assert _facts(documents.analyse_document(samples.docx(), DOCX, NOW))["document.macros"] == "false"


def test_xml_entities_are_refused() -> None:
    bomb = (
        '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>'
        f"<cp:coreProperties {samples.CORE_NS}><dc:creator>&b;</dc:creator></cp:coreProperties>"
    )
    from defusedxml import EntitiesForbidden  # noqa: PLC0415

    with pytest.raises(EntitiesForbidden):  # defusedxml refuses the entity declarations
        documents.analyse_document(samples.docx(core=bomb), DOCX, NOW)


def test_an_oversized_metadata_part_is_refused() -> None:
    oversized = samples.docx(extra={}, core="<x>" + "a" * (documents.MAX_PART_BYTES + 10) + "</x>")
    with pytest.raises(AnalysisError, match="too large"):
        documents.analyse_document(oversized, DOCX, NOW)


# --- the isolated process --------------------------------------------------------------------


def test_the_isolated_process_returns_results() -> None:
    assert run_isolated(isolated_jobs.double, 21) == 42


def test_a_parser_that_runs_too_long_is_stopped() -> None:
    with pytest.raises(AnalysisError, match="longer than 1 s"):
        run_isolated(isolated_jobs.sleep, 30, timeout=1)


def test_a_parser_that_needs_too_much_memory_is_stopped() -> None:
    with pytest.raises(AnalysisError):
        run_isolated(isolated_jobs.allocate, 2_048, memory=512 * 1024 * 1024)


def test_a_parser_cannot_write_files(tmp_path: Path) -> None:
    target = tmp_path / "written.txt"
    with pytest.raises(AnalysisError):
        run_isolated(isolated_jobs.write, str(target))
    assert not target.exists() or target.stat().st_size == 0


# --- files are not scope targets, local plugins read files only ----------------------------------


def test_files_are_not_scope_targets() -> None:
    sha = "a" * 64
    assert parse_target(f"file:{sha}") == Target(TargetType.FILE, sha)
    with pytest.raises(ValidationError, match="not a file reference"):
        parse_target("file:../../etc/passwd")
    with pytest.raises(ValidationError, match="not scope targets"):
        Scope(
            owner="analyst",
            purpose="Synthetic test of file targets",
            expires_at=datetime.now(UTC) + timedelta(days=1),
            targets=(Target(TargetType.FILE, sha),),
        )


class _Base(Plugin):
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = "test"
    author: ClassVar[str] = "tests"
    module: ClassVar[str] = "image"

    def validate(self, target: Target, context: PluginContext) -> None:
        return None

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        return []

    def health_check(self, context: PluginContext) -> Health:
        return Health(HealthStatus.OK)


class LocalOnDomains(_Base):
    name: ClassVar[str] = "local-on-domains"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.DOMAIN})
    method: ClassVar[str] = "local"
    media_types: ClassVar[tuple[str, ...]] = ("image/png",)


class PassiveOnFiles(_Base):
    name: ClassVar[str] = "passive-on-files"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.FILE})


class LocalWithoutTypes(_Base):
    name: ClassVar[str] = "local-without-types"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.FILE})
    method: ClassVar[str] = "local"


def test_the_registry_keeps_files_away_from_network_plugins(monkeypatch: pytest.MonkeyPatch) -> None:
    import fakes  # noqa: PLC0415

    for cls in (LocalOnDomains, PassiveOnFiles, LocalWithoutTypes):
        monkeypatch.setattr(fakes, cls.__name__, cls, raising=False)
    found, failures = registry.discover([], entry_points(LocalOnDomains, PassiveOnFiles, LocalWithoutTypes))
    assert found == [] and len(failures) == 3
    assert any("local plugins must support file targets only" in f.error for f in failures)
    assert any("media types" in f.error for f in failures)


# --- `veltrix file` and collection, end to end --------------------------------------------------


@pytest.fixture
def added(run: Run, tmp_path: Path) -> dict[str, str]:
    assert run("investigation", "create", *SCOPE).exit_code == 0
    folder = tmp_path / "incoming"
    folder.mkdir()
    shas = {}
    for name, content in (("photo.jpg", samples.jpeg()), ("report.pdf", samples.pdf()), ("memo.docx", samples.docx())):
        result = run("file", "add", str(_write(folder, name, content)), "-i", "1")
        assert result.exit_code == 0, result.output
        shas[name] = hashlib.sha256(content).hexdigest()
    return shas


def test_file_add_keeps_the_file_as_private_evidence(run_json, added: dict[str, str], isolated: Path) -> None:  # type: ignore[no-untyped-def]
    code, items = run_json("file", "list", "1")
    assert code == 0
    assert [(i["ref"], i["name"], i["format"]) for i in items] == [
        ("EV-000001", "photo.jpg", "JPEG"),
        ("EV-000002", "report.pdf", "PDF"),
        ("EV-000003", "memo.docx", "DOCX"),
    ]
    stored = isolated / "data" / "evidence" / added["photo.jpg"][:2] / added["photo.jpg"]
    assert stat.S_IMODE(stored.stat().st_mode) == 0o600
    # only the name is kept, never the folder; the audit keeps no name at all
    assert _sql(isolated, "select locator from evidence where kind = 'file' order by number")[0] == ("file:photo.jpg",)
    details = _sql(isolated, "select details from audit_events where action = 'file.add'")
    assert len(details) == 3 and all("incoming" not in str(d) and ".jpg" not in str(d) for d in details)


def test_file_add_refusals(run: Run, added: dict[str, str], tmp_path: Path) -> None:
    folder = tmp_path / "incoming"
    cases = [
        (str(_write(folder, "notes.jpg", b"plain text")), "unsupported file type"),
        (str(_write(folder, "empty.png", b"")), "is empty"),
        (str(folder), "not a regular file"),
        (str(folder / "missing.pdf"), "cannot read"),
        (str(folder / "photo.jpg"), "already in INV-0001 as EV-000001"),
    ]
    for path, message in cases:
        result = run("file", "add", path, "-i", "1")
        assert result.exit_code == ExitCode.VALIDATION and message in result.stderr, (path, result.stderr)


def test_file_add_refuses_large_files(run: Run, added: dict[str, str], tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from veltrix_cli.services import files  # noqa: PLC0415

    monkeypatch.setattr(files, "MAX_FILE_BYTES", 100)
    result = run("file", "add", str(_write(tmp_path, "big.jpg", samples.jpeg())), "-i", "1")
    assert result.exit_code == ExitCode.VALIDATION and "larger than" in result.stderr


def test_collect_analyses_the_files_offline_and_links_the_evidence(  # type: ignore[no-untyped-def]
    run: Run, run_json, added: dict[str, str], isolated: Path
) -> None:
    code, report = run_json("collect", "1", "-m", "image", "-m", "geo", "-m", "document")
    assert code == 0, report
    assert sorted(r["plugin"] for r in report["runs"]) == ["document-meta", "document-meta", "image-gps", "image-meta"]
    assert report["failed"] == 0
    rows = _sql(isolated, "select type, value, method, evidence_id is not null from observations")
    assert ("geo.coordinates", "48.858333,2.294444", "local", 1) in rows
    assert all(method == "local" and linked for _t, _v, method, linked in rows)
    _code, relations = run_json("relations", "list", "1")
    inferred = [r for r in relations if r["relation"] == "shares_author"]
    assert len(inferred) == 3 and all(r["confidence"] == 0.3 for r in inferred)
    assert "does not prove a common author" in inferred[0]["reason"]
    assert run("evidence", "verify", "1").exit_code == 0
    markdown = run("report", "1", "-F", "md").stdout
    assert "were not scanned for malware" in markdown


def test_collect_on_one_file(run_json, added: dict[str, str]) -> None:  # type: ignore[no-untyped-def]
    code, report = run_json("collect", "1", "-t", "file:" + added["report.pdf"][:10])
    assert code == 0
    assert [(r["plugin"], r["target"]) for r in report["runs"]] == [
        ("document-meta", "file:" + added["report.pdf"][:12])
    ]
    code, _error = run_json("collect", "1", "-t", "file:abc")
    assert code == ExitCode.NOT_FOUND


def test_a_modified_file_is_not_analysed(run_json, added: dict[str, str], isolated: Path) -> None:  # type: ignore[no-untyped-def]
    stored = isolated / "data" / "evidence" / added["photo.jpg"][:2] / added["photo.jpg"]
    stored.chmod(0o600)
    stored.write_bytes(samples.jpeg(author="Mallory Example"))
    code, report = run_json("collect", "1", "-t", "file:" + added["photo.jpg"][:10])
    assert code == ExitCode.COLLECTION_FAILED
    assert {r["status"] for r in report["runs"]} == {"failed"}
    assert all("was modified" in (r["error"] or "") for r in report["runs"])


class LocalSpy(_Base):
    name: ClassVar[str] = "local-spy"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.FILE})
    method: ClassVar[str] = "local"
    media_types: ClassVar[tuple[str, ...]] = ("image/png",)
    seen: ClassVar[list[PluginContext]] = []

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        LocalSpy.seen.append(context)
        return []


def test_a_local_plugin_never_gets_a_network_client(monkeypatch: pytest.MonkeyPatch) -> None:
    import fakes  # noqa: PLC0415
    from fakes import FakeDns, FakeHttp  # noqa: PLC0415
    from veltrix_cli.plugins.base import LocalFile  # noqa: PLC0415
    from veltrix_cli.services import collection  # noqa: PLC0415

    monkeypatch.setattr(fakes, "LocalSpy", LocalSpy, raising=False)
    [info], failures = registry.discover([], entry_points(LocalSpy))
    assert failures == []
    content = samples.png()
    sha = hashlib.sha256(content).hexdigest()
    context = PluginContext(
        config={},
        secrets={"api_key": "x"},
        timeout_seconds=5,
        user_agent="test",
        http=FakeHttp({}),
        dns=FakeDns({}),
        file=LocalFile("a.png", "image/png", sha, content),
    )
    scope = Scope(
        owner="analyst",
        purpose="Synthetic test of file targets",
        expires_at=datetime.now(UTC) + timedelta(days=1),
        targets=(Target(TargetType.DOMAIN, "example.org"),),
    )
    observations, error = collection._run_one(info, Target(TargetType.FILE, sha), context, None, scope)
    assert (observations, error) == ([], None)
    [seen] = LocalSpy.seen
    assert seen.http is None and seen.dns is None and seen.tls is None and seen.file is not None


def test_a_hostile_document_fails_cleanly_in_the_isolated_process() -> None:
    from veltrix_cli.plugins.base import LocalFile  # noqa: PLC0415

    bomb = samples.docx(
        core=f'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "a">]><cp:coreProperties {samples.CORE_NS}/>'
    )
    context = PluginContext(
        config={},
        secrets={},
        timeout_seconds=5,
        user_agent="test",
        file=LocalFile("x.docx", DOCX, hashlib.sha256(bomb).hexdigest(), bomb),
    )
    with pytest.raises(AnalysisError, match="could not be analysed"):
        documents.DocumentMetaPlugin().execute(Target(TargetType.FILE, context.file.sha256), context)  # type: ignore[union-attr]
