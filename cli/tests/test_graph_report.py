import json
import stat
from pathlib import Path

import pytest

from conftest import Run
from fakes import HOSTILE, GraphPlugin, entry_points
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.plugins import registry
from veltrix_cli.services.correlation import Graph, Relation, to_dot
from veltrix_cli.services.report import md

SCOPE = ["investigation", "create", "-n", "Graph test", "-p", "Engagement ENG-2, written authorization"]
SCOPE += ["-t", "example.org", "-t", "example.net", "-t", "198.51.100.7"]


@pytest.fixture
def collected(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    points = entry_points(GraphPlugin)
    monkeypatch.setattr(registry, "entry_points", lambda group: points)
    assert run(*SCOPE).exit_code == 0
    assert run("--json", "collect", "1").exit_code == 0


def test_entities_are_targets_and_what_they_point_to(run_json, collected: None) -> None:  # type: ignore[no-untyped-def]
    code, items = run_json("entities", "list", "1")
    assert code == 0
    entities = {e["id"]: e for e in items}
    assert entities["domain:example.org"]["origin"] == "target" and entities["domain:example.org"]["in_scope"] is True
    assert entities["domain:example.org"]["observations"] == 7
    assert entities["ip:192.0.2.10"] == {
        "id": "ip:192.0.2.10",
        "type": "ip",
        "value": "192.0.2.10",
        "origin": "observed",
        "in_scope": False,
        "observations": 0,
    }
    assert entities["registrar:Example Registrar, Inc."]["in_scope"] is None  # a scope cannot cover a registrar
    assert entities["domain:www.example.org"]["in_scope"] is False  # not in scope: no wildcard was authorized
    assert "domain:." not in entities and "domain:mail.example.org" in entities
    assert {e["id"] for e in run_json("entities", "list", "1", "--type", "ip")[1]} == {
        "ip:192.0.2.10",
        "ip:198.51.100.7",
    }


def test_observed_and_inferred_relations_stay_apart(run_json, collected: None) -> None:  # type: ignore[no-untyped-def]
    _code, relations = run_json("relations", "list", "1")
    observed = {(r["source"], r["relation"], r["target"]) for r in relations if r["kind"] == "observed"}
    assert ("domain:example.org", "resolves_to", "ip:192.0.2.10") in observed
    assert ("domain:example.org", "mail_server", "domain:mail.example.org") in observed
    assert ("domain:example.org", "has_subdomain", "domain:www.example.org") in observed
    assert ("ip:198.51.100.7", "in_network", "network:TEST-NET-2") in observed
    assert ("ip:198.51.100.7", "reverse_name", "domain:host.example.org") in observed
    assert not any(r[0] == r[2] for r in observed)
    assert not any(r[0] == "domain:example.net" and r[1] == "mail_server" for r in observed)
    link = next(r for r in relations if r["relation"] == "resolves_to" and r["source"] == "domain:example.org")
    assert link["evidence"][0]["type"] == "dns.a" and link["evidence"][0]["source"] == "synthetic"

    inferred = [r for r in relations if r["kind"] == "inferred"]
    assert {(r["source"], r["relation"], r["target"]) for r in inferred} == {
        ("domain:example.net", "shares_ip", "domain:example.org"),
        ("domain:example.net", "shares_name_server", "domain:example.org"),
    }
    assert all(r["confidence"] == 0.3 and "does not prove" in r["reason"] for r in inferred)
    assert all(len(r["evidence"]) == 2 for r in inferred)  # one observed fact for each side
    assert run_json("relations", "list", "1", "--kind", "inferred")[1] == inferred


def test_relations_table_and_dot(run: Run, collected: None) -> None:
    table = run("relations", "list", "1")
    assert table.exit_code == 0 and "shares_ip" in table.stdout and "verify them" in table.stderr
    dot = run("relations", "list", "1", "--dot")
    assert dot.stdout.startswith('digraph "INV-0001" {')
    assert '"domain:example.org" -> "ip:192.0.2.10" [label="resolves_to"];' in dot.stdout
    assert 'label="shares_ip", style="dashed"' in dot.stdout


def test_dot_quotes_are_escaped() -> None:
    graph = Graph(relations=[Relation('a"b', "r", "c\\d", "observed", 0.9, "", ())])
    assert '"a\\"b" -> "c\\\\d"' in to_dot(graph, "t")


def test_markdown_escaping() -> None:
    assert md(HOSTILE) == "\\<script\\>alert\\(1\\)\\</script\\> \\[x\\]\\(https://evil.example\\) \\| \\# pipe"
    assert md(None) == "—" and md("a\nb") == "a b"


def test_reports_in_three_formats(run: Run, collected: None) -> None:
    data = json.loads(run("report", "1", "--format", "json").stdout)
    assert data["summary"]["observations"] == 12 and data["summary"]["inferred_relations"] == 2
    assert data["report"]["complete"] is True and data["limitations"]
    assert {r["kind"] for r in data["relations"]["observed"]} == {"observed"}
    assert {r["kind"] for r in data["relations"]["inferred"]} == {"inferred"}
    assert all(f["kind"] == "observed_fact" for f in data["observations"]["domain:example.org"])

    markdown = run("report", "1", "--format", "md").stdout
    assert markdown.startswith("# INV-0001 — Graph test\n")
    assert "## Inferred relations — to verify" in markdown and "\\<script\\>" in markdown
    assert "<script>" not in markdown and "[x](https" not in markdown

    html = run("report", "1").stdout  # HTML by default
    assert (
        html.startswith("<!DOCTYPE html>")
        and "Content-Security-Policy" in html
        and "default-src &#39;none&#39;" in html
    )
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html and "<script>" not in html
    assert '<a href="https://source.example/x" rel="noreferrer noopener">synthetic</a>' in html
    assert "http://" not in html and "<link" not in html and "src=" not in html  # nothing loaded from outside


def test_report_file_is_private_and_never_overwritten(  # type: ignore[no-untyped-def]
    run: Run, run_json, collected: None, tmp_path: Path
) -> None:
    target = tmp_path / "report.html"
    result = run("report", "1", "--file", str(target))
    assert result.exit_code == 0 and "Report written" in result.stderr
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert run("report", "1", "--file", str(target)).exit_code == ExitCode.VALIDATION
    assert run("report", "1", "-F", "md", "--file", str(target), "--force").exit_code == 0
    assert target.read_text(encoding="utf-8").startswith("# ")
    assert run("report", "1", "--file", str(tmp_path)).exit_code == ExitCode.VALIDATION
    assert run("report", "1", "--file", str(tmp_path / "missing" / "r.md")).exit_code == ExitCode.VALIDATION
    assert not list(tmp_path.glob(".veltrix-report-*"))
    events = run_json("audit", "list", "--action", "report.generate")[1]
    assert len(events) >= 3 and events[0]["details"]["format"] in {"html", "md"}
    assert "example.org" not in str(events)


def test_unknown_investigation(run: Run) -> None:
    assert run("report", "9").exit_code == ExitCode.NOT_FOUND
    assert run("relations", "list", "9").exit_code == ExitCode.NOT_FOUND
    assert run("entities", "list").exit_code == ExitCode.VALIDATION  # no investigation selected
