import json

from conftest import SCOPE, Run
from veltrix_cli.exit_codes import ExitCode


def test_notes(run: Run, run_json) -> None:  # type: ignore[no-untyped-def]
    assert run("investigation", "create", *SCOPE).exit_code == 0
    code, note = run_json(
        "note", "add", "1", "-m", "Scope confirmed\x1b[31m by the client", "--about", "Domain:Example.org"
    )
    assert code == 0 and note["ref"] == "N-0001" and note["label"] == "analyst_note"
    assert note["text"] == "Scope confirmed by the client" and note["about"] == "domain:example.org"
    assert run("note", "add", "1", "-m", "x").exit_code == ExitCode.VALIDATION
    assert run("note", "add", "1", "-m", "fine", "--about", "nope").exit_code == ExitCode.VALIDATION
    assert [n["ref"] for n in run_json("note", "list", "1")[1]] == ["N-0001"]
    assert run("note", "remove", "N-0001").exit_code == 0
    assert run_json("note", "list", "1")[1] == []
    assert run_json("note", "add", "1", "-m", "Second note")[1]["ref"] == "N-0002"  # never reused


def test_hypotheses_never_become_facts(run: Run, run_json) -> None:  # type: ignore[no-untyped-def]
    assert run("investigation", "create", *SCOPE).exit_code == 0
    assert run("note", "add", "1", "-m", "A note first").exit_code == 0  # notes have their own counter
    code, item = run_json("hypothesis", "add", "1", "-m", "The two domains share an operator")
    assert code == 0 and item["ref"] == "H-0001" and item["status"] == "open" and item["label"] == "analyst_hypothesis"
    assert run("hypothesis", "set", "H-0001", "--status", "supported").exit_code == ExitCode.VALIDATION
    code, item = run_json("hypothesis", "set", "H-0001", "-s", "supported", "-r", "Same registrar and name servers")
    assert code == 0 and item["status"] == "supported" and item["status_reason"] == "Same registrar and name servers"
    assert run_json("hypothesis", "list", "1", "--status", "open")[1] == []
    assert run("hypothesis", "set", "N-0001", "-s", "open").exit_code == ExitCode.VALIDATION
    assert run("hypothesis", "set", "H-0099", "-s", "open").exit_code == ExitCode.NOT_FOUND
    assert run_json("observations", "list", "1")[1] == []  # nothing became an observed fact
    events = run_json("audit", "list", "--ref", "INV-0001")[1]
    actions = {e["action"] for e in events}
    assert {"hypothesis.add", "hypothesis.update"} <= actions
    assert "share an operator" not in json.dumps(events) and "registrar" not in json.dumps(events)


def test_report_keeps_hypotheses_apart(run: Run) -> None:
    assert run("investigation", "create", *SCOPE).exit_code == 0
    assert run("hypothesis", "add", "1", "-m", "Possible link <script>x</script>").exit_code == 0
    assert run("note", "add", "1", "-m", "Client contacted").exit_code == 0
    data = json.loads(run("report", "1", "-F", "json").stdout)
    assert data["summary"]["hypotheses"] == 1 and data["summary"]["notes"] == 1 and data["summary"]["evidence"] == 0
    assert data["hypotheses"][0]["label"] == "analyst_hypothesis"
    markdown = run("report", "1", "-F", "md").stdout
    assert "## Hypotheses — analyst assessments, not facts" in markdown and "\\<script\\>" in markdown
    html = run("report", "1").stdout
    assert "Hypotheses — analyst assessments, not facts" in html and "&lt;script&gt;x&lt;/script&gt;" in html
