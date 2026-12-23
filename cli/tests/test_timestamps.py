"""Lot 8: RFC 3161 timestamps of the seals. A synthetic authority signs; no real TSA is contacted."""

import json
import sqlite3
import stat
from contextlib import closing
from pathlib import Path

import httpx
import pytest

import tsa
from conftest import SCOPE, Run
from test_net import client as http_client
from test_seals_keyring import fetch  # noqa: F401 - the fixture of the collection tests
from veltrix_cli.commands import timestamps as commands
from veltrix_cli.errors import NetworkError, ValidationError
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.services import timestamps as service

pytestmark = pytest.mark.skipif(tsa.OPENSSL is None, reason="the synthetic authority needs the openssl binary")
MANIFEST = b'{"evidence":[],"format":"veltrix-seal/1"}'
URL = "https://tsa.example.org/tsr"


@pytest.fixture
def authority(tmp_path: Path) -> tsa.SyntheticTsa:
    return tsa.SyntheticTsa(tmp_path / "tsa")


@pytest.fixture
def poster(authority: tsa.SyntheticTsa, monkeypatch: pytest.MonkeyPatch) -> tsa.FakePoster:
    fake = tsa.FakePoster(authority)
    monkeypatch.setattr(commands, "_client", lambda settings: fake)
    return fake


def _sql(isolated: Path, statement: str, *args: object) -> list[tuple[object, ...]]:
    with closing(sqlite3.connect(isolated / "data" / "veltrix.db")) as db, db:
        return db.execute(statement, args).fetchall()


# --- the token ---------------------------------------------------------------------------------


def test_only_the_hash_of_the_manifest_is_sent(authority: tsa.SyntheticTsa) -> None:
    fake = tsa.FakePoster(authority)
    service.obtain(fake, URL, MANIFEST, [])
    [query] = fake.sent
    assert MANIFEST not in query and len(query) < 120  # a SHA-256 imprint and a nonce, nothing else


def test_a_token_is_trusted_only_through_a_root_the_analyst_trusts(authority: tsa.SyntheticTsa, tmp_path: Path) -> None:
    token = service.obtain(tsa.FakePoster(authority), URL, MANIFEST, [])
    carried = service.check_token(token, MANIFEST, [])
    assert carried.status == "untrusted" and carried.root_sha256 is not None
    assert service.check_token(token, MANIFEST, [authority.root]).status == "ok"
    stranger = tsa.SyntheticTsa(tmp_path / "other", "Other Root")
    assert service.check_token(token, MANIFEST, [stranger.root]).status == "untrusted"


def test_a_token_for_another_manifest_or_altered_is_invalid(authority: tsa.SyntheticTsa) -> None:
    token = service.obtain(tsa.FakePoster(authority), URL, MANIFEST, [])
    assert (
        service.check_token(token, b"another manifest", [authority.root]).detail == "the token covers another manifest"
    )
    for position in (-5, -60, -300):
        altered = bytearray(token)
        altered[position] ^= 0x01
        assert service.check_token(bytes(altered), MANIFEST, [authority.root]).status == "invalid"
    assert service.check_token(b"not a token", MANIFEST, []).detail == "not a timestamp response"


def test_a_replayed_answer_is_refused(authority: tsa.SyntheticTsa) -> None:
    from rfc3161_client import HashAlgorithm, TimestampRequestBuilder  # noqa: PLC0415

    other_query = TimestampRequestBuilder().data(MANIFEST).hash_algorithm(HashAlgorithm.SHA256).nonce(nonce=True)
    replayed = authority.reply(other_query.build().as_bytes())  # an answer to another request: another nonce
    with pytest.raises(NetworkError, match="does not verify"):
        service.obtain(tsa.FakePoster(None, body=replayed), URL, MANIFEST, [authority.root])


def test_failed_or_unusable_answers_are_refused(authority: tsa.SyntheticTsa) -> None:
    with pytest.raises(NetworkError, match="HTTP 503"):
        service.obtain(tsa.FakePoster(authority, status=503), URL, MANIFEST, [])
    with pytest.raises(NetworkError, match="not a timestamp response"):
        service.obtain(tsa.FakePoster(None, body=b"<html>busy</html>"), URL, MANIFEST, [])
    with pytest.raises(ValidationError, match="https://"):
        service.obtain(tsa.FakePoster(authority), "http://tsa.example.org/tsr", MANIFEST, [])


def test_the_http_post_follows_no_redirect_and_reaches_public_hosts_only() -> None:
    redirect = http_client(lambda request: httpx.Response(302, headers={"location": "https://other.example/"}))
    with pytest.raises(NetworkError, match="redirect"):
        redirect.post("https://rdap.example/tsr", b"q", content_type="a/b", accept="a/c")

    def answer(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST" and request.content == b"q" and request.headers["content-type"] == "a/b"
        return httpx.Response(200, content=b"token")

    assert http_client(answer).post("https://rdap.example/tsr", b"q", content_type="a/b", accept="a/c").body == b"token"
    with pytest.raises(NetworkError):
        http_client(answer).post("https://evil.example/tsr", b"q", content_type="a/b", accept="a/c")
    with pytest.raises(NetworkError, match="larger than"):
        http_client(answer).post("https://rdap.example/tsr", b"q", content_type="a/b", accept="a/c", max_bytes=2)


# --- trusted roots -----------------------------------------------------------------------------


def test_only_root_certificates_can_be_trusted(run: Run, authority: tsa.SyntheticTsa, isolated: Path) -> None:
    leaf = authority.folder / "tsa.pem"
    both = authority.folder / "both.pem"
    both.write_bytes(authority.root_pem.read_bytes() + leaf.read_bytes())
    junk = authority.folder / "junk.pem"
    junk.write_text("not a certificate")
    for path, message in ((leaf, "not a root certificate"), (both, "exactly one"), (junk, "not a certificate")):
        result = run("evidence", "tsa", "trust", str(path))
        assert result.exit_code == ExitCode.VALIDATION and message in result.stderr, result.stderr
    result = run("--json", "evidence", "tsa", "trust", str(authority.root_pem))
    assert result.exit_code == 0
    trusted = json.loads(result.stdout)
    stored = isolated / "data" / "tsa-roots" / f"{trusted['sha256']}.pem"
    assert stat.S_IMODE(stored.stat().st_mode) == 0o600 and stat.S_IMODE(stored.parent.stat().st_mode) == 0o700
    assert "already trusted" in run("evidence", "tsa", "trust", str(authority.root_pem)).stderr
    # a root file whose content no longer matches its name is ignored
    stored.write_bytes(stored.read_bytes().replace(b"MII", b"MIJ", 1))
    assert service.list_roots(stored.parent) == []


def test_untrust_by_fingerprint(run: Run, run_json, authority: tsa.SyntheticTsa) -> None:  # type: ignore[no-untyped-def]
    assert run("evidence", "tsa", "trust", str(authority.root_pem)).exit_code == 0
    _code, [root] = run_json("evidence", "tsa", "list")
    assert run("evidence", "tsa", "remove", "abc").exit_code == ExitCode.NOT_FOUND
    assert run("evidence", "tsa", "remove", root["sha256"][:12]).exit_code == 0
    assert run_json("evidence", "tsa", "list")[1] == []


# --- end to end ----------------------------------------------------------------------------------


def _sealed(run: Run) -> None:
    assert run("investigation", "create", *SCOPE).exit_code == 0
    assert run("collect", "1", "-t", "example.org").exit_code == 0


@pytest.mark.usefixtures("fetch")
def test_timestamp_then_trust_then_verify(  # type: ignore[no-untyped-def]
    run: Run, run_json, poster: tsa.FakePoster, authority: tsa.SyntheticTsa, isolated: Path
) -> None:
    _sealed(run)
    assert run("evidence", "timestamp", "S-0001").exit_code == ExitCode.VALIDATION  # no authority configured
    result = run("evidence", "timestamp", "S-0001", "--tsa", URL)
    assert result.exit_code == 0 and "not among the roots you trust" in result.stderr
    code, report = run_json("evidence", "verify", "1")
    assert code == ExitCode.CHECK_FAILED and report["timestamps"][0]["status"] == "untrusted"
    assert run("evidence", "tsa", "trust", str(authority.root_pem)).exit_code == 0
    code, report = run_json("evidence", "verify", "1")
    assert code == 0 and report["timestamps_failed"] == 0
    _code, [stamp] = run_json("evidence", "timestamps", "1")
    assert stamp["seal"] == "S-0001" and stamp["tsa"] == URL
    events = _sql(isolated, "select details from audit_events where action = 'evidence.timestamp'")
    assert len(events) == 1 and "tsa.example.org" in str(events[0])


@pytest.mark.usefixtures("fetch")
def test_an_altered_token_or_manifest_fails_the_verification(  # type: ignore[no-untyped-def]
    run: Run, run_json, poster: tsa.FakePoster, authority: tsa.SyntheticTsa, isolated: Path
) -> None:
    _sealed(run)
    assert run("evidence", "tsa", "trust", str(authority.root_pem)).exit_code == 0
    assert run("evidence", "timestamp", "S-0001", "--tsa", URL).exit_code == 0
    [(token,)] = _sql(isolated, "select token from seal_timestamps")
    altered = bytearray(token)  # type: ignore[arg-type]
    altered[-20] ^= 0x01
    _sql(isolated, "update seal_timestamps set token = ?", bytes(altered))
    code, report = run_json("evidence", "verify", "1")
    assert code == ExitCode.CHECK_FAILED and report["timestamps"][0]["status"] == "invalid"


@pytest.mark.usefixtures("fetch")
def test_exported_seals_carry_their_timestamps(  # type: ignore[no-untyped-def]
    run: Run, run_json, poster: tsa.FakePoster, authority: tsa.SyntheticTsa, tmp_path: Path
) -> None:
    _sealed(run)
    assert run("evidence", "timestamp", "S-0001", "--tsa", URL).exit_code == 0
    exported = tmp_path / "seal.json"
    assert run("evidence", "seal-export", "S-0001", "-f", str(exported)).exit_code == 0
    assert len(json.loads(exported.read_text())["timestamps"]) == 1
    code, result = run_json("evidence", "seal-check", str(exported))
    assert code == ExitCode.CHECK_FAILED and result["timestamps"][0]["status"] == "untrusted"
    assert run("evidence", "tsa", "trust", str(authority.root_pem)).exit_code == 0
    code, result = run_json("evidence", "seal-check", str(exported))
    assert code == 0 and result["valid"] and result["timestamps"][0]["status"] == "ok"


@pytest.mark.usefixtures("fetch")
def test_collect_timestamps_its_new_seal(  # type: ignore[no-untyped-def]
    run: Run, run_json, poster: tsa.FakePoster
) -> None:
    assert run("config", "set", "tsa_url", "http://tsa.example.org/tsr").exit_code == ExitCode.VALIDATION
    assert run("config", "set", "tsa_url", URL).exit_code == 0
    assert run("investigation", "create", *SCOPE).exit_code == 0
    code, report = run_json("collect", "1", "-t", "example.org")
    assert code == 0 and report["timestamp"]["seal"] == "S-0001" and report["timestamp"]["status"] == "untrusted"
    assert run("config", "set", "tsa_url", "").exit_code == 0
    assert run_json("config", "get", "tsa_url")[1] == {"key": "tsa_url", "value": None}


@pytest.mark.usefixtures("fetch")
def test_a_failing_authority_does_not_fail_the_collection(  # type: ignore[no-untyped-def]
    run: Run, monkeypatch
) -> None:
    monkeypatch.setattr(commands, "_client", lambda settings: tsa.FakePoster(None, status=503))
    assert run("config", "set", "tsa_url", URL).exit_code == 0
    assert run("investigation", "create", *SCOPE).exit_code == 0
    result = run("collect", "1", "-t", "example.org")
    assert result.exit_code == 0
    assert "S-0001 was not timestamped" in result.stderr and "HTTP 503" in result.stderr
