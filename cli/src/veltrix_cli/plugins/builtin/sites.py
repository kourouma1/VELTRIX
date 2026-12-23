"""Rules that tell, from a profile page, whether a site has an account with a username.

The rules come from the Sherlock project (`data/sherlock/data.json`, MIT licence, pinned to one
commit and checked by its SHA-256). They are data written by others: each one is validated
here, and a rule that cannot be read safely is set aside and counted, never guessed.

A rule recognizes a missing account in up to three ways, as Sherlock does:

- `status_code`: the site answers an error code (404, or the codes the rule lists);
- `message`: the page contains a known error text;
- `response_url`: the site redirects instead of showing a profile.

Three outcomes only: found, absent, unclear. A page that looks like a firewall or a captcha,
a rate limit or a server error is unclear, never absent. Before a "found" is believed, the
rule itself is checked on two names: the account the rule gives as existing, and a name made
up at random. A rule that does not find the first, or that finds the second, is unreliable.
"""

import hashlib
import json
import re
import secrets
import string
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from functools import cache
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from veltrix_cli.net import PAGE_HEADERS, HttpResponse
from veltrix_cli.sanitize import clean_text

DATA = Path(__file__).parent / "data" / "sherlock"
TYPES = frozenset({"status_code", "message", "response_url"})
MAX_NAME = 64
MAX_PATTERN = 300
MAX_MESSAGES = 20
# Sites a public API already covers (username-presence): asking them twice adds nothing.
COVERED_HOSTS = frozenset(
    {
        "github.com",
        "gitlab.com",
        "news.ycombinator.com",
        "keybase.io",
        "hub.docker.com",
        "codeberg.org",
        "mastodon.social",
        "bsky.app",
        "lichess.org",
        "chess.com",
    }
)
# Marks of the pages a bot protection shows instead of the site: such an answer says nothing
# about the account. Only marks of the blocking page itself: the scripts these services add to
# ordinary pages (Cloudflare's beacon, a login captcha) must not make a real answer unclear.
FIREWALL_MARKS = (
    "<title>just a moment...</title>",
    "window._cf_chl_opt",
    "challenge-error-text",
    "attention required! | cloudflare",
    "awswafintegration.forcerefreshtoken",
    "perimeterxidentifiers",
    "geo.captcha-delivery.com",
    "incapsula incident id",
)
ENGINE = "2"  # bumped when the detection changes: the checks of the rules are made again
LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class Outcome(StrEnum):
    FOUND = "found"
    ABSENT = "absent"
    UNCLEAR = "unclear"


@dataclass(frozen=True)
class Verdict:
    outcome: Outcome
    reason: str


@dataclass(frozen=True)
class SiteRule:
    name: str
    url: str  # the profile address shown to the analyst; `{}` is the username
    probe: str  # the address asked (often the same)
    main: str
    types: frozenset[str]
    messages: tuple[str, ...] = ()
    codes: frozenset[int] = frozenset()
    pattern: re.Pattern[str] | None = None
    claimed: str = ""
    nsfw: bool = False
    headers: tuple[tuple[str, str], ...] = ()
    in_host: bool = False  # the username is part of the host name (name.example.com)

    def accepts(self, name: str) -> bool:
        if len(name) > MAX_NAME or (self.in_host and not LABEL.match(name.lower())):
            return False
        return self.pattern is None or self.pattern.search(name) is not None

    def address(self, name: str, *, probe: bool = True) -> str:
        value = name.lower() if self.in_host else quote(name, safe="")
        return (self.probe if probe else self.url).replace("{}", value)

    @property
    def follow_redirects(self) -> bool:
        return "response_url" not in self.types  # a redirect is the answer itself

    @property
    def slug(self) -> str:
        """The site as a source identifier: `Apple Developer` is `apple-developer`."""
        text = re.sub(r"[^a-z0-9_.-]+", "-", self.name.lower()).strip("-._")
        return (text or "site")[:90]

    @property
    def rule(self) -> str:
        return "+".join(sorted(self.types))


@dataclass(frozen=True)
class Manifest:
    rules: tuple[SiteRule, ...]
    sha256: str
    commit: str
    skipped: dict[str, int] = field(default_factory=dict)


# -- reading the rules ------------------------------------------------------------------------


class _Unusable(Exception):
    """A rule that cannot be used safely; the reason is counted."""


def _strings(value: Any, what: str) -> tuple[str, ...]:
    items = [value] if isinstance(value, str) else value if isinstance(value, list) else None
    if items is None or not items or not all(isinstance(i, str) and i for i in items) or len(items) > MAX_MESSAGES:
        raise _Unusable(what)
    return tuple(items)


def _codes(value: Any) -> frozenset[int]:
    items = [value] if isinstance(value, int) else value if isinstance(value, list) else None
    if items is None or not all(isinstance(i, int) and not isinstance(i, bool) and 100 <= i <= 599 for i in items):
        raise _Unusable("error code")
    return frozenset(items)


def _template(value: Any) -> tuple[str, bool]:
    if not isinstance(value, str) or not value.startswith("https://") or value.count("{}") != 1 or len(value) > 500:
        raise _Unusable("address")
    host = urlsplit(value.replace("{}", "x")).hostname or ""
    if not host or any(c in value for c in "\r\n\t "):
        raise _Unusable("address")
    return value, "{}" in (urlsplit(value).netloc)


def _rule(name: str, data: dict[str, Any]) -> SiteRule:
    if data.get("request_method", "GET") not in ("GET", "HEAD") or "request_payload" in data:
        raise _Unusable("not a plain GET request")
    types_value = data.get("errorType")
    types = frozenset(_strings(types_value, "detection type"))
    if not types <= TYPES:
        raise _Unusable("detection type")
    url, in_host = _template(data.get("url"))
    probe, probe_in_host = _template(data.get("urlProbe", url))
    if probe_in_host != in_host:
        raise _Unusable("address")
    main = data.get("urlMain")
    if not isinstance(main, str) or not main.startswith("https://"):
        raise _Unusable("address")
    if "message" in types and "errorMsg" not in data:
        raise _Unusable("error message")
    messages = _strings(data["errorMsg"], "error message") if "message" in types else ()
    codes = _codes(data["errorCode"]) if "errorCode" in data else frozenset()
    pattern = None
    if "regexCheck" in data:
        text = data["regexCheck"]
        if not isinstance(text, str) or len(text) > MAX_PATTERN:
            raise _Unusable("name pattern")
        try:
            pattern = re.compile(text)
        except re.error:
            raise _Unusable("name pattern") from None
    claimed = data.get("username_claimed")
    if not isinstance(claimed, str) or not claimed or len(claimed) > MAX_NAME:
        raise _Unusable("known account")
    headers = data.get("headers") or {}
    if not isinstance(headers, dict):
        raise _Unusable("headers")
    kept = tuple(
        (key, value)
        for key, value in sorted(headers.items())
        if isinstance(key, str)
        and key.lower() in PAGE_HEADERS
        and isinstance(value, str)
        and len(value) <= 300
        and not any(c in value for c in "\r\n")
    )  # other headers (a browser User-Agent, cookies) are not sent: the check of the rule tells
    return SiteRule(
        name=clean_text(name, limit=100),
        url=url,
        probe=probe,
        main=main,
        types=types,
        messages=messages,
        codes=codes,
        pattern=pattern,
        claimed=claimed,
        nsfw=data.get("isNSFW") is True,
        headers=kept,
        in_host=in_host,
    )


def parse(raw: bytes, *, commit: str = "") -> Manifest:
    """Read the rules. Unusable ones are left out and counted by reason."""
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("the site list is not a JSON object")
    rules: list[SiteRule] = []
    skipped: dict[str, int] = {}
    for name, entry in sorted(data.items()):
        if name.startswith("$") or not isinstance(entry, dict):
            continue
        try:
            rule = _rule(name, entry)
        except _Unusable as exc:
            skipped[str(exc)] = skipped.get(str(exc), 0) + 1
            continue
        host = (urlsplit(rule.main).hostname or "").removeprefix("www.")
        if host in COVERED_HOSTS:
            skipped["covered by an official API"] = skipped.get("covered by an official API", 0) + 1
            continue
        rules.append(rule)
    return Manifest(tuple(rules), hashlib.sha256(raw).hexdigest(), commit, skipped)


@cache
def bundled() -> Manifest:
    """The pinned list shipped with the CLI. Refused when its hash is not the recorded one."""
    source = json.loads((DATA / "SOURCE.json").read_text(encoding="utf-8"))
    raw = (DATA / "data.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != source["sha256"]:
        raise ValueError("the bundled site list does not match its recorded SHA-256")
    return parse(raw, commit=str(source["commit"]))


def applicable(manifest: Manifest, name: str, *, nsfw: bool = False) -> list[SiteRule]:
    return [r for r in manifest.rules if (nsfw or not r.nsfw) and r.accepts(name)]


# -- reading an answer ------------------------------------------------------------------------


def classify(rule: SiteRule, response: HttpResponse) -> Verdict:  # noqa: PLR0911 (one return per case)
    """Found, absent or unclear, with the reason, from one answer of the site."""
    status = response.status
    text = response.body.decode("utf-8", errors="replace")
    lowered = text.lower()
    if status == 429:
        return Verdict(Outcome.UNCLEAR, "rate limited (HTTP 429)")
    if status >= 500:
        return Verdict(Outcome.UNCLEAR, f"server error (HTTP {status})")
    if any(mark in lowered for mark in FIREWALL_MARKS):
        return Verdict(Outcome.UNCLEAR, "bot protection page")
    if status == 403 and 403 not in rule.codes:
        return Verdict(Outcome.UNCLEAR, "access refused (HTTP 403)")
    if "message" in rule.types and any(m in text for m in rule.messages):
        return Verdict(Outcome.ABSENT, "the page shows the site's error message")
    if "status_code" in rule.types:
        if rule.codes and status in rule.codes:
            return Verdict(Outcome.ABSENT, f"error code of the rule (HTTP {status})")
        if not 200 <= status < 300:
            return Verdict(Outcome.ABSENT, f"HTTP {status}")
    if "response_url" in rule.types and not 200 <= status < 300:
        return Verdict(Outcome.ABSENT, f"redirected or refused (HTTP {status})")
    if status in (404, 410):
        return Verdict(Outcome.ABSENT, f"HTTP {status}")
    if not 200 <= status < 300:
        return Verdict(Outcome.UNCLEAR, f"unexpected answer (HTTP {status})")
    return Verdict(Outcome.FOUND, f"the page answers like a profile ({rule.rule})")


def made_up_name(rule: SiteRule, choose: Callable[[str], str] = secrets.choice) -> str | None:
    """A name nobody uses, that the rule accepts: the negative check of the rule."""
    shapes = (
        (string.ascii_lowercase, string.ascii_lowercase + string.digits, 13),
        (string.ascii_lowercase, string.ascii_lowercase, 9),
        (string.ascii_uppercase, string.ascii_uppercase + string.ascii_lowercase, 9),
        (string.digits, string.digits, 9),
    )
    for first, rest, length in shapes:
        for _ in range(5):
            name = choose(first) + "".join(choose(rest) for _ in range(length - 1))
            if rule.accepts(name):
                return name
    return None


@dataclass(frozen=True)
class Calibration:
    reliable: bool | None  # None: could not be told today (blocked, unreachable)
    reason: str


def calibrate(  # noqa: PLR0911 (one return per case)
    rule: SiteRule, fetch: Callable[[str], HttpResponse], made_up: str | None
) -> Calibration:
    """Check the rule on the account it gives as existing, then on a made-up name."""
    if not rule.accepts(rule.claimed):
        return Calibration(False, "the known account does not fit the rule's own name pattern")
    known = classify(rule, fetch(rule.claimed))
    if known.outcome is Outcome.UNCLEAR:
        return Calibration(None, f"known account: {known.reason}")
    if known.outcome is Outcome.ABSENT:
        return Calibration(False, f"the known account '{rule.claimed}' is not found ({known.reason})")
    if made_up is None:
        return Calibration(False, "no made-up name fits the rule: false positives cannot be checked")
    unknown = classify(rule, fetch(made_up))
    if unknown.outcome is Outcome.UNCLEAR:
        return Calibration(None, f"made-up name: {unknown.reason}")
    if unknown.outcome is Outcome.FOUND:
        return Calibration(False, "a made-up name is found too: the rule gives false positives")
    return Calibration(True, "finds the known account and not a made-up name")
