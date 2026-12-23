"""Public accounts that carry a username, through each platform's own public API.

Only official JSON APIs that answer without a key are used, never profile pages. A platform
says whether an account with this exact name exists: that is the observed fact. It does not
say who holds it. The same name is often used by unrelated people (homonyms), accounts can
be renamed, and impersonation exists: an account is a lead about a person, not an identity.

Data minimization: the observations keep the profile URL, the name as the platform writes it,
the account's creation date and type. Names, biographies, avatars, locations, e-mail
addresses and follower counts are not kept, in the observations or in the stored evidence.
"""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar
from urllib.parse import quote, urlsplit

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import NetworkError, ValidationError
from veltrix_cli.net import HttpResponse
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin._common import MEDIUM, concrete, now
from veltrix_cli.sanitize import clean_text

VALIDITY = timedelta(days=7)
MAX_BYTES = 500_000
FOUND_REASON = (
    "The platform's public API says an account with this name exists. A username does not identify a "
    "person: unrelated people often use the same name on different platforms, accounts are renamed, and "
    "impersonation exists. Verify before linking it to anyone."
)
ABSENT_REASON = (
    "The platform's public API has no account with this exact name now. The person may use another name, "
    "or the account may have been renamed or deleted: this proves nothing about them."
)

Keep = dict[str, Any]  # field -> True (kept) or a nested Keep, applied to dicts and lists of dicts


@dataclass(frozen=True)
class Account:
    username: str
    profile_url: str
    created_at: str | None = None
    kind: str | None = None
    note: str | None = None  # e.g. disabled, or asks not to be indexed


@dataclass(frozen=True)
class Platform:
    id: str
    name: str
    api: str  # {name} is replaced by the quoted username
    names: re.Pattern[str]  # usernames the platform allows; others are not asked
    read: Callable[[HttpResponse, Any, str], Account | None]  # None: no such account; raises when unclear
    keep: Keep


def _iso(value: object, *, millis: bool = False) -> str | None:
    if isinstance(value, bool) or not isinstance(value, int | float | str):
        return None
    if isinstance(value, str):
        return clean_text(value, limit=40) or None
    try:
        return datetime.fromtimestamp(value / 1000 if millis else value, UTC).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _https(url: object, fallback: str) -> str:
    text = str(url) if isinstance(url, str) else ""
    return clean_text(text, limit=300) if text.startswith("https://") else fallback


def _unclear(response: HttpResponse, platform: str) -> NetworkError:
    if response.status in (403, 429):
        return NetworkError(f"{platform} refused: rate limit reached, retry later")
    return NetworkError(f"{platform} answered HTTP {response.status}")


def _by_status(found: Callable[[dict[str, Any], str], Account], platform: str) -> Callable[..., Account | None]:
    """The common case: 200 with a JSON object when the account exists, 404 when it does not."""

    def read(response: HttpResponse, data: Any, name: str) -> Account | None:
        if response.status == 404:
            return None
        if response.status == 200 and isinstance(data, dict):
            return found(data, name)
        raise _unclear(response, platform)

    return read


def _github(data: dict[str, Any], name: str) -> Account:
    login = str(data.get("login", name))
    return Account(
        login,
        _https(data.get("html_url"), f"https://github.com/{login}"),
        _iso(data.get("created_at")),
        clean_text(str(data.get("type", "")), limit=20) or None,
    )


def _gitlab(response: HttpResponse, data: Any, name: str) -> Account | None:
    if response.status != 200 or not isinstance(data, list):
        raise _unclear(response, "GitLab")
    for entry in data:
        if isinstance(entry, dict) and str(entry.get("username", "")).lower() == name.lower():
            state = clean_text(str(entry.get("state", "")), limit=20)
            return Account(
                str(entry["username"]),
                _https(entry.get("web_url"), f"https://gitlab.com/{entry['username']}"),
                note=None if state in ("", "active") else state,
            )
    return None


def _hackernews(response: HttpResponse, data: Any, name: str) -> Account | None:
    if response.status != 200:
        raise _unclear(response, "Hacker News")
    if data is None:  # the API answers `null` for an unknown user
        return None
    if not isinstance(data, dict) or "id" not in data:
        raise _unclear(response, "Hacker News")
    user = str(data["id"])
    return Account(user, f"https://news.ycombinator.com/user?id={quote(user)}", _iso(data.get("created")))


def _keybase(response: HttpResponse, data: Any, name: str) -> Account | None:
    if response.status != 200 or not isinstance(data, dict):
        raise _unclear(response, "Keybase")
    them = data.get("them")
    if not isinstance(them, list) or not them or them[0] is None:
        return None
    basics = them[0].get("basics") if isinstance(them[0], dict) else None
    if not isinstance(basics, dict):
        raise _unclear(response, "Keybase")
    user = str(basics.get("username", name))
    return Account(user, f"https://keybase.io/{quote(user)}", _iso(basics.get("ctime")))


def _dockerhub(data: dict[str, Any], name: str) -> Account:
    user = str(data.get("username") or data.get("orgname") or name)
    kind = clean_text(str(data.get("type", "")), limit=20) or None
    return Account(user, f"https://hub.docker.com/u/{quote(user)}", _iso(data.get("date_joined")), kind)


def _codeberg(data: dict[str, Any], name: str) -> Account:
    login = str(data.get("login", name))
    return Account(login, f"https://codeberg.org/{quote(login)}", _iso(data.get("created")))


def _mastodon(data: dict[str, Any], name: str) -> Account:
    user = str(data.get("username", name))
    quiet = data.get("noindex") is True or data.get("discoverable") is False
    note = "suspended" if data.get("suspended") is True else ("asks not to be indexed" if quiet else None)
    return Account(
        user,
        _https(data.get("url"), f"https://mastodon.social/@{quote(user)}"),
        _iso(data.get("created_at")),
        "bot" if data.get("bot") is True else None,
        note,
    )


def _bluesky(response: HttpResponse, data: Any, name: str) -> Account | None:
    if response.status == 400:
        body = _json(response.body)
        if isinstance(body, dict) and body.get("message") == "Profile not found":
            return None
    if response.status != 200 or not isinstance(data, dict) or "handle" not in data:
        raise _unclear(response, "Bluesky")
    handle = str(data["handle"])
    return Account(handle, f"https://bsky.app/profile/{quote(handle)}", _iso(data.get("createdAt")))


def _lichess(data: dict[str, Any], name: str) -> Account:
    user = str(data.get("username", name))
    note = "closed" if data.get("disabled") is True else ("terms violation" if data.get("tosViolation") else None)
    return Account(
        user,
        _https(data.get("url"), f"https://lichess.org/@/{quote(user)}"),
        _iso(data.get("createdAt"), millis=True),
        note=note,
    )


def _chess(data: dict[str, Any], name: str) -> Account:
    user = str(data.get("username", name))
    status = clean_text(str(data.get("status", "")), limit=30)
    return Account(
        user,
        _https(data.get("url"), f"https://www.chess.com/member/{quote(user)}"),
        _iso(data.get("joined")),
        note=status if status.startswith("closed") else None,
    )


def _json(body: bytes) -> Any:
    try:
        return json.loads(body)
    except ValueError:
        return None


PLATFORMS: tuple[Platform, ...] = (
    Platform(
        "github",
        "GitHub",
        "https://api.github.com/users/{name}",
        re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$"),
        _by_status(_github, "GitHub"),
        {"login": True, "html_url": True, "created_at": True, "type": True},
    ),
    Platform(
        "gitlab",
        "GitLab",
        "https://gitlab.com/api/v4/users?username={name}",
        re.compile(r"^[A-Za-z0-9_.-]{2,255}$"),
        _gitlab,
        {"username": True, "web_url": True, "state": True},
    ),
    Platform(
        "hackernews",
        "Hacker News",
        "https://hacker-news.firebaseio.com/v0/user/{name}.json",
        re.compile(r"^[A-Za-z0-9_-]{2,15}$"),
        _hackernews,
        {"id": True, "created": True},
    ),
    Platform(
        "keybase",
        "Keybase",
        "https://keybase.io/_/api/1.0/user/lookup.json?usernames={name}&fields=basics",
        re.compile(r"^[A-Za-z0-9_]{2,16}$"),
        _keybase,
        {"status": True, "them": {"basics": {"username": True, "ctime": True}}},
    ),
    Platform(
        "dockerhub",
        "Docker Hub",
        "https://hub.docker.com/v2/users/{name}/",
        re.compile(r"^[a-z0-9]{4,30}$"),
        _by_status(_dockerhub, "Docker Hub"),
        {"username": True, "orgname": True, "date_joined": True, "type": True},
    ),
    Platform(
        "codeberg",
        "Codeberg",
        "https://codeberg.org/api/v1/users/{name}",
        re.compile(r"^[A-Za-z0-9_.-]{1,40}$"),
        _by_status(_codeberg, "Codeberg"),
        {"login": True, "created": True},
    ),
    Platform(
        "mastodon.social",
        "Mastodon (mastodon.social)",
        "https://mastodon.social/api/v1/accounts/lookup?acct={name}",
        re.compile(r"^[A-Za-z0-9_]{1,30}$"),
        _by_status(_mastodon, "mastodon.social"),
        {
            "username": True,
            "url": True,
            "created_at": True,
            "bot": True,
            "suspended": True,
            "noindex": True,
            "discoverable": True,
        },
    ),
    Platform(
        "bluesky",
        "Bluesky (bsky.social)",
        "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={name}.bsky.social",
        re.compile(r"^[A-Za-z0-9-]{3,18}$"),
        _bluesky,
        {"handle": True, "createdAt": True, "error": True, "message": True},
    ),
    Platform(
        "lichess",
        "Lichess",
        "https://lichess.org/api/user/{name}",
        re.compile(r"^[A-Za-z0-9_-]{2,30}$"),
        _by_status(_lichess, "Lichess"),
        {"username": True, "url": True, "createdAt": True, "disabled": True, "tosViolation": True},
    ),
    Platform(
        "chess.com",
        "Chess.com",
        "https://api.chess.com/pub/player/{name}",
        re.compile(r"^[A-Za-z0-9_-]{3,25}$"),
        _by_status(_chess, "Chess.com"),
        {"username": True, "url": True, "joined": True, "status": True},
    ),
)


def applicable(name: str) -> list[Platform]:
    return [p for p in PLATFORMS if p.names.match(name)]


def reduce(value: Any, keep: Keep) -> Any:
    """Only the fields of `keep`: everything else in an answer (personal data included) is dropped."""
    if isinstance(value, list):
        return [reduce(item, keep) for item in value]
    if not isinstance(value, dict):
        return value
    kept = {}
    for key, rule in keep.items():
        if key in value:
            kept[key] = value[key] if rule is True else reduce(value[key], rule)
    return kept


ERROR_FIELDS: Keep = {"message": True, "error": True}  # why an account is absent: nothing personal


def _platform_of(url: str) -> Platform | None:
    """By host, not by path: a platform may redirect (Docker Hub sends organizations to /v2/orgs/)."""
    host = urlsplit(url).hostname
    return next((p for p in PLATFORMS if urlsplit(p.api).hostname == host), None)


class UsernamePresencePlugin(Plugin):
    name: ClassVar[str] = "username-presence"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Public accounts with this username on GitHub, GitLab, Hacker News, Keybase, Docker Hub, Codeberg, "
        "mastodon.social, Bluesky, Lichess and Chess.com, through their public APIs (the name is sent to them)."
    )
    author: ClassVar[str] = "VELTRIX OSINT"
    module: ClassVar[str] = "people"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.USERNAME})

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.USERNAME)
        if set(target.value) <= {".", "-", "_"}:
            raise ValidationError("a username needs at least one letter or digit")

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        platforms = applicable(target.value)
        observations: list[Observation] = []
        failures: list[tuple[Platform, str]] = []
        for platform in platforms:
            try:
                observations.append(self._check(platform, target.value, context))
            except NetworkError as exc:
                failures.append((platform, exc.message))
        if failures and not observations:
            raise NetworkError("; ".join(f"{p.name}: {message}" for p, message in failures))
        observations += [
            Observation(
                type="account.unchecked",
                value=p.name,
                source=p.id,
                source_url=p.api.format(name=quote(target.value, safe="")),
                collected_at=now(),
                extra={"platform": p.id, "error": clean_text(message, limit=300)},
            )
            for p, message in failures
        ]
        return observations

    @staticmethod
    def _check(platform: Platform, name: str, context: PluginContext) -> Observation:
        url = platform.api.format(name=quote(name, safe=""))
        response = context.require_http().get_json(url, max_bytes=MAX_BYTES)
        account = platform.read(response, response.data, name)
        collected = now()
        if account is None:
            return Observation(
                type="account.not_found",
                value=platform.name,
                source=platform.id,
                source_url=url,
                collected_at=collected,
                confidence=MEDIUM,
                confidence_reason=ABSENT_REASON,
                valid_until=collected + VALIDITY,
                extra={"platform": platform.id},
            )
        return Observation(
            type="account.found",
            value=account.profile_url,
            source=platform.id,
            source_url=url,
            collected_at=collected,
            confidence=MEDIUM,
            confidence_reason=FOUND_REASON,
            valid_until=collected + VALIDITY,
            extra={
                "platform": platform.id,
                "platform_name": platform.name,
                "username": clean_text(account.username, limit=100),
                "created_at": account.created_at,
                "account_type": account.kind,
                "note": account.note,
            },
        )

    def redact_evidence(self, url: str, body: bytes) -> bytes:
        """Keep only the fields the observations use: the rest can be personal data."""
        platform = _platform_of(url)
        if platform is None:
            return b""  # an answer from a host this plugin does not know is not kept at all
        data = _json(body)
        if not isinstance(data, dict | list):
            return body  # an error page or `null`: no profile in it
        return json.dumps(reduce(data, ERROR_FIELDS | platform.keep), sort_keys=True).encode()

    def health_check(self, context: PluginContext) -> Health:
        failed = []
        for platform in PLATFORMS:
            try:
                response = context.require_http().get_json(platform.api.format(name="github"), max_bytes=MAX_BYTES)
                platform.read(response, response.data, "github")
            except NetworkError:
                failed.append(platform.id)
        if len(failed) == len(PLATFORMS):
            return Health(HealthStatus.UNAVAILABLE, "no platform answered")
        if failed:
            return Health(HealthStatus.DEGRADED, "unavailable: " + ", ".join(failed))
        return Health(HealthStatus.OK, f"{len(PLATFORMS)} platforms reachable")
