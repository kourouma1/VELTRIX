"""Links the holder of an account declares on it, and those the platform has verified.

For a username, public JSON APIs give the links set on the account: the website and social
accounts declared on GitHub and Codeberg (nobody checks them), the profile links Mastodon has
verified (the linked page links back, rel=me) and the Keybase proofs (signed statements that
the same key holder controls both accounts). Posts are never collected.

A verified link says that whoever controlled the account also controlled the linked page or
account, at that time; it never says who that is. Only http(s) links are kept, with where they
were declared and how they were verified: no other profile field, in observations or evidence.
"""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, ClassVar
from urllib.parse import quote, urlsplit

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import NetworkError, ValidationError
from veltrix_cli.net import HttpResponse
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin import accounts
from veltrix_cli.plugins.builtin._common import HIGH, MEDIUM, concrete, now
from veltrix_cli.sanitize import clean_text

MAX_BYTES = 500_000
MAX_LINKS = 50
DECLARED_REASON = (
    "Declared by the account holder on {platform}; nobody checked it. Anyone can link to any page or account."
)
REL_ME_REASON = (
    "Mastodon checked on {when} that this page links back to the account (rel=me): whoever controlled the "
    "account also controlled the page then. It does not say who that is."
)
PROOF_REASON = (
    "Keybase reports a valid signed proof that the holder of this Keybase key also controls this {service} "
    "account. A proof can go stale when an account is deleted or renamed; it does not say who the holder is."
)
NO_LINK_REASON = "The account declares no link on {platform}."

# Profile addresses of known platforms, written as `username-presence` writes them.
_PROFILES: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern, re.IGNORECASE), template)
    for pattern, template in (
        (r"^(?:www\.)?github\.com/([A-Za-z0-9-]{1,39})/?$", "https://github.com/{}"),
        (r"^(?:www\.)?gitlab\.com/([A-Za-z0-9_.-]{2,255})/?$", "https://gitlab.com/{}"),
        (r"^codeberg\.org/([A-Za-z0-9_.-]{1,40})/?$", "https://codeberg.org/{}"),
        (r"^keybase\.io/([A-Za-z0-9_]{2,16})/?$", "https://keybase.io/{}"),
        (r"^mastodon\.social/@([A-Za-z0-9_]{1,30})/?$", "https://mastodon.social/@{}"),
        (r"^bsky\.app/profile/([A-Za-z0-9.-]{3,253})/?$", "https://bsky.app/profile/{}"),
        (r"^(?:www\.|mobile\.)?(?:twitter|x)\.com/([A-Za-z0-9_]{1,15})/?$", "https://x.com/{}"),
        (r"^(?:[a-z]{2,3}\.|www\.)?linkedin\.com/in/([A-Za-z0-9_-]{3,100})/?$", "https://www.linkedin.com/in/{}"),
        (r"^hub\.docker\.com/u/([a-z0-9]{4,30})/?$", "https://hub.docker.com/u/{}"),
        (r"^lichess\.org/@/([A-Za-z0-9_-]{2,30})/?$", "https://lichess.org/@/{}"),
        (r"^(?:www\.)?chess\.com/member/([A-Za-z0-9_-]{3,25})/?$", "https://www.chess.com/member/{}"),
    )
)
_HREF = re.compile(r'href="(https?://[^"\s<>]{1,300})"')


# First path segments that are pages of the platform itself, not accounts (github.com/about…).
_RESERVED = frozenset(
    [
        "about",
        "features",
        "pricing",
        "enterprise",
        "topics",
        "sponsors",
        "marketplace",
        "explore",
        "orgs",
        "organizations",
        "settings",
        "login",
        "join",
        "signup",
        "site",
        "security",
        "contact",
        "collections",
        "trending",
        "customer-stories",
        "team",
        "readme",
        "events",
        "nonprofit",
        "education",
        "mobile",
        "home",
        "users",
        "help",
        "blog",
        "search",
        "notifications",
        "new",
        "apps",
        "premium",
        "solutions",
        "resources",
        "community",
        "docs",
        "i",
        "intent",
        "share",
        "hashtag",
        "home",
    ]
)


def canonical_profile(url: str) -> str | None:
    """The profile address of a known platform in this URL, lower-cased; None for any other page."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or parts.query or parts.fragment:
        return None
    for pattern, template in _PROFILES:
        if (match := pattern.match(f"{parts.hostname or ''}{parts.path}")) and match.group(1).lower() not in _RESERVED:
            return template.format(match.group(1)).lower()
    return None


def clean_link(raw: object) -> str | None:
    """An http(s) link with a host, without credentials; a bare domain gets https://. None otherwise."""
    text = clean_text(raw.strip(), limit=300) if isinstance(raw, str) else ""
    if text and "://" not in text:
        text = "https://" + text
    try:
        parts = urlsplit(text)
        bad_port = parts.port is not None and not 0 < parts.port < 65536
    except ValueError:  # a port that is not a number
        return None
    if (
        not text
        or bad_port
        or parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.username
        or parts.password
        or " " in text
    ):
        return None
    root = parts.path == "/" and not parts.query and not parts.fragment
    return text[:-1] if root else text  # https://example.org/ and https://example.org are one page


@dataclass(frozen=True)
class Link:
    url: str
    method: str  # declared | rel=me | keybase proof
    reason: str
    verified_at: str | None = None
    service: str | None = None


@dataclass(frozen=True)
class Source:
    id: str
    name: str
    user_api: str  # {name}: the quoted username
    profile: str  # the account declaring the links
    read: Callable[[PluginContext, str, str], list[Link] | None]  # None: no such account
    redact: Callable[[str, Any], Any]


def _get(context: PluginContext, url: str, platform: str) -> HttpResponse:
    response = context.require_http().get_json(url, max_bytes=MAX_BYTES)
    if response.status in (403, 429):
        raise NetworkError(f"{platform} refused: rate limit reached, retry later")
    if response.status not in (200, 404):
        raise NetworkError(f"{platform} answered HTTP {response.status}")
    return response


def _declared(platform: str, *urls: object) -> list[Link]:
    reason = DECLARED_REASON.format(platform=platform)
    return [Link(link, "declared", reason) for raw in urls if (link := clean_link(raw))]


def _github(context: PluginContext, api: str, name: str) -> list[Link] | None:
    response = _get(context, api, "GitHub")
    if response.status == 404 or not isinstance(response.data, dict):
        return None
    twitter = response.data.get("twitter_username")
    found = _declared(
        "GitHub",
        response.data.get("blog"),
        f"https://x.com/{twitter}"
        if isinstance(twitter, str) and re.fullmatch(r"[A-Za-z0-9_]{1,15}", twitter)
        else None,
    )
    social = _get(context, api + "/social_accounts", "GitHub")
    if social.status == 200 and isinstance(social.data, list):
        found += _declared("GitHub", *(e.get("url") for e in social.data if isinstance(e, dict)))
    return found


def _codeberg(context: PluginContext, api: str, name: str) -> list[Link] | None:
    response = _get(context, api, "Codeberg")
    if response.status == 404 or not isinstance(response.data, dict):
        return None
    return _declared("Codeberg", response.data.get("website"))


def _mastodon(context: PluginContext, api: str, name: str) -> list[Link] | None:
    response = _get(context, api, "mastodon.social")
    if response.status == 404 or not isinstance(response.data, dict):
        return None
    found = []
    for field in response.data.get("fields") or []:
        if not isinstance(field, dict) or not (match := _HREF.search(str(field.get("value", "")))):
            continue  # a field without a link (pronouns, a place…) is not kept
        if not (link := clean_link(match.group(1))):
            continue
        verified = field.get("verified_at")
        if isinstance(verified, str) and verified:
            when = clean_text(verified, limit=40)
            found.append(Link(link, "rel=me", REL_ME_REASON.format(when=when), verified_at=when))
        else:
            found += _declared("mastodon.social", link)
    return found


def _keybase(context: PluginContext, api: str, name: str) -> list[Link] | None:
    response = _get(context, api, "Keybase")
    them = response.data.get("them") if isinstance(response.data, dict) else None
    if not isinstance(them, list) or not them or not isinstance(them[0], dict):
        return None
    proofs = ((them[0].get("proofs_summary") or {}).get("all")) or []
    found = []
    for proof in proofs if isinstance(proofs, list) else []:
        if not isinstance(proof, dict) or proof.get("state") != 1:
            continue  # only proofs Keybase reports as valid
        service = clean_text(str(proof.get("proof_type", "")), limit=40)
        if link := clean_link(proof.get("service_url")):
            found.append(Link(link, "keybase proof", PROOF_REASON.format(service=service or "other"), service=service))
    return found


def _keep_github(url: str, data: Any) -> Any:
    if isinstance(data, list):  # social accounts
        return [{"provider": e.get("provider"), "url": e.get("url")} for e in data if isinstance(e, dict)]
    return accounts.reduce(
        data, {"login": True, "html_url": True, "blog": True, "twitter_username": True} | accounts.ERROR_FIELDS
    )


def _keep_mastodon(url: str, data: Any) -> Any:
    if not isinstance(data, dict):
        return data
    fields = [
        {"value": f.get("value"), "verified_at": f.get("verified_at")}
        for f in data.get("fields") or []
        if isinstance(f, dict) and _HREF.search(str(f.get("value", "")))
    ]
    return accounts.reduce(data, {"username": True, "url": True} | accounts.ERROR_FIELDS) | {"fields": fields}


def _keep_keybase(url: str, data: Any) -> Any:
    rule = {"username": True, "proof_type": True, "nametag": True, "state": True, "service_url": True}
    return accounts.reduce(
        data, {"status": True, "them": {"basics": {"username": True}, "proofs_summary": {"all": rule}}}
    )


def _keep_codeberg(url: str, data: Any) -> Any:
    return accounts.reduce(data, {"login": True, "website": True} | accounts.ERROR_FIELDS)


SOURCES: tuple[Source, ...] = (
    Source(
        "github", "GitHub", "https://api.github.com/users/{name}", "https://github.com/{name}", _github, _keep_github
    ),
    Source(
        "codeberg",
        "Codeberg",
        "https://codeberg.org/api/v1/users/{name}",
        "https://codeberg.org/{name}",
        _codeberg,
        _keep_codeberg,
    ),
    Source(
        "mastodon.social",
        "Mastodon (mastodon.social)",
        "https://mastodon.social/api/v1/accounts/lookup?acct={name}",
        "https://mastodon.social/@{name}",
        _mastodon,
        _keep_mastodon,
    ),
    Source(
        "keybase",
        "Keybase",
        "https://keybase.io/_/api/1.0/user/lookup.json?usernames={name}&fields=proofs_summary",
        "https://keybase.io/{name}",
        _keybase,
        _keep_keybase,
    ),
)


def applicable(name: str) -> list[Source]:
    allowed = {p.id for p in accounts.PLATFORMS if p.names.match(name)}
    return [s for s in SOURCES if s.id in allowed]


class IdentityLinksPlugin(Plugin):
    name: ClassVar[str] = "identity-links"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Links declared on the accounts of a username (GitHub, Codeberg, mastodon.social, Keybase), and those the "
        "platform verified (Mastodon rel=me, Keybase proofs). No posts are collected; the name is sent to them."
    )
    author: ClassVar[str] = "VELTRIX OSINT"
    module: ClassVar[str] = "social"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.USERNAME})

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.USERNAME)
        if set(target.value) <= {".", "-", "_"}:
            raise ValidationError("a username needs at least one letter or digit")

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        observations: list[Observation] = []
        failures: list[tuple[Source, str]] = []
        found: list[tuple[Source, str, str, Link]] = []  # source, request, declaring account, link
        checked = 0
        name = quote(target.value, safe="")
        for source in applicable(target.value):
            api = source.user_api.format(name=name)
            try:
                links = source.read(context, api, target.value)
            except NetworkError as exc:
                failures.append((source, exc.message))
                continue
            checked += 1
            if links is None:
                continue  # no such account: `username-presence` records that
            profile = source.profile.format(name=name).lower()
            if not links:
                observations.append(self._no_link(source, api, profile))
            found += [(source, api, profile, link) for link in links]
        if failures and not checked:
            raise NetworkError("; ".join(f"{s.name}: {message}" for s, message in failures))
        observations += self._links(found)
        observations += [
            Observation(
                "social.unchecked",
                s.name,
                s.id,
                s.user_api.format(name=name),
                now(),
                extra={"platform": s.id, "error": clean_text(message, limit=300)},
            )
            for s, message in failures
        ]
        return observations

    @staticmethod
    def _no_link(source: Source, api: str, profile: str) -> Observation:
        return Observation(
            "social.no_link",
            source.name,
            source.id,
            api,
            now(),
            confidence=MEDIUM,
            confidence_reason=NO_LINK_REASON.format(platform=source.name),
            extra={"platform": source.id, "account": profile},
        )

    @staticmethod
    def _links(found: list[tuple[Source, str, str, Link]]) -> list[Observation]:
        """One observation per linked page: the strongest verification wins, every declaring account is kept."""
        groups: dict[str, list[tuple[Source, str, str, Link]]] = {}
        for item in found:
            groups.setdefault(canonical_profile(item[3].url) or item[3].url, []).append(item)
        collected = now()
        observations = []
        for value, items in list(groups.items())[:MAX_LINKS]:
            source, api, _profile, best = min(items, key=lambda i: i[3].method == "declared")
            others = sorted({s.name for s, *_rest in items if s.id != source.id})
            reason = best.reason + (f" Also declared on: {', '.join(others)}." if others else "")
            observations.append(
                Observation(
                    type="social.profile_link" if canonical_profile(best.url) else "social.link",
                    value=value,
                    source=source.id,
                    source_url=api,
                    collected_at=collected,
                    confidence=MEDIUM if best.method == "declared" else HIGH,
                    confidence_reason=reason,
                    extra={
                        "platform": source.id,
                        "method": best.method,
                        "verified": best.method != "declared",
                        "verified_at": best.verified_at,
                        "service": best.service,
                        "link": best.url,
                        "declared_on": sorted({s.id for s, *_rest in items}),
                        "accounts": sorted({p for _s, _a, p, _l in items}),
                    },
                )
            )
        return observations

    def redact_evidence(self, url: str, body: bytes) -> bytes:
        """Keep only the link fields: the rest of a profile can be personal data."""
        host = urlsplit(url).hostname
        source = next((s for s in SOURCES if urlsplit(s.user_api).hostname == host), None)
        if source is None:
            return b""
        try:
            data = json.loads(body)
        except ValueError:
            return body  # an error page: no profile in it
        return json.dumps(source.redact(url, data), sort_keys=True).encode()

    def health_check(self, context: PluginContext) -> Health:
        failed = []
        for source in SOURCES:
            try:
                source.read(context, source.user_api.format(name="github"), "github")
            except NetworkError:
                failed.append(source.id)
        if len(failed) == len(SOURCES):
            return Health(HealthStatus.UNAVAILABLE, "no platform answered")
        if failed:
            return Health(HealthStatus.DEGRADED, "unavailable: " + ", ".join(failed))
        return Health(HealthStatus.OK, f"{len(SOURCES)} platforms reachable")
