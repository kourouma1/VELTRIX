"""Public threat lists, compared locally: the target is never sent to their maintainers.

Each list is downloaded whole (and reused for an hour, as Spamhaus asks), then searched here. A
listing is a fact about the list, at the time it was downloaded: the maintainer saw the address or
the URL in that role. It is not a verdict on the owner, and absence proves nothing either.
"""

import ipaddress
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from typing import Any, ClassVar
from urllib.parse import urlsplit

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import NetworkError
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin._common import MEDIUM, concrete, now
from veltrix_cli.sanitize import clean_text

CACHE_AGE = timedelta(hours=1)
VALIDITY = timedelta(hours=24)  # a listing says little about the address a day later: collect again
MAX_FEED_BYTES = 5_000_000
MAX_ENTRIES = 200_000
MAX_MATCHES = 20
TIMEOUT = 60.0
ABSENT_REASON = (
    "Absent from this list when it was downloaded. A list only holds what its maintainers have seen: "
    "absence is not proof of harmlessness."
)

Address = ipaddress.IPv4Address | ipaddress.IPv6Address
Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass
class Index:
    """What one list holds, parsed from untrusted bytes. Invalid entries are skipped and counted."""

    addresses: dict[Address, dict[str, Any]] = field(default_factory=dict)
    networks: list[tuple[Network, dict[str, Any]]] = field(default_factory=list)
    urls: dict[str, list[str]] = field(default_factory=dict)  # host -> URLs listed on it
    skipped: int = 0
    published: str | None = None  # generation time stated by the list itself, if any


@dataclass(frozen=True)
class Feed:
    id: str
    name: str
    source: str
    url: str
    targets: frozenset[TargetType]
    category: str
    reason: str
    parse: Callable[[bytes], Index]


def _lines(body: bytes) -> list[str]:
    text = body.decode("utf-8", errors="replace")
    return [line.strip() for line in text.splitlines()[:MAX_ENTRIES] if line.strip() and not line.startswith("#")]


def _address(text: str) -> Address | None:
    try:
        return ipaddress.ip_address(text.strip())
    except ValueError:
        return None


def parse_address_list(body: bytes) -> Index:
    index = Index()
    for line in _lines(body):
        if (address := _address(line)) is None:
            index.skipped += 1
        else:
            index.addresses[address] = {}
    return index


def parse_feodo(body: bytes) -> Index:
    index = Index()
    try:
        entries = json.loads(body)
    except ValueError as exc:
        raise NetworkError("Feodo Tracker sent an invalid list") from exc
    if not isinstance(entries, list):
        raise NetworkError("Feodo Tracker sent an unexpected list")
    for entry in entries[:MAX_ENTRIES]:
        address = _address(str(entry.get("ip_address", ""))) if isinstance(entry, dict) else None
        if address is None or not isinstance(entry, dict):
            index.skipped += 1
            continue
        index.addresses[address] = {
            key: clean_text(str(entry[key]), limit=100)
            for key in ("malware", "status", "port", "first_seen", "last_online", "as_name", "country")
            if entry.get(key) is not None
        }
    return index


def parse_drop(body: bytes) -> Index:
    """Spamhaus DROP: one JSON object per line, the last one describing the list."""
    index = Index()
    for line in _lines(body):
        try:
            entry = json.loads(line)
        except ValueError:
            index.skipped += 1
            continue
        if not isinstance(entry, dict):
            index.skipped += 1
            continue
        if entry.get("type") == "metadata":
            stamp = entry.get("timestamp")
            if isinstance(stamp, int) and stamp > 0:
                index.published = datetime.fromtimestamp(stamp, UTC).isoformat()
            continue
        try:
            network = ipaddress.ip_network(str(entry.get("cidr", "")), strict=False)
        except ValueError:
            index.skipped += 1
            continue
        index.networks.append((network, {"network": str(network), "sbl": clean_text(str(entry.get("sblid", "")))}))
    return index


def parse_url_list(body: bytes) -> Index:
    index = Index()
    for line in _lines(body):
        url = clean_text(line, limit=2048)
        host = (urlsplit(url).hostname or "").lower().rstrip(".") if url.startswith(("http://", "https://")) else ""
        if not host:
            index.skipped += 1
            continue
        index.urls.setdefault(host, []).append(url)
    return index


IP = frozenset({TargetType.IP})
WEB = frozenset({TargetType.DOMAIN, TargetType.URL})

FEEDS: tuple[Feed, ...] = (
    Feed(
        "tor-exit",
        "Tor exit relays (Tor Project)",
        "torproject",
        "https://check.torproject.org/torbulkexitlist",
        IP,
        "anonymization",
        "Listed by the Tor Project as a Tor exit relay: traffic from this address can come from any Tor "
        "user. It identifies the relay, not the people using it, and is no sign of malice by itself.",
        parse_address_list,
    ),
    Feed(
        "feodo",
        "Feodo Tracker botnet C2 (abuse.ch)",
        "abuse.ch",
        "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        IP,
        "botnet command and control",
        "Listed by abuse.ch Feodo Tracker as a botnet command-and-control server. Such servers are often "
        "compromised or rented machines: the listing describes what was seen, not who owns the address.",
        parse_feodo,
    ),
    Feed(
        "spamhaus-drop-v4",
        "Spamhaus DROP (IPv4)",
        "spamhaus",
        "https://www.spamhaus.org/drop/drop_v4.json",
        IP,
        "hijacked or criminal network",
        "Inside a network Spamhaus lists in DROP (Don't Route Or Peer) as hijacked or run by criminals. "
        "The listing covers the whole network, not this address in particular.",
        parse_drop,
    ),
    Feed(
        "spamhaus-drop-v6",
        "Spamhaus DROP (IPv6)",
        "spamhaus",
        "https://www.spamhaus.org/drop/drop_v6.json",
        IP,
        "hijacked or criminal network",
        "Inside a network Spamhaus lists in DROP (Don't Route Or Peer) as hijacked or run by criminals. "
        "The listing covers the whole network, not this address in particular.",
        parse_drop,
    ),
    Feed(
        "openphish",
        "OpenPhish community feed",
        "openphish",
        "https://openphish.com/feed.txt",
        WEB,
        "phishing",
        "OpenPhish lists phishing URLs on this host. Phishing pages are often put on compromised sites or "
        "shared hosting: the listing does not mean the owner of the domain is behind them.",
        parse_url_list,
    ),
)


def applicable(target: Target) -> list[Feed]:
    return [feed for feed in FEEDS if target.type in feed.targets]


def match(feed: Feed, index: Index, target: Target) -> dict[str, Any] | None:
    """What the list says about the target, or None when it is absent."""
    if target.type is TargetType.IP:
        address = ipaddress.ip_address(target.value)
        if address in index.addresses:
            return dict(index.addresses[address])
        for network, details in index.networks:
            if network.version == address.version and address in network:
                return dict(details)
        return None
    host = target.value if target.type is TargetType.DOMAIN else (urlsplit(target.value).hostname or "").lower()
    listed = sorted(
        url for name, urls in index.urls.items() if name == host or name.endswith("." + host) for url in urls
    )
    if target.type is TargetType.URL:
        wanted = {target.value, target.value.rstrip("/"), target.value.rstrip("/") + "/"}
        exact = [url for url in index.urls.get(host, []) if url in wanted]
        if exact:
            return {"match": "url", "urls": exact[:MAX_MATCHES]}
        listed = index.urls.get(host, [])
    if not listed:
        return None
    return {"match": "host", "listed_urls": len(listed), "urls": listed[:MAX_MATCHES]}


class ThreatFeedsPlugin(Plugin):
    name: ClassVar[str] = "threat-feeds"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Public threat lists (Tor exits, Feodo Tracker, Spamhaus DROP, OpenPhish), compared locally: "
        "the target is never sent."
    )
    author: ClassVar[str] = "VELTRIX OSINT"
    module: ClassVar[str] = "threat"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.IP, TargetType.DOMAIN, TargetType.URL})

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.IP, TargetType.DOMAIN, TargetType.URL)

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        observations: list[Observation] = []
        failures: list[tuple[Feed, str]] = []
        for feed in applicable(target):
            try:
                observations.append(self._check(feed, target, context))
            except NetworkError as exc:
                failures.append((feed, exc.message))
        if failures and not observations:
            raise NetworkError("; ".join(f"{feed.name}: {message}" for feed, message in failures))
        collected = now()
        observations += [
            Observation(
                type="threat.unchecked",
                value=feed.name,
                source=feed.source,
                source_url=feed.url,
                collected_at=collected,
                extra={"feed": feed.id, "error": clean_text(message, limit=300)},
            )
            for feed, message in failures
        ]
        return observations

    @staticmethod
    def _check(feed: Feed, target: Target, context: PluginContext) -> Observation:
        response = context.require_http().get_feed(
            feed.url, cache_dir=context.cache_dir, max_age=CACHE_AGE, max_bytes=MAX_FEED_BYTES, timeout=TIMEOUT
        )
        if response.status != 200:
            raise NetworkError(f"answered HTTP {response.status}")
        index = feed.parse(response.body)
        fetched = response.fetched_at or now()
        found = match(feed, index, target)
        extra: dict[str, Any] = {
            "feed": feed.id,
            "feed_url": feed.url,
            "feed_sha256": sha256(response.body).hexdigest(),
            "feed_downloaded_at": fetched.isoformat(),
            "from_cache": response.cached,
            "feed_published_at": index.published,
            "invalid_entries_skipped": index.skipped,
        }
        if found is None:
            return Observation(
                type="threat.not_listed",
                value=feed.name,
                source=feed.source,
                source_url=feed.url,
                collected_at=now(),
                confidence=MEDIUM,
                confidence_reason=ABSENT_REASON,
                valid_until=fetched + VALIDITY,
                extra=extra,
            )
        return Observation(
            type="threat.listed",
            value=feed.name,
            source=feed.source,
            source_url=feed.url,
            collected_at=now(),
            confidence=MEDIUM,
            confidence_reason=feed.reason,
            valid_until=fetched + VALIDITY,
            extra={**extra, "category": feed.category, **found},
        )

    def health_check(self, context: PluginContext) -> Health:
        failed = []
        for feed in FEEDS:
            try:
                response = context.require_http().get_feed(
                    feed.url, cache_dir=context.cache_dir, max_age=CACHE_AGE, max_bytes=MAX_FEED_BYTES, timeout=TIMEOUT
                )
            except NetworkError:
                failed.append(feed.id)
                continue
            if response.status != 200:
                failed.append(feed.id)
        if len(failed) == len(FEEDS):
            return Health(HealthStatus.UNAVAILABLE, "no threat list could be downloaded")
        if failed:
            return Health(HealthStatus.DEGRADED, "unavailable: " + ", ".join(failed))
        return Health(HealthStatus.OK, f"{len(FEEDS)} lists reachable")
