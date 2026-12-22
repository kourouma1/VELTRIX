"""RDAP registration data of domains and IP networks, located through the IANA bootstrap files.

Only registration facts are kept (registrar, dates, statuses, name servers, network name and
range, country). Contact entities of registrants are skipped: they can be personal data and are
not needed to describe a domain or a network.
"""

import ipaddress
import json
import os
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import quote

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import NetworkError
from veltrix_cli.net import HttpClient
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin._common import HIGH, concrete, now
from veltrix_cli.sanitize import clean_text

BOOTSTRAP = "https://data.iana.org/rdap/{kind}.json"
CACHE_TTL = 24 * 3600
VALIDITY = timedelta(days=7)
REASON = "RDAP answer of the registry or registrar responsible for this object."
EVENTS = {"registration": "rdap.created", "expiration": "rdap.expires", "last changed": "rdap.updated"}


class Bootstrap:
    """IANA RDAP bootstrap file, cached for a day in the plugin's private cache directory."""

    def __init__(self, http: HttpClient, kind: str, cache_dir: Path | None) -> None:
        self.http, self.kind, self.cache_dir = http, kind, cache_dir

    def services(self) -> list[tuple[list[str], list[str]]]:
        data = self._cached() or self._fetch()
        services = data.get("services") if isinstance(data, dict) else None
        if not isinstance(services, list):
            raise NetworkError(f"unexpected IANA bootstrap file ({self.kind})")
        return [(list(map(str, s[0])), list(map(str, s[1]))) for s in services if isinstance(s, list) and len(s) == 2]

    def _path(self) -> Path | None:
        return self.cache_dir / f"bootstrap-{self.kind}.json" if self.cache_dir else None

    def _cached(self) -> Any:
        path = self._path()
        if path is None or not path.is_file() or time.time() - path.stat().st_mtime > CACHE_TTL:
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _fetch(self) -> Any:
        response = self.http.get_json(BOOTSTRAP.format(kind=self.kind))
        if response.data is None:
            raise NetworkError(f"IANA bootstrap unavailable (HTTP {response.status})")
        path = self._path()
        if path is not None:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(response.data, handle)
        return response.data


def _https_base(urls: list[str]) -> str | None:
    base = next((u for u in urls if u.startswith("https://")), None)
    return base if base is None or base.endswith("/") else base + "/"


def _obs(kind: str, value: object, url: str, collected: datetime) -> Observation:
    return Observation(
        type=kind,
        value=clean_text(value, limit=500),
        source="rdap",
        source_url=url,
        collected_at=collected,
        confidence=HIGH,
        confidence_reason=REASON,
        valid_until=collected + VALIDITY,
    )


def _events(data: dict[str, Any], url: str, collected: datetime) -> list[Observation]:
    found = []
    for event in data.get("events") or []:
        if isinstance(event, dict) and event.get("eventAction") in EVENTS and event.get("eventDate"):
            found.append(_obs(EVENTS[event["eventAction"]], event["eventDate"], url, collected))
    return found


def _statuses(data: dict[str, Any], url: str, collected: datetime) -> list[Observation]:
    return [_obs("rdap.status", s, url, collected) for s in data.get("status") or [] if isinstance(s, str)]


def _registrar(data: dict[str, Any]) -> str | None:
    """Name of the registrar entity (an organization), read from its vCard `fn`."""
    for entity in data.get("entities") or []:
        if not isinstance(entity, dict) or "registrar" not in (entity.get("roles") or []):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                    return str(item[3])
        return str(entity.get("handle")) if entity.get("handle") else None
    return None


def _without_contacts(value: Any) -> Any:
    """The RDAP document without contact entities: only registrar entities stay, without their own contacts."""
    if isinstance(value, list):
        return [_without_contacts(item) for item in value]
    if not isinstance(value, dict):
        return value
    cleaned = {key: _without_contacts(item) for key, item in value.items() if key != "entities"}
    registrars = [
        {key: item for key, item in entity.items() if key != "entities"}
        for entity in value.get("entities") or []
        if isinstance(entity, dict) and "registrar" in (entity.get("roles") or [])
    ]
    if "entities" in value:
        cleaned["entities"] = registrars
    return cleaned


class _RdapPlugin(Plugin):
    author: ClassVar[str] = "VELTRIX OSINT"
    kind: ClassVar[str]

    def redact_evidence(self, url: str, body: bytes) -> bytes:
        """Contacts are not kept in observations, so they are not kept in the evidence either."""
        try:
            document = json.loads(body)
        except ValueError:
            return body
        cleaned = _without_contacts(document)
        if cleaned == document:
            return body  # nothing removed: keep the original bytes, not a re-serialized copy
        return json.dumps(cleaned, ensure_ascii=False, indent=1).encode()

    def health_check(self, context: PluginContext) -> Health:
        try:
            count = len(Bootstrap(context.require_http(), self.kind, context.cache_dir).services())
        except NetworkError as exc:
            return Health(HealthStatus.UNAVAILABLE, exc.message)
        return Health(HealthStatus.OK, f"IANA bootstrap: {count} RDAP services")

    @staticmethod
    def _get(http: HttpClient, url: str) -> tuple[dict[str, Any] | None, str]:
        response = http.get_json(url)
        if response.status == 404:
            return None, response.url
        if response.data is None:
            raise NetworkError(f"RDAP server answered HTTP {response.status}")
        if not isinstance(response.data, dict):
            raise NetworkError("RDAP answer is not an object")
        return response.data, response.url


class RdapDomainPlugin(_RdapPlugin):
    name: ClassVar[str] = "rdap-domain"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = "Registration of a domain (registrar, dates, statuses, name servers) via RDAP."
    module: ClassVar[str] = "domain"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.DOMAIN})
    kind: ClassVar[str] = "dns"

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.DOMAIN)

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        http = context.require_http()
        tld = target.value.rsplit(".", 1)[-1]
        base = next(
            (_https_base(urls) for tlds, urls in Bootstrap(http, "dns", context.cache_dir).services() if tld in tlds),
            None,
        )
        if base is None:
            raise NetworkError(f"no RDAP service is published for .{tld}")
        data, url = self._get(http, f"{base}domain/{quote(target.value)}")
        if data is None:
            return []
        collected = now()
        found = _events(data, url, collected) + _statuses(data, url, collected)
        if registrar := _registrar(data):
            found.append(_obs("rdap.registrar", registrar, url, collected))
        for ns in data.get("nameservers") or []:
            if isinstance(ns, dict) and ns.get("ldhName"):
                found.append(_obs("rdap.nameserver", str(ns["ldhName"]).lower().rstrip("."), url, collected))
        secure = data.get("secureDNS")
        if isinstance(secure, dict) and isinstance(secure.get("delegationSigned"), bool):
            found.append(_obs("rdap.dnssec", "signed" if secure["delegationSigned"] else "unsigned", url, collected))
        return found


class RdapIpPlugin(_RdapPlugin):
    name: ClassVar[str] = "rdap-ip"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = "Network holding an IP address (name, range, country) via RDAP."
    module: ClassVar[str] = "ip"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.IP})
    kind: ClassVar[str] = "ipv4"

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.IP)

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        http = context.require_http()
        address = ipaddress.ip_address(target.value)
        kind = "ipv4" if address.version == 4 else "ipv6"
        base = None
        best = -1
        for prefixes, urls in Bootstrap(http, kind, context.cache_dir).services():
            for prefix in prefixes:
                try:
                    network = ipaddress.ip_network(prefix, strict=False)
                except ValueError:
                    continue
                if address in network and network.prefixlen > best and (candidate := _https_base(urls)):
                    base, best = candidate, network.prefixlen
        if base is None:
            raise NetworkError(f"no RDAP service is published for {address}")
        data, url = self._get(http, f"{base}ip/{address}")
        if data is None:
            return []
        collected = now()
        found = _events(data, url, collected) + _statuses(data, url, collected)
        for key, kind_name in (
            ("name", "rdap.network_name"),
            ("handle", "rdap.network_handle"),
            ("type", "rdap.network_type"),
            ("country", "rdap.country"),
        ):
            if data.get(key):
                found.append(_obs(kind_name, data[key], url, collected))
        if data.get("startAddress") and data.get("endAddress"):
            found.append(_obs("rdap.network_range", f"{data['startAddress']} - {data['endAddress']}", url, collected))
        return found
