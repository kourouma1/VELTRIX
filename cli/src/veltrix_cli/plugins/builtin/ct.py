"""Subdomains seen in Certificate Transparency logs, through the public crt.sh service.

Nothing is sent to the target: crt.sh is queried for certificates already published in public
logs. A name in a certificate shows it was certified once; it may no longer exist or resolve.
"""

import re
from collections import defaultdict
from datetime import datetime
from typing import Any, ClassVar
from urllib.parse import quote

from veltrix_cli.domain.targets import Target, TargetType, normalize_domain
from veltrix_cli.errors import NetworkError, ValidationError
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin._common import MEDIUM, concrete, now
from veltrix_cli.sanitize import clean_text

ENDPOINT = "https://crt.sh/?q={query}&output=json"
MAX_NAMES = 2000
MAX_BYTES = 15_000_000
TIMEOUT = 60.0
REASON = (
    "Name found in a certificate published in Certificate Transparency logs (via crt.sh); "
    "it was certified once and may no longer exist or resolve."
)
ISSUER_REASON = "Issuer of certificates published in Certificate Transparency logs (via crt.sh)."


def _names(entry: dict[str, Any], domain: str) -> set[str]:
    found = set()
    for raw in str(entry.get("name_value", "")).splitlines():
        name = raw.strip().lower().rstrip(".")
        wildcard = name.startswith("*.")
        try:
            name = normalize_domain(name[2:] if wildcard else name)
        except ValidationError:
            continue  # e-mail addresses, IPs, internal names: not subdomains of the target
        if name == domain or name.endswith("." + domain):
            found.add(("*." + name) if wildcard else name)
    return found


# One attribute of a distinguished name: KEY=value or KEY="quoted, value"
_DN_PART = re.compile(r'(?:^|,)\s*([A-Za-z]+)=("(?:[^"\\]|\\.)*"|[^,]*)')


def _issuer(entry: dict[str, Any]) -> str | None:
    """Organization of the issuer (O=…), else its common name (CN=…)."""
    parts: dict[str, str] = {}
    for key, raw in _DN_PART.findall(str(entry.get("issuer_name", ""))):
        value = raw.strip()
        if value.startswith('"') and value.endswith('"') and len(value) >= 2:
            value = re.sub(r"\\(.)", r"\1", value[1:-1])
        parts.setdefault(key.upper(), value)
    return parts.get("O") or parts.get("CN") or None


class CtSubdomainsPlugin(Plugin):
    name: ClassVar[str] = "ct-subdomains"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = "Subdomains and certificate issuers seen in Certificate Transparency logs (crt.sh)."
    author: ClassVar[str] = "VELTRIX OSINT"
    module: ClassVar[str] = "domain"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.DOMAIN})

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.DOMAIN)

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        url = ENDPOINT.format(query=quote(f"%.{target.value}", safe=""))
        response = context.require_http().get_json(url, max_bytes=MAX_BYTES, timeout=TIMEOUT)
        if response.data is None:
            raise NetworkError(f"crt.sh answered HTTP {response.status} (the service is often overloaded: retry later)")
        if not isinstance(response.data, list):
            raise NetworkError("unexpected crt.sh answer")
        collected = now()
        seen: dict[str, list[str]] = defaultdict(list)
        issuers: dict[str, int] = defaultdict(int)
        for entry in response.data:
            if not isinstance(entry, dict):
                continue
            for name in _names(entry, target.value):
                seen[name].append(str(entry.get("not_before", "")))
            if issuer := _issuer(entry):
                issuers[clean_text(issuer, limit=200)] += 1
        observations = [
            self._subdomain(name, dates, url, collected) for name, dates in sorted(seen.items())[:MAX_NAMES]
        ]
        observations += [
            Observation(
                type="ct.issuer",
                value=issuer,
                source="crt.sh",
                source_url=url,
                collected_at=collected,
                confidence=MEDIUM,
                confidence_reason=ISSUER_REASON,
                extra={"certificates": count},
            )
            for issuer, count in sorted(issuers.items())
        ]
        if len(seen) > MAX_NAMES:
            observations.append(
                Observation("ct.truncated", f"{len(seen)} names, first {MAX_NAMES} kept", "crt.sh", url, collected)
            )
        return observations

    @staticmethod
    def _subdomain(name: str, dates: list[str], url: str, collected: datetime) -> Observation:
        valid = sorted(d for d in dates if d)
        return Observation(
            type="ct.subdomain",
            value=name,
            source="crt.sh",
            source_url=url,
            collected_at=collected,
            confidence=MEDIUM,
            confidence_reason=REASON,
            extra={
                "certificates": len(dates),
                "first_seen": valid[0] if valid else None,
                "last_seen": valid[-1] if valid else None,
            },
        )

    def health_check(self, context: PluginContext) -> Health:
        try:
            response = context.require_http().get_json(ENDPOINT.format(query="example.org"), timeout=TIMEOUT)
        except NetworkError as exc:
            return Health(HealthStatus.UNAVAILABLE, exc.message)
        if response.data is None:
            return Health(HealthStatus.DEGRADED, f"crt.sh answered HTTP {response.status}")
        return Health(HealthStatus.OK, "crt.sh reachable")
