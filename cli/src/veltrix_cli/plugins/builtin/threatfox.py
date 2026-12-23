"""Indicators of compromise reported to abuse.ch ThreatFox, for an IP, a domain or a URL.

The value is sent to abuse.ch, with the analyst's key. ThreatFox is fed by its community: each
indicator comes with the malware family it was reported for and the reporter's own confidence.
"""

import json
from datetime import datetime
from typing import Any, ClassVar
from urllib.parse import urlsplit

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import NetworkError
from veltrix_cli.plugins.base import Health, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin import _abusech
from veltrix_cli.plugins.builtin._common import MEDIUM, concrete, now
from veltrix_cli.sanitize import clean_text

ENDPOINT = "https://threatfox-api.abuse.ch/api/v1/"
MAX_IOCS = 100
IOC_REASON = (
    "Reported to ThreatFox as an indicator of compromise for {malware} ({threat}), with a reporter "
    "confidence of {level}%. Community reports can be wrong or out of date, and addresses and domains "
    "are often compromised or reused: this does not identify who is behind it."
)
MALWARE_REASON = "Malware family named in the ThreatFox report of this indicator; families are shared by many actors."
ABSENT_REASON = "ThreatFox holds no indicator for it. ThreatFox only knows what was reported: absence proves nothing."


def search(context: PluginContext, term: str) -> dict[str, Any]:
    body = json.dumps({"query": "search_ioc", "search_term": term}).encode()
    return _abusech.post(context, ENDPOINT, body, _abusech.JSON)


def matches(target: Target, ioc: str, ioc_type: str) -> bool:
    """ThreatFox searches by substring: keep only the indicators that are really about the target."""
    value = ioc.strip().lower()
    match target.type:
        case TargetType.IP:
            return value == target.value or (ioc_type == "ip:port" and value.rsplit(":", 1)[0] == target.value)
        case TargetType.DOMAIN:
            if ioc_type == "domain":
                return value == target.value
            host = (urlsplit(value).hostname or "") if ioc_type == "url" else ""
            return host == target.value or host.endswith("." + target.value)
        case _:
            return ioc_type == "url" and value.rstrip("/") == target.value.lower().rstrip("/")


def _text(entry: dict[str, Any], key: str, limit: int = 200) -> str | None:
    value = entry.get(key)
    return clean_text(str(value), limit=limit) if value not in (None, "") else None


class ThreatFoxPlugin(Plugin):
    name: ClassVar[str] = "threatfox"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Indicators of compromise reported to abuse.ch ThreatFox (free key `abusech_auth_key`; the value is sent "
        "to abuse.ch)."
    )
    author: ClassVar[str] = "VELTRIX OSINT"
    module: ClassVar[str] = "threat"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.IP, TargetType.DOMAIN, TargetType.URL})
    required_configuration: ClassVar[tuple[str, ...]] = (_abusech.KEY,)

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.IP, TargetType.DOMAIN, TargetType.URL)
        _abusech.key(context)

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        data = search(context, target.value)
        collected = now()
        status = data.get("query_status")
        if status not in ("ok", "no_result"):
            raise NetworkError(f"ThreatFox did not accept the query ({clean_text(str(status), limit=60)})")
        entries = data.get("data") if status == "ok" else []
        found = [
            entry
            for entry in (entries if isinstance(entries, list) else [])
            if isinstance(entry, dict) and matches(target, str(entry.get("ioc", "")), str(entry.get("ioc_type", "")))
        ][:MAX_IOCS]
        if not found:
            return [
                Observation(
                    "threatfox.not_listed",
                    "no indicator",
                    "abuse.ch",
                    ENDPOINT,
                    collected,
                    confidence=MEDIUM,
                    confidence_reason=ABSENT_REASON,
                )
            ]
        observations = [self._ioc(entry, collected) for entry in found]
        families = sorted({m for entry in found if (m := _text(entry, "malware_printable", 100))})
        observations += [
            Observation(
                "threatfox.malware",
                family,
                "abuse.ch",
                ENDPOINT,
                collected,
                confidence=MEDIUM,
                confidence_reason=MALWARE_REASON,
            )
            for family in families
            if family.lower() != "unknown malware"
        ]
        return observations

    @staticmethod
    def _ioc(entry: dict[str, Any], collected: datetime) -> Observation:
        level = entry.get("confidence_level")
        level = level if type(level) is int and 0 <= level <= 100 else None
        malware = _text(entry, "malware_printable", 100) or "an unknown malware"
        threat = _text(entry, "threat_type_desc", 100) or _text(entry, "threat_type", 60) or "unspecified"
        return Observation(
            type="threatfox.ioc",
            value=_text(entry, "ioc", 2048) or "",
            source="abuse.ch",
            source_url=ENDPOINT,
            collected_at=collected,
            confidence=MEDIUM,
            confidence_reason=IOC_REASON.format(
                malware=malware, threat=threat, level=level if level is not None else "?"
            ),
            extra={
                "ioc_type": _text(entry, "ioc_type", 40),
                "threat_type": _text(entry, "threat_type", 60),
                "malware": malware,
                "reporter_confidence": level,
                "first_seen": _text(entry, "first_seen", 40),
                "last_seen": _text(entry, "last_seen", 40),
                "reference": _text(entry, "reference", 300),
                "tags": [clean_text(str(t), limit=60) for t in entry.get("tags") or [] if t][:20]
                if isinstance(entry.get("tags"), list)
                else [],
                "threatfox_id": _text(entry, "id", 20),
            },
        )

    def health_check(self, context: PluginContext) -> Health:
        return _abusech.health(context, lambda: search(context, "example.com"))
