"""AlienVault OTX (Open Threat Exchange): the community reports ("pulses") that cite an indicator.

The value is sent to OTX (LevelBlue), with the analyst's free key, in the X-OTX-API-KEY header.
A pulse is a report written by any OTX member: it can be precise or careless, current or years
old. OTX also says when it holds an indicator for benign (a popular domain, a known resolver):
that is kept, because it often explains why an indicator appears in pulses. OTX answers indicator
lookups whatever the key: a wrong key is only detected by `veltrix plugins check`.
"""

import json
from collections import Counter
from datetime import datetime
from typing import Any, ClassVar
from urllib.parse import quote

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.plugins.base import Health, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin._apikey import KeyedApi
from veltrix_cli.plugins.builtin._common import LOW, MEDIUM, concrete, now
from veltrix_cli.sanitize import clean_text

API = KeyedApi("AlienVault OTX", "otx_api_key", "X-OTX-API-KEY", "https://otx.alienvault.com/ (Settings, API key)")
BASE = "https://otx.alienvault.com/api/v1/indicators"
MAX_PULSES = 50
MAX_TAGS = 25  # families and techniques kept, the most cited first
ME = "https://otx.alienvault.com/api/v1/users/me"  # the one endpoint that checks the key
PULSE_REASON = (
    "Cited in an OTX pulse, a report any OTX member can publish: its quality and age vary, and an address "
    "or a domain is often listed because it was compromised or shared. A lead to read, not a verdict."
)
MALWARE_REASON = "Malware family tagged on an OTX pulse citing the indicator; families are shared by many actors."
ATTACK_REASON = "MITRE ATT&CK technique tagged on an OTX pulse citing the indicator, by its author."
BENIGN_REASON = "OTX itself marks the indicator as known or benign (validation): pulses citing it may be noise."
BENIGN_NOTE = (
    "OTX marks the indicator as known or benign: pulses often list it in bulk, so their malware families and "
    "techniques are not kept as findings on it."
)
ABSENT_REASON = "No OTX pulse cites it. OTX only knows what its members reported: absence proves nothing."
KEEP_PULSE = ("id", "name", "created", "modified", "tags", "TLP", "adversary", "malware_families", "attack_ids")


def endpoint(target: Target) -> str:
    match target.type:
        case TargetType.IP:
            kind = "IPv6" if ":" in target.value else "IPv4"
        case TargetType.DOMAIN:
            # OTX keeps registered domains and host names apart; without a public suffix list, a name
            # of more than two labels is asked as a host name (OTX answers for both).
            kind = "hostname" if target.value.count(".") >= 2 else "domain"
        case _:
            kind = "url"
    return f"{BASE}/{kind}/{quote(target.value, safe='')}/general"


def _text(value: object, limit: int = 200) -> str | None:
    return clean_text(str(value), limit=limit) if value not in (None, "") else None


def _names(items: object, key: str = "display_name", limit: int = 20) -> list[str]:
    if not isinstance(items, list):
        return []
    found = [_text(i.get(key) or i.get("id"), 120) if isinstance(i, dict) else _text(i, 120) for i in items]
    return [n for n in dict.fromkeys(found) if n][:limit]


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


class OtxPlugin(Plugin):
    name: ClassVar[str] = "otx"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "AlienVault OTX community reports (pulses) citing an IP, a domain or a URL, with their malware families "
        "and ATT&CK techniques (free key `otx_api_key`; the value is sent to OTX)."
    )
    author: ClassVar[str] = "VELTRIX OSINT"
    module: ClassVar[str] = "threat"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.IP, TargetType.DOMAIN, TargetType.URL})
    required_configuration: ClassVar[tuple[str, ...]] = (API.secret,)

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.IP, TargetType.DOMAIN, TargetType.URL)
        API.key(context)

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        url = endpoint(target)
        response = API.get(context, url)
        collected = now()
        if response.status in (400, 404):  # OTX refuses a value it does not take as this indicator type
            return [self._absent(url, collected)]
        data = API.data(response)
        observations = [
            Observation(
                "otx.benign",
                message,
                "otx",
                url,
                collected,
                confidence=MEDIUM,
                confidence_reason=BENIGN_REASON,
                extra={"validation_source": _text(entry.get("source"), 60)},
            )
            for entry in data.get("validation") or []
            if isinstance(entry, dict) and (message := _text(entry.get("message") or entry.get("name"), 300))
        ]
        info = _dict(data.get("pulse_info"))
        pulses = [p for p in info.get("pulses") or [] if isinstance(p, dict)][:MAX_PULSES]
        if not pulses:
            return [*observations, self._absent(url, collected)]
        benign = bool(observations)
        observations += [self._pulse(p, url, collected, benign) for p in pulses]
        if benign:  # a known or benign indicator: families listed beside it say nothing about it
            return observations
        observations += self._tags(
            "otx.malware", pulses, "malware_families", "display_name", MALWARE_REASON, url, collected
        )
        observations += self._tags("otx.attack", pulses, "attack_ids", "id", ATTACK_REASON, url, collected)
        return observations

    @staticmethod
    def _tags(
        kind: str, pulses: list[dict[str, Any]], field: str, key: str, reason: str, url: str, collected: datetime
    ) -> list[Observation]:
        """The most cited names first, with how many pulses cite each."""
        counts = Counter(name for p in pulses for name in _names(p.get(field), key))
        ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0].lower()))[:MAX_TAGS]
        return [
            Observation(
                kind, name, "otx", url, collected, confidence=LOW, confidence_reason=reason, extra={"pulses": n}
            )
            for name, n in ranked
        ]

    @staticmethod
    def _absent(url: str, collected: datetime) -> Observation:
        return Observation(
            "otx.not_listed", "no pulse", "otx", url, collected, confidence=MEDIUM, confidence_reason=ABSENT_REASON
        )

    @staticmethod
    def _pulse(pulse: dict[str, Any], url: str, collected: datetime, benign: bool) -> Observation:
        pulse_id = _text(pulse.get("id"), 40)
        return Observation(
            type="otx.pulse",
            value=_text(pulse.get("name"), 300) or "untitled pulse",
            source="otx",
            source_url=url,
            collected_at=collected,
            confidence=LOW,
            confidence_reason=f"{PULSE_REASON} {BENIGN_NOTE}" if benign else PULSE_REASON,
            extra={
                "pulse_id": pulse_id,
                "link": f"https://otx.alienvault.com/pulse/{quote(pulse_id, safe='')}" if pulse_id else None,
                "created": _text(pulse.get("created"), 40),
                "modified": _text(pulse.get("modified"), 40),
                "tlp": _text(pulse.get("TLP") or pulse.get("tlp"), 10),
                "adversary": _text(pulse.get("adversary"), 120),
                "malware_families": _names(pulse.get("malware_families")),
                "attack_ids": _names(pulse.get("attack_ids"), "id"),
                "tags": _names(pulse.get("tags")),
            },
        )

    def redact_evidence(self, url: str, body: bytes) -> bytes:
        """Keep what the observations use: the pulses' authors and free text are left out."""
        try:
            data = json.loads(body)
        except ValueError:
            return body
        if not isinstance(data, dict):
            return body
        info = _dict(data.get("pulse_info"))
        pulses = [{k: p.get(k) for k in KEEP_PULSE if k in p} for p in info.get("pulses") or [] if isinstance(p, dict)]
        kept = {
            "indicator": data.get("indicator"),
            "type": data.get("type"),
            "validation": data.get("validation"),
            "pulse_info": {"count": info.get("count"), "pulses": pulses},
        }
        return json.dumps(kept, sort_keys=True).encode()

    def health_check(self, context: PluginContext) -> Health:
        # The indicator pages answer whatever the key; only the account page refuses a wrong one.
        return API.health(context, lambda: API.data(API.get(context, ME)))
