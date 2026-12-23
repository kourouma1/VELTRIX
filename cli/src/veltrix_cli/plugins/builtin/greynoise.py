"""What GreyNoise saw an IP address do, through its free community API.

The address is sent to GreyNoise. GreyNoise runs sensors that record who scans the internet; its
classification describes the scanning it saw, not the owner of the address.
"""

import json
from typing import Any, ClassVar

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import NetworkError
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin._common import MEDIUM, concrete, now
from veltrix_cli.sanitize import clean_text

ENDPOINT = "https://api.greynoise.io/v3/community/{ip}"
MAX_BYTES = 50_000
NOISE_REASON = (
    "GreyNoise sensors saw this address scanning or crawling the internet. Researchers, search engines "
    "and attackers all scan: scanning alone is not an attack."
)
QUIET_REASON = (
    "GreyNoise sensors did not see this address scanning the internet recently. Its sensors cover part "
    "of the internet only: this is no proof of anything."
)
RIOT_REASON = "GreyNoise lists this address as a common business service (RIOT), whose traffic is usually expected."
CLASSIFICATION_REASON = (
    "GreyNoise's own classification of the scanning it saw (benign, malicious or unknown); it labels "
    "observed behaviour, not the owner of the address."
)
NAME_REASON = "Name GreyNoise gives to the actor or service behind the scanning, from its own research."


def _body(raw: bytes) -> dict[str, Any] | None:
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


class GreyNoisePlugin(Plugin):
    name: ClassVar[str] = "greynoise"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Internet scanning seen by GreyNoise sensors (free community API; the address is sent to GreyNoise)."
    )
    author: ClassVar[str] = "VELTRIX OSINT"
    module: ClassVar[str] = "threat"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.IP})

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.IP)

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        url = ENDPOINT.format(ip=target.value)
        response = context.require_http().get_json(url, max_bytes=MAX_BYTES)
        if response.status == 429:
            raise NetworkError("GreyNoise refused: the daily limit of the community API is reached, retry tomorrow")
        data = response.data if response.status == 200 else _body(response.body)
        if not isinstance(data, dict) or str(data.get("ip", "")) != target.value:
            raise NetworkError(f"GreyNoise answered HTTP {response.status}")
        collected = now()

        def fact(kind: str, value: str, reason: str, **extra: Any) -> Observation:
            return Observation(
                type=kind,
                value=clean_text(value, limit=200),
                source="greynoise",
                source_url=url,
                collected_at=collected,
                confidence=MEDIUM,
                confidence_reason=reason,
                extra=extra,
            )

        if response.status == 404 or data.get("noise") is False:
            observations = [fact("greynoise.noise", "not seen scanning", QUIET_REASON)]
        else:
            observations = [fact("greynoise.noise", "seen scanning", NOISE_REASON)]
        if data.get("riot") is True:
            observations.append(fact("greynoise.riot", "common business service", RIOT_REASON))
        if isinstance(classification := data.get("classification"), str) and classification:
            observations.append(
                fact(
                    "greynoise.classification",
                    classification,
                    CLASSIFICATION_REASON,
                    last_seen=clean_text(str(data.get("last_seen", "")), limit=40) or None,
                )
            )
        if isinstance(name := data.get("name"), str) and name and name.lower() != "unknown":
            observations.append(fact("greynoise.name", name, NAME_REASON))
        return observations

    def health_check(self, context: PluginContext) -> Health:
        try:
            response = context.require_http().get_json(ENDPOINT.format(ip="8.8.8.8"), max_bytes=MAX_BYTES)
        except NetworkError as exc:
            return Health(HealthStatus.UNAVAILABLE, exc.message)
        if response.status == 429:
            return Health(HealthStatus.DEGRADED, "daily limit of the community API reached")
        if response.status not in (200, 404):
            return Health(HealthStatus.DEGRADED, f"GreyNoise answered HTTP {response.status}")
        return Health(HealthStatus.OK, "GreyNoise community API reachable")
