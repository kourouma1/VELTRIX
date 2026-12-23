"""Open ports, names and products Shodan saw on an IP address, through the free InternetDB API.

The address is sent to Shodan; VELTRIX never connects to it. Shodan scans the internet on its own,
at times InternetDB does not give: what it reports may be out of date. Vulnerabilities are inferred
by Shodan from product versions in banners, never tested: to be verified before any conclusion.
"""

from typing import ClassVar

from veltrix_cli.domain.targets import Target, TargetType, normalize_domain
from veltrix_cli.errors import NetworkError, ValidationError
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin._common import LOW, MEDIUM, concrete, now
from veltrix_cli.sanitize import clean_text

ENDPOINT = "https://internetdb.shodan.io/{ip}"
MAX_BYTES = 200_000
MAX_ITEMS = 200
PORT_REASON = (
    "Port Shodan found open in its own scans, at a time InternetDB does not give; VELTRIX did not connect "
    "to it, and it may have closed since."
)
HOSTNAME_REASON = "Name Shodan associates with the address (reverse DNS or certificates seen in its scans)."
CPE_REASON = "Product Shodan infers from the banners it collected; banners can be wrong or hide the real software."
TAG_REASON = "Label Shodan gives the address from its own scans (cloud, CDN, self-signed, VPN…)."
VULN_REASON = (
    "Vulnerability Shodan infers from product versions in banners, without testing it. Often a false "
    "positive (fixes backported without a version change): to be verified before any conclusion."
)
NO_DATA_REASON = "InternetDB holds nothing on this address: Shodan saw nothing open, or did not scan it."


def _strings(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [clean_text(str(item), limit=300) for item in value[:MAX_ITEMS] if str(item).strip()]


def _hostnames(value: object) -> list[str]:
    names = []
    for raw in _strings(value):
        try:
            names.append(normalize_domain(raw))
        except ValidationError:
            continue  # untrusted data: only valid public names are kept
    return sorted(set(names))


class InternetDbPlugin(Plugin):
    name: ClassVar[str] = "internetdb"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Open ports, names, products and reported vulnerabilities seen by Shodan (free InternetDB API; "
        "the address is sent to Shodan)."
    )
    author: ClassVar[str] = "VELTRIX OSINT"
    module: ClassVar[str] = "ip"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.IP})

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.IP)

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        url = ENDPOINT.format(ip=target.value)
        response = context.require_http().get_json(url, max_bytes=MAX_BYTES)
        collected = now()

        def fact(kind: str, value: str, confidence: float, reason: str) -> Observation:
            return Observation(kind, value, "shodan", url, collected, confidence=confidence, confidence_reason=reason)

        if response.status == 404:
            return [fact("internetdb.no_data", "no data on this address", MEDIUM, NO_DATA_REASON)]
        if response.status == 429:
            raise NetworkError("Shodan InternetDB refused: too many requests, retry later")
        data = response.data
        if response.status != 200 or not isinstance(data, dict):
            raise NetworkError(f"Shodan InternetDB answered HTTP {response.status}")
        raw_ports = data.get("ports")
        ports = sorted(
            {
                p
                for p in (raw_ports if isinstance(raw_ports, list) else [])[:MAX_ITEMS]
                if type(p) is int and 0 < p < 65536
            }
        )
        observations = [fact("internetdb.port", str(port), MEDIUM, PORT_REASON) for port in ports]
        observations += [
            fact("internetdb.hostname", name, MEDIUM, HOSTNAME_REASON) for name in _hostnames(data.get("hostnames"))
        ]
        observations += [
            fact("internetdb.cpe", cpe, LOW, CPE_REASON) for cpe in sorted(set(_strings(data.get("cpes"))))
        ]
        observations += [
            fact("internetdb.tag", tag, MEDIUM, TAG_REASON) for tag in sorted(set(_strings(data.get("tags"))))
        ]
        observations += [
            fact("internetdb.vuln", vuln.upper(), LOW, VULN_REASON) for vuln in sorted(set(_strings(data.get("vulns"))))
        ]
        return observations or [fact("internetdb.no_data", "no data on this address", MEDIUM, NO_DATA_REASON)]

    def health_check(self, context: PluginContext) -> Health:
        try:
            response = context.require_http().get_json(ENDPOINT.format(ip="8.8.8.8"), max_bytes=MAX_BYTES)
        except NetworkError as exc:
            return Health(HealthStatus.UNAVAILABLE, exc.message)
        if response.status != 200:
            return Health(HealthStatus.DEGRADED, f"Shodan InternetDB answered HTTP {response.status}")
        return Health(HealthStatus.OK, "Shodan InternetDB reachable")
