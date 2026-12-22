"""DNS records of a domain (A, AAAA, CNAME, MX, NS, TXT, CAA, SOA)."""

from typing import ClassVar

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin._common import concrete, dns_observation, now

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA", "SOA")


class DnsRecordsPlugin(Plugin):
    name: ClassVar[str] = "dns-records"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = "DNS records of a domain through the configured resolver."
    author: ClassVar[str] = "VELTRIX OSINT"
    module: ClassVar[str] = "domain"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.DOMAIN})

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.DOMAIN)

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        dns = context.require_dns()
        observations: list[Observation] = []
        for rdtype in RECORD_TYPES:
            answer = dns.query(target.value, rdtype)
            if not answer.exists:
                return [dns_observation("dns.nxdomain", target.value, None, now())]
            collected = now()
            observations += [
                dns_observation(f"dns.{rdtype.lower()}", record, answer.ttl, collected) for record in answer.records
            ]
        return observations

    def health_check(self, context: PluginContext) -> Health:
        servers = context.require_dns().nameservers
        if not servers:
            return Health(HealthStatus.UNAVAILABLE, "no DNS resolver configured")
        return Health(HealthStatus.OK, f"resolver(s): {', '.join(servers)}")
