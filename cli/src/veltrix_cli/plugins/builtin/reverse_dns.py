"""Reverse DNS (PTR) of an IP address."""

from typing import ClassVar

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin._common import concrete, dns_observation, now


class ReverseDnsPlugin(Plugin):
    name: ClassVar[str] = "reverse-dns"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = "Reverse DNS name (PTR) of an IP address."
    author: ClassVar[str] = "VELTRIX OSINT"
    module: ClassVar[str] = "ip"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.IP})

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.IP)

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        dns = context.require_dns()
        answer = dns.query(dns.reverse_name(target.value), "PTR")
        collected = now()
        return [dns_observation("dns.ptr", record, answer.ttl, collected) for record in answer.records]

    def health_check(self, context: PluginContext) -> Health:
        servers = context.require_dns().nameservers
        if not servers:
            return Health(HealthStatus.UNAVAILABLE, "no DNS resolver configured")
        return Health(HealthStatus.OK, f"resolver(s): {', '.join(servers)}")
