"""Mail configuration of a domain: MX, SPF and DMARC. No mail server is contacted."""

from typing import ClassVar

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin._common import MEDIUM, concrete, dns_observation, now

ABSENT_REASON = "Absence observed through one resolver at one time; it can be transient."


def _txt(record: str) -> str:
    """Join the quoted strings of a TXT record."""
    parts = [p for p in record.split('"') if p.strip()]
    return "".join(parts) if parts else record


class EmailAuthPlugin(Plugin):
    name: ClassVar[str] = "email-auth"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = "MX, SPF and DMARC of the domain of an email address or of a domain."
    author: ClassVar[str] = "VELTRIX OSINT"
    module: ClassVar[str] = "email"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.EMAIL, TargetType.DOMAIN})

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.EMAIL, TargetType.DOMAIN)

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        dns = context.require_dns()
        domain = target.value.rpartition("@")[2]
        observations: list[Observation] = []

        mx = dns.query(domain, "MX")
        collected = now()
        observations += [dns_observation("email.mx", r, mx.ttl, collected) for r in mx.records]

        txt = dns.query(domain, "TXT")
        spf = [_txt(r) for r in txt.records if _txt(r).lower().startswith("v=spf1")]
        observations += self._policy("email.spf", spf, txt.ttl)

        dmarc_answer = dns.query(f"_dmarc.{domain}", "TXT")
        dmarc = [_txt(r) for r in dmarc_answer.records if _txt(r).lower().startswith("v=dmarc1")]
        observations += self._policy("email.dmarc", dmarc, dmarc_answer.ttl)
        return observations

    @staticmethod
    def _policy(kind: str, values: list[str], ttl: int | None) -> list[Observation]:
        collected = now()
        if values:
            return [dns_observation(kind, v, ttl, collected) for v in values]
        absent = dns_observation(kind, "absent", None, collected)
        return [
            Observation(**{**absent.__dict__, "confidence": MEDIUM, "confidence_reason": ABSENT_REASON}),
        ]

    def health_check(self, context: PluginContext) -> Health:
        servers = context.require_dns().nameservers
        if not servers:
            return Health(HealthStatus.UNAVAILABLE, "no DNS resolver configured")
        return Health(HealthStatus.OK, f"resolver(s): {', '.join(servers)}")
