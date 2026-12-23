"""What the plugins of keyed APIs share: reading their key, sending it, reading refusals.

A key is read from its secret (system keyring, configuration file or VELTRIX_SECRET_<NAME>), sent
in one request header only (never in a URL, so it cannot end up in a log or in evidence), and a
request that carries it never follows a redirect (see `HttpClient.get_json`).
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from veltrix_cli.errors import ConfigError, NetworkError
from veltrix_cli.net import HttpResponse
from veltrix_cli.plugins.base import Health, HealthStatus, PluginContext

MAX_BYTES = 3_000_000


@dataclass(frozen=True)
class KeyedApi:
    service: str  # shown in messages, e.g. VirusTotal
    secret: str  # name of the secret, e.g. virustotal_api_key
    header: str  # request header that carries the key
    signup: str  # where a key is obtained

    def key(self, context: PluginContext) -> str:
        value = context.secrets.get(self.secret, "").strip()
        if not value:
            raise ConfigError(
                "the {service} key is missing",
                hint="Get a key at {signup}, then `veltrix config secret set {secret}`.",
                service=self.service,
                signup=self.signup,
                secret=self.secret,
            )
        if any(c in value for c in "\r\n\t ") or len(value) > 200:
            raise ConfigError(
                "the {service} key is not valid",
                hint="Store it again with `veltrix config secret set {secret}`.",
                service=self.service,
                secret=self.secret,
            )
        return value

    def get(self, context: PluginContext, url: str) -> HttpResponse:
        response = context.require_http().get_json(url, max_bytes=MAX_BYTES, headers={self.header: self.key(context)})
        if response.status in (401, 403):
            raise NetworkError(f"{self.service} refused the key: check the secret {self.secret}")
        if response.status == 429:
            raise NetworkError(f"{self.service} refused: the quota of the key is reached, retry later")
        if 300 <= response.status < 400:
            raise NetworkError(f"{self.service} answered with a redirect: not followed with a key")
        return response

    def data(self, response: HttpResponse) -> dict[str, Any]:
        if response.status != 200 or not isinstance(response.data, dict):
            raise NetworkError(f"{self.service} answered HTTP {response.status}")
        return response.data

    def health(self, context: PluginContext, probe: Callable[[], object]) -> Health:
        if not context.secrets.get(self.secret, "").strip():
            return Health(
                HealthStatus.UNAVAILABLE,
                f"not configured: store the {self.service} key with `veltrix config secret set {self.secret}`",
            )
        try:
            probe()
        except (NetworkError, ConfigError) as exc:
            return Health(HealthStatus.UNAVAILABLE, exc.message)
        return Health(HealthStatus.OK, "key accepted, API reachable")
