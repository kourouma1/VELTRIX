"""What the abuse.ch plugins share: their key, how it is sent, how refusals are read.

URLhaus and ThreatFox need a free Auth-Key (https://auth.abuse.ch/). It is read from the
secret `abusech_auth_key` (system keyring, configuration file or VELTRIX_SECRET_ABUSECH_AUTH_KEY),
sent in the Auth-Key header only, and never kept in evidence or logs.
"""

import json
from collections.abc import Callable
from typing import Any

from veltrix_cli.errors import ConfigError, NetworkError
from veltrix_cli.net import HttpResponse
from veltrix_cli.plugins.base import Health, HealthStatus, PluginContext

KEY = "abusech_auth_key"
MAX_BYTES = 2_000_000
JSON = "application/json"
NOT_CONFIGURED = "not configured: store the abuse.ch key with `veltrix config secret set abusech_auth_key`"


def key(context: PluginContext) -> str:
    value = context.secrets.get(KEY, "").strip()
    if not value:
        raise ConfigError(
            "the abuse.ch key is missing",
            hint="Create a free key at https://auth.abuse.ch/, then `veltrix config secret set abusech_auth_key`.",
        )
    if any(c in value for c in "\r\n\t ") or len(value) > 200:
        raise ConfigError("the abuse.ch key is not valid", hint="Store it again with `veltrix config secret set`.")
    return value


def post(context: PluginContext, url: str, body: bytes, content_type: str) -> dict[str, Any]:
    """Send one query; return the JSON answer, or raise with what abuse.ch said."""
    response = context.require_http().post(
        url, body, content_type=content_type, accept=JSON, max_bytes=MAX_BYTES, headers={"Auth-Key": key(context)}
    )
    return answer(response)


def answer(response: HttpResponse) -> dict[str, Any]:
    try:
        data = json.loads(response.body) if response.body else None
    except ValueError:
        data = None
    status = data.get("query_status") if isinstance(data, dict) else None
    if response.status in (401, 403) or status in ("unknown_auth_key", "invalid_auth_key"):
        raise NetworkError("abuse.ch refused the key: check the secret abusech_auth_key")
    if response.status == 429:
        raise NetworkError("abuse.ch refused: too many requests, retry later")
    if response.status != 200 or not isinstance(data, dict):
        raise NetworkError(f"abuse.ch answered HTTP {response.status}")
    return data


def health(context: PluginContext, probe: Callable[[], object]) -> Health:
    """Health of one abuse.ch API: configured, key accepted, reachable (`probe` runs one query)."""
    if not context.secrets.get(KEY, "").strip():
        return Health(HealthStatus.UNAVAILABLE, NOT_CONFIGURED)
    try:
        probe()
    except (NetworkError, ConfigError) as exc:
        return Health(HealthStatus.UNAVAILABLE, exc.message)
    return Health(HealthStatus.OK, "key accepted, API reachable")
