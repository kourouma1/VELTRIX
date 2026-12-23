"""Building the context given to plugins: guarded network clients, private cache, own secrets."""

from pathlib import Path

from veltrix_cli.config.store import EffectiveSettings
from veltrix_cli.net import DnsClient, SafeHttpClient, SafeTlsClient
from veltrix_cli.paths import data_dir, ensure_private_dir
from veltrix_cli.plugins.base import PluginContext
from veltrix_cli.plugins.registry import PluginInfo
from veltrix_cli.services.collection import ContextFactory, cache_dir


class Runtime:
    """Network clients shared by the plugins of one command, closed at the end."""

    def __init__(self, settings: EffectiveSettings) -> None:
        network = settings.profile.network
        self.settings = settings
        self.http = SafeHttpClient(
            timeout=network.timeout_seconds, user_agent=network.user_agent, retries=network.retries
        )
        self.dns = DnsClient(timeout=network.timeout_seconds)
        self.tls = SafeTlsClient(timeout=network.timeout_seconds)

    def context_factory(self) -> ContextFactory:
        def build(info: PluginInfo) -> PluginContext:
            secrets = {name: value for name in info.required_configuration if (value := self.settings.secret(name))}
            if info.method == "local":  # files are analysed offline: no network client, no secret
                return PluginContext(
                    config={},
                    secrets={},
                    timeout_seconds=self.settings.profile.network.timeout_seconds,
                    user_agent=self.settings.profile.network.user_agent,
                    http=None,
                    dns=None,
                    tls=None,
                    cache_dir=None,
                )
            return PluginContext(
                config={},
                secrets=secrets,
                timeout_seconds=self.settings.profile.network.timeout_seconds,
                user_agent=self.settings.profile.network.user_agent,
                http=self.http,
                dns=self.dns,
                tls=self.tls if info.method == "direct" else None,  # scope checks come on top, per run
                cache_dir=self._private_cache(info.name),
            )

        return build

    @staticmethod
    def _private_cache(plugin: str) -> Path:
        ensure_private_dir(data_dir() / "cache")
        return ensure_private_dir(cache_dir(data_dir(), plugin))

    def close(self) -> None:
        self.http.close()
