"""Network guards that enforce the collection method of each plugin, on every call.

A plugin declares its method; the scope of the investigation authorizes methods. The guards make
the declaration binding, whatever the plugin's code does:

- a passive plugin may query third-party sources only: any request to a host of the scope is
  refused, and it gets no page fetching and no TLS client;
- a direct plugin may also fetch pages from, and open TLS handshakes with, hosts of the scope,
  and only those. It runs only when the scope authorizes direct contact;
- any plugin may read a public page of a third-party source (a profile page), never one of a
  host of the scope.

Redirects are checked hop by hop by the HTTP client with the same rule.
"""

import dataclasses
import threading
import time
from collections.abc import Callable, Mapping
from datetime import timedelta
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

from veltrix_cli.domain.scope import Scope
from veltrix_cli.errors import NetworkError
from veltrix_cli.net import AllowHost, HttpClient, HttpResponse, Resolver, TlsInfo, TlsProber
from veltrix_cli.plugins.base import PluginContext


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


class ScopedHttp:
    """HTTP client of one plugin: third-party sources for JSON, in-scope hosts for pages (direct only)."""

    def __init__(self, inner: HttpClient, scope: Scope, *, direct: bool) -> None:
        self._inner = inner
        self._scope = scope
        self._direct = direct

    def _third_party(self, host: str) -> bool:
        return not self._scope.allows_host(host)

    def _in_scope(self, host: str) -> bool:
        return self._scope.allows_host(host)

    def get_json(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        timeout: float | None = None,
        allow_host: AllowHost | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponse:  # the plugin cannot widen the rule: its own allow_host is ignored
        host = _host(url)
        if not self._third_party(host):
            raise NetworkError(f"refused {host}: it is a target, and sources are queried through third parties")
        return self._inner.get_json(
            url, max_bytes=max_bytes, timeout=timeout, allow_host=self._third_party, headers=headers
        )

    def get_feed(
        self,
        url: str,
        *,
        cache_dir: Path | None,
        max_age: timedelta,
        max_bytes: int | None = None,
        timeout: float | None = None,
        allow_host: AllowHost | None = None,
    ) -> HttpResponse:  # a public list is a third-party source: same rule as get_json
        host = _host(url)
        if not self._third_party(host):
            raise NetworkError(f"refused {host}: it is a target, and sources are queried through third parties")
        return self._inner.get_feed(
            url,
            cache_dir=cache_dir,
            max_age=max_age,
            max_bytes=max_bytes,
            timeout=timeout,
            allow_host=self._third_party,
        )

    def post(
        self,
        url: str,
        body: bytes,
        *,
        content_type: str,
        accept: str,
        max_bytes: int = 100_000,
        headers: Mapping[str, str] | None = None,
        allow_host: AllowHost | None = None,
    ) -> HttpResponse:  # an API query is a third-party source: same rule as get_json
        host = _host(url)
        if not self._third_party(host):
            raise NetworkError(f"refused {host}: it is a target, and sources are queried through third parties")
        return self._inner.post(
            url,
            body,
            content_type=content_type,
            accept=accept,
            max_bytes=max_bytes,
            headers=headers,
            allow_host=self._third_party,
        )

    def get_page(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        timeout: float | None = None,
        allow_host: AllowHost | None = None,
    ) -> HttpResponse:  # the plugin cannot widen the rule: its own allow_host is ignored
        if not self._direct:
            raise NetworkError("refused: only a direct plugin, in a scope that authorizes it, may fetch pages")
        host = _host(url)
        if not self._in_scope(host):
            raise NetworkError(f"refused {host}: it is not a target of the scope")
        return self._inner.get_page(url, max_bytes=max_bytes, timeout=timeout, allow_host=self._in_scope)

    def get_source_page(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        timeout: float | None = None,
        allow_host: AllowHost | None = None,
        follow_redirects: bool = True,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponse:  # a page of a source is a third-party source: same rule as get_json
        host = _host(url)
        if not self._third_party(host):
            raise NetworkError(f"refused {host}: it is a target, and sources are queried through third parties")
        return self._inner.get_source_page(
            url,
            max_bytes=max_bytes,
            timeout=timeout,
            allow_host=self._third_party,
            follow_redirects=follow_redirects,
            headers=headers,
        )


class ScopedTls:
    """TLS client of a direct plugin: handshakes with in-scope hosts only."""

    def __init__(self, inner: TlsProber, scope: Scope) -> None:
        self._inner = inner
        self._scope = scope

    def probe(self, host: str) -> TlsInfo:
        if not self._scope.allows_host(host):
            raise NetworkError(f"refused {host}: it is not a target of the scope")
        return self._inner.probe(host)


def guarded(context: PluginContext, scope: Scope, method: str) -> PluginContext:
    """The context of one plugin, with network clients bound to its method and the scope."""
    direct = method == "direct" and scope.allows_method("direct")
    return dataclasses.replace(
        context,
        http=ScopedHttp(context.http, scope, direct=direct) if context.http else None,
        tls=ScopedTls(context.tls, scope) if direct and context.tls else None,
    )


MAX_BUDGET = 1800.0  # seconds: no plugin may ask for more


class Budget:
    """The time a plugin may spend, and a stop asked by the analyst (Ctrl+C).

    Python cannot stop a running plugin from outside. Every network call goes through this
    check first: once the budget is used up or a stop is asked, the next call fails at once, so
    the plugin ends quickly with what it has. A plugin that loops without any network call is
    not stopped by it.
    """

    def __init__(
        self, seconds: float, stop: threading.Event | None = None, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.seconds = max(1.0, min(seconds, MAX_BUDGET))
        self._stop = stop or threading.Event()
        self._clock = clock
        self._started = clock()

    def check(self) -> None:
        if self._stop.is_set():
            raise NetworkError("collection interrupted")
        if self._clock() - self._started >= self.seconds:
            raise NetworkError(f"time budget of {self.seconds:.0f} s used up")


class _Bounded:
    """Any client, with the budget checked before each call."""

    def __init__(self, inner: object, budget: Budget) -> None:
        self._inner = inner
        self._budget = budget

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._inner, name)
        if not callable(value):
            return value

        def call(*args: Any, **kwargs: Any) -> Any:
            self._budget.check()
            return value(*args, **kwargs)

        return call


def bounded(context: PluginContext, budget: Budget) -> PluginContext:
    """The same context, whose network clients refuse to work past the plugin's budget."""
    return dataclasses.replace(
        context,
        http=cast(HttpClient, _Bounded(context.http, budget)) if context.http else None,
        dns=cast(Resolver, _Bounded(context.dns, budget)) if context.dns else None,
        tls=cast(TlsProber, _Bounded(context.tls, budget)) if context.tls else None,
    )
