"""Outbound network access given to plugins.

Plugins never open connections themselves: they receive a `SafeHttpClient` and a `DnsClient`.
The HTTP client only reaches HTTPS URLs on public addresses, re-checks every redirect, bounds
the time and size of each response, and spaces requests to the same host.
"""

import ipaddress
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urljoin, urlsplit

import dns.exception
import dns.name
import dns.resolver
import dns.reversename
import httpx

from veltrix_cli.errors import NetworkError

MAX_BYTES = 2_000_000
MAX_BYTES_CEILING = 20_000_000  # no plugin may ask for more, whatever its source
MAX_REDIRECTS = 3
REDIRECT_CODES = {301, 302, 303, 307, 308}

Resolve = Callable[[str], list[str]]


def system_resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise NetworkError(f"cannot resolve {host}") from exc
    return sorted({str(info[4][0]) for info in infos})


def check_public_url(url: str, resolve: Resolve) -> str:
    """Refuse anything but https://host[:443]/… whose addresses are all public. Returns the host."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise NetworkError(f"refused {url!r}: only https is allowed")
    if parts.username or parts.password:
        raise NetworkError("refused a URL carrying credentials")
    if parts.port not in (None, 443):
        raise NetworkError(f"refused port {parts.port}: only 443 is allowed")
    host = parts.hostname
    if not host:
        raise NetworkError(f"refused {url!r}: no host")
    try:
        addresses = [host] if ipaddress.ip_address(host) else []
    except ValueError:
        addresses = resolve(host)
    if not addresses:
        raise NetworkError(f"cannot resolve {host}")
    for address in addresses:
        if not ipaddress.ip_address(address).is_global:
            raise NetworkError(f"refused {host}: it resolves to a non-public address")
    return host


@dataclass
class HttpResponse:
    url: str
    status: int
    data: Any
    body: bytes = b""  # raw bytes received, kept as evidence
    media_type: str | None = None


class HttpClient(Protocol):
    """What plugins may call on the HTTP client (the safe client, or a recording wrapper)."""

    def get_json(self, url: str, *, max_bytes: int | None = None, timeout: float | None = None) -> HttpResponse: ...


class Resolver(Protocol):
    """What plugins may call on the DNS client."""

    @property
    def nameservers(self) -> tuple[str, ...]: ...

    def query(self, name: str, rdtype: str) -> "DnsAnswer": ...

    def reverse_name(self, address: str) -> str: ...


class SafeHttpClient:
    def __init__(
        self,
        *,
        timeout: float,
        user_agent: str,
        min_interval: float = 1.0,
        max_bytes: int = MAX_BYTES,
        resolve: Resolve = system_resolve,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._client = httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            headers={"User-Agent": user_agent, "Accept": "application/rdap+json, application/json"},
            transport=transport,
            trust_env=False,
        )
        self._min_interval = min_interval
        self._max_bytes = max_bytes
        self._resolve = resolve
        self._sleep = sleep
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()

    def close(self) -> None:
        self._client.close()

    def _pace(self, host: str) -> None:
        with self._lock:
            wait = self._last.get(host, -1e9) + self._min_interval - time.monotonic()
            if wait > 0:
                self._sleep(wait)
            self._last[host] = time.monotonic()

    def get_json(self, url: str, *, max_bytes: int | None = None, timeout: float | None = None) -> HttpResponse:
        """GET a JSON document. 4xx/5xx come back with `data=None`; policy and transport errors raise.

        A plugin may ask for a larger response or a longer wait for a slow source, within bounds.
        """
        limit = min(max_bytes or self._max_bytes, MAX_BYTES_CEILING)
        wait = min(timeout, 120.0) if timeout else None
        for _ in range(MAX_REDIRECTS + 1):
            host = check_public_url(url, self._resolve)
            self._pace(host)
            try:
                with self._client.stream("GET", url, timeout=wait or self._client.timeout) as response:
                    if response.status_code in REDIRECT_CODES:
                        location = response.headers.get("location")
                        if not location:
                            raise NetworkError(f"redirect without a location from {host}")
                        url = urljoin(url, location)
                        continue
                    body = self._read(response, limit)
            except httpx.TimeoutException as exc:
                raise NetworkError(f"{host} did not answer in time") from exc
            except httpx.HTTPError as exc:
                raise NetworkError(f"request to {host} failed ({exc.__class__.__name__})") from exc
            media_type = response.headers.get("content-type", "").split(";")[0].strip()[:100] or None
            if response.status_code != 200:
                return HttpResponse(url, response.status_code, None, body, media_type)
            try:
                return HttpResponse(url, 200, httpx.Response(200, content=body).json(), body, media_type)
            except ValueError as exc:
                raise NetworkError(f"{host} returned invalid JSON") from exc
        raise NetworkError(f"too many redirects (more than {MAX_REDIRECTS})")

    @staticmethod
    def _read(response: httpx.Response, limit: int) -> bytes:
        chunks: list[bytes] = []
        size = 0
        for chunk in response.iter_bytes():
            size += len(chunk)
            if size > limit:
                raise NetworkError(f"response larger than {limit} bytes refused")
            chunks.append(chunk)
        return b"".join(chunks)


@dataclass(frozen=True)
class DnsAnswer:
    records: tuple[str, ...]
    ttl: int | None
    exists: bool = True  # False when the name does not exist (NXDOMAIN)


class DnsClient:
    """DNS lookups through the system resolver configuration."""

    def __init__(self, *, timeout: float, resolver: dns.resolver.Resolver | None = None) -> None:
        self._resolver = resolver or dns.resolver.Resolver()
        self._resolver.lifetime = timeout

    @property
    def nameservers(self) -> tuple[str, ...]:
        return tuple(str(ns) for ns in self._resolver.nameservers)

    def query(self, name: str, rdtype: str) -> DnsAnswer:
        try:
            answer = self._resolver.resolve(name, rdtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return DnsAnswer((), None, exists=False)
        except dns.resolver.NoNameservers as exc:
            raise NetworkError(f"no DNS server could answer for {name} {rdtype}") from exc
        except dns.exception.Timeout as exc:
            raise NetworkError(f"DNS timeout for {name} {rdtype}") from exc
        except dns.exception.DNSException as exc:
            raise NetworkError(f"DNS error for {name} {rdtype} ({exc.__class__.__name__})") from exc
        if answer.rrset is None:
            return DnsAnswer((), None)
        return DnsAnswer(tuple(sorted(r.to_text() for r in answer.rrset)), answer.rrset.ttl)

    def reverse_name(self, address: str) -> str:
        return dns.reversename.from_address(address).to_text()
