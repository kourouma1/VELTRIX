"""Outbound network access given to plugins.

Plugins never open connections themselves: they receive a `SafeHttpClient`, a `DnsClient` and,
for plugins allowed to contact a target directly, a `SafeTlsClient`.
The HTTP client only reaches HTTPS URLs on public addresses, re-checks every redirect, bounds
the time and size of each response, and spaces requests to the same host. The TLS client only
opens a handshake on port 443 of a public address, reads the certificate and closes.
Public lists (threat feeds) are fetched through `get_feed`, which keeps a private copy for a
while: sources such as Spamhaus ask not to be downloaded more than once an hour.
"""

import hashlib
import ipaddress
import json
import os
import socket
import ssl
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path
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
MAX_HEADERS = 100
JSON_ACCEPT = "application/rdap+json, application/json"
PAGE_ACCEPT = "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"
FEED_ACCEPT = "text/plain, application/json;q=0.9, */*;q=0.5"
MAX_FEED_AGE = timedelta(hours=24)  # no plugin may reuse a copy older than this
# Headers a caller may not set on a POST: the client decides them.
RESERVED_HEADERS = frozenset({"host", "content-type", "content-length", "accept", "user-agent", "cookie", "connection"})
# The only headers a caller may add to a page of a source: they change the language or the kind of
# answer, never who asks. Values come from site rules (untrusted data) and are checked.
PAGE_HEADERS = frozenset({"accept-language", "x-requested-with", "referer", "sec-fetch-mode"})
REDIRECT_CODES = {301, 302, 303, 307, 308}
RETRY_STATUSES = frozenset({429, 502, 503, 504})  # transient: asked again, a bounded number of times
RETRY_BACKOFF = 1.0  # seconds before the first new attempt; doubled each time
MAX_RETRY_WAIT = 20.0  # a source asking to wait longer gets its answer kept as it is
# Sources whose free quota is lower than one request a second: their requests are spaced further.
HOST_INTERVALS: dict[str, float] = {"www.virustotal.com": 15.0}  # 4 requests a minute on a free key

Resolve = Callable[[str], list[str]]
AllowHost = Callable[[str], bool]  # whether a caller may reach a host (checked on every hop)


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
    headers: tuple[tuple[str, str], ...] = ()  # response headers, in order, names in lower case
    fetched_at: datetime | None = None  # when the source sent it (feeds: possibly an earlier run)
    cached: bool = False  # True when a feed comes from the private copy of an earlier download


class HttpClient(Protocol):
    """What plugins may call on the HTTP client (the safe client, or a recording wrapper)."""

    def get_json(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        timeout: float | None = None,
        allow_host: AllowHost | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponse: ...

    def get_page(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        timeout: float | None = None,
        allow_host: AllowHost | None = None,
    ) -> HttpResponse: ...

    def get_source_page(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        timeout: float | None = None,
        allow_host: AllowHost | None = None,
        follow_redirects: bool = True,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponse: ...

    def get_feed(
        self,
        url: str,
        *,
        cache_dir: Path | None,
        max_age: timedelta,
        max_bytes: int | None = None,
        timeout: float | None = None,
        allow_host: AllowHost | None = None,
    ) -> HttpResponse: ...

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
    ) -> HttpResponse: ...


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
        retries: int = 2,
    ) -> None:
        self._retries = max(0, min(retries, 5))
        self._client = httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            headers={"User-Agent": user_agent},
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
        _reserve(self._lock, self._last, host, max(self._min_interval, HOST_INTERVALS.get(host, 0.0)), self._sleep)

    def get_json(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        timeout: float | None = None,
        allow_host: AllowHost | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponse:
        """GET a JSON document. 4xx/5xx come back with `data=None`; policy and transport errors raise.

        Extra `headers` (an API key) are checked like those of `post`, never kept or logged, and a
        request carrying them never follows a redirect: the 3xx comes back as it is, so the key only
        ever goes to the host that was asked.

        A plugin may ask for a larger response or a longer wait for a slow source, within bounds.
        `allow_host` is checked on every URL: the first one is refused, a redirect to a host it
        refuses is not followed and comes back as the 3xx response itself.
        """
        response = self._fetch(url, JSON_ACCEPT, max_bytes, timeout, allow_host, _checked(headers))
        if response.status != 200:
            return response
        try:
            data = httpx.Response(200, content=response.body).json()
        except ValueError as exc:
            raise NetworkError(f"{urlsplit(response.url).hostname} returned invalid JSON") from exc
        return HttpResponse(response.url, 200, data, response.body, response.media_type, response.headers)

    def get_page(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        timeout: float | None = None,
        allow_host: AllowHost | None = None,
    ) -> HttpResponse:
        """GET a web page as a visitor would: status, headers and raw body, whatever the status.

        Nothing is parsed or executed here: `data` stays None and the body is untrusted bytes.
        """
        return self._fetch(url, PAGE_ACCEPT, max_bytes, timeout, allow_host)

    def get_source_page(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        timeout: float | None = None,
        allow_host: AllowHost | None = None,
        follow_redirects: bool = True,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponse:
        """GET a public page of a third-party source (a profile page), as a visitor would.

        Unlike `get_page`, a body larger than `max_bytes` is cut there instead of refused: only its
        beginning is needed to recognize the page. Without `follow_redirects`, a 3xx comes back as
        it is. Only the harmless `PAGE_HEADERS` may be added. Nothing is parsed or executed here.
        """
        return self._fetch(
            url,
            PAGE_ACCEPT,
            max_bytes,
            timeout,
            allow_host,
            _page_headers(headers),
            credential=False,
            follow=follow_redirects,
            partial=True,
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
    ) -> HttpResponse:
        """GET a public list (a threat feed), reusing the private copy of an earlier download.

        A copy younger than `max_age` (at most a day) is returned with `cached=True` and the time it
        was downloaded; its hash is checked first, and a modified or unreadable copy is downloaded
        again. Only a 200 answer is kept. Nothing is parsed here: `data` stays None.
        """
        age = min(max_age, MAX_FEED_AGE)
        if cache_dir is not None and (copy := _cached_feed(cache_dir, url, age)) is not None:
            return copy
        response = self._fetch(url, FEED_ACCEPT, max_bytes, timeout, allow_host)
        fetched = HttpResponse(
            response.url,
            response.status,
            None,
            response.body,
            response.media_type,
            response.headers,
            fetched_at=datetime.now(UTC),
        )
        if cache_dir is not None and fetched.status == 200:
            _keep_feed(cache_dir, url, fetched)
        return fetched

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
    ) -> HttpResponse:
        """POST a small body to a public HTTPS service (a timestamp authority, an API).

        No redirect is followed: a service that answers a POST with a redirect is refused. Extra
        `headers` (an API key, for example) are sent as given and never kept or logged; they
        cannot replace the headers the client sets itself.
        """
        host = check_public_url(url, self._resolve)
        if allow_host is not None and not allow_host(host):
            raise NetworkError(f"refused {host}: outside what this plugin may reach")
        extra = _checked(headers)
        self._pace(host)
        try:
            with self._client.stream(
                "POST", url, content=body, headers={**extra, "Content-Type": content_type, "Accept": accept}
            ) as response:
                if response.status_code in REDIRECT_CODES:
                    raise NetworkError(f"{host} answered with a redirect: not followed for a POST")
                data = self._read(response, min(max_bytes, MAX_BYTES_CEILING))
        except httpx.TimeoutException as exc:
            raise NetworkError(f"{host} did not answer in time") from exc
        except httpx.HTTPError as exc:
            raise NetworkError(f"request to {host} failed ({exc.__class__.__name__})") from exc
        media_type = response.headers.get("content-type", "").split(";")[0].strip()[:100] or None
        return HttpResponse(url, response.status_code, None, data, media_type, _headers(response))

    def _fetch(
        self,
        url: str,
        accept: str,
        max_bytes: int | None,
        timeout: float | None,
        allow_host: AllowHost | None,
        extra: Mapping[str, str] | None = None,
        *,
        credential: bool = True,
        follow: bool = True,
        partial: bool = False,
    ) -> HttpResponse:
        """One GET, redirects checked hop by hop. `extra` headers are a credential unless told
        otherwise, and a credential never follows a redirect."""
        limit = min(max_bytes or self._max_bytes, MAX_BYTES_CEILING)
        wait = min(timeout, 120.0) if timeout else None
        headers = {**(extra or {}), "Accept": accept}
        for _ in range(MAX_REDIRECTS + 1):
            host = check_public_url(url, self._resolve)
            if allow_host is not None and not allow_host(host):
                raise NetworkError(f"refused {host}: outside what this plugin may reach")
            response, body = self._send(url, host, headers, wait, limit, partial)
            status = response.status_code
            if status in REDIRECT_CODES and ((extra and credential) or not follow):
                return HttpResponse(url, status, None, b"", None, _headers(response))
            if status in REDIRECT_CODES:
                location = response.headers.get("location")
                if not location:
                    raise NetworkError(f"redirect without a location from {host}")
                following = urljoin(url, location)
                if allow_host is not None and not allow_host(urlsplit(following).hostname or ""):
                    return HttpResponse(url, status, None, b"", None, _headers(response))
                url = following
                continue
            media_type = response.headers.get("content-type", "").split(";")[0].strip()[:100] or None
            return HttpResponse(url, status, None, body, media_type, _headers(response))
        raise NetworkError(f"too many redirects (more than {MAX_REDIRECTS})")

    def _send(
        self, url: str, host: str, headers: Mapping[str, str], wait: float | None, limit: int, partial: bool
    ) -> tuple[httpx.Response, bytes]:
        """One request, asked again on a transient failure: a dropped connection, or 429, 502, 503
        and 504 answers. The wait doubles each time (1 s, 2 s…) or follows `Retry-After`; an answer
        asking to wait longer than MAX_RETRY_WAIT is returned as it is. The body of a redirect is
        not read."""
        for attempt in range(self._retries + 1):
            self._pace(host)
            try:
                with self._client.stream(
                    "GET", url, headers=dict(headers), timeout=wait or self._client.timeout
                ) as answer:
                    delay = _retry_delay(answer, attempt, self._retries)
                    if delay is None:
                        redirect = answer.status_code in REDIRECT_CODES
                        return answer, b"" if redirect else self._read(answer, limit, partial=partial)
            except httpx.TimeoutException as exc:
                raise NetworkError(f"{host} did not answer in time") from exc
            except (httpx.ConnectError, httpx.RemoteProtocolError, httpx.ReadError) as exc:
                if attempt >= self._retries:
                    raise NetworkError(f"request to {host} failed ({exc.__class__.__name__})") from exc
                delay = RETRY_BACKOFF * 2**attempt
            except httpx.HTTPError as exc:
                raise NetworkError(f"request to {host} failed ({exc.__class__.__name__})") from exc
            self._sleep(delay)
        raise NetworkError(f"request to {host} failed")  # not reached: the last attempt returns or raises

    @staticmethod
    def _read(response: httpx.Response, limit: int, *, partial: bool = False) -> bytes:
        chunks: list[bytes] = []
        size = 0
        for chunk in response.iter_bytes():
            if size + len(chunk) > limit:
                if partial:
                    chunks.append(chunk[: limit - size])
                    break
                raise NetworkError(f"response larger than {limit} bytes refused")
            size += len(chunk)
            chunks.append(chunk)
        return b"".join(chunks)


def _feed_paths(cache_dir: Path, url: str) -> tuple[Path, Path]:
    name = hashlib.sha256(url.encode()).hexdigest()  # never a name taken from the URL itself
    return cache_dir / f"{name}.feed", cache_dir / f"{name}.json"


def _cached_feed(cache_dir: Path, url: str, max_age: timedelta) -> HttpResponse | None:
    body_path, meta_path = _feed_paths(cache_dir, url)
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        body = body_path.read_bytes()
        fetched = datetime.fromisoformat(meta["fetched_at"])
        if meta["url"] != url or hashlib.sha256(body).hexdigest() != meta["sha256"] or fetched.tzinfo is None:
            return None
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not timedelta(0) <= datetime.now(UTC) - fetched < max_age:
        return None
    media_type = meta.get("media_type")
    final = meta.get("final_url")
    return HttpResponse(
        final if isinstance(final, str) else url,
        200,
        None,
        body,
        media_type if isinstance(media_type, str) else None,
        fetched_at=fetched,
        cached=True,
    )


def _keep_feed(cache_dir: Path, url: str, response: HttpResponse) -> None:
    """Write the copy and its description, readable by the owner only. A failure only costs a download."""
    body_path, meta_path = _feed_paths(cache_dir, url)
    meta = {
        "url": url,
        "final_url": response.url,
        "media_type": response.media_type,
        "sha256": hashlib.sha256(response.body).hexdigest(),
        "fetched_at": (response.fetched_at or datetime.now(UTC)).isoformat(),
    }
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        cache_dir.chmod(0o700)
        _write_private(body_path, response.body)
        _write_private(meta_path, json.dumps(meta).encode())
    except OSError:
        return


def _write_private(path: Path, content: bytes) -> None:
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
        Path(temporary).chmod(0o600)
        Path(temporary).replace(path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def _retry_delay(response: httpx.Response, attempt: int, retries: int) -> float | None:
    """Seconds to wait before asking again, or None to keep this answer."""
    if response.status_code not in RETRY_STATUSES or attempt >= retries:
        return None
    header = response.headers.get("retry-after", "").strip()
    if not header:
        return RETRY_BACKOFF * float(2**attempt)
    if header.isdigit():
        delay = float(header)
    else:
        try:
            moment = parsedate_to_datetime(header)
        except (TypeError, ValueError):
            return RETRY_BACKOFF * float(2**attempt)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        delay = max(0.0, (moment - datetime.now(UTC)).total_seconds())
    return delay if delay <= MAX_RETRY_WAIT else None


def _reserve(
    lock: threading.Lock, last: dict[str, float], host: str, interval: float, sleep: Callable[[float], None]
) -> None:
    """Take the next free slot for a host, then wait for it outside the lock: a slow host never
    holds back the requests to other hosts made in parallel."""
    with lock:
        start = max(time.monotonic(), last.get(host, -1e9) + interval)
        last[host] = start
    wait = start - time.monotonic()
    if wait > 0:
        sleep(wait)


def _page_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """Extra headers of a source page: only the harmless ones, short, on one line."""
    extra = dict(headers or {})
    if any(name.lower() not in PAGE_HEADERS for name in extra):
        raise NetworkError("refused: only Accept-Language, X-Requested-With, Referer and Sec-Fetch-Mode may be set")
    if any(len(value) > 300 or "\r" in value or "\n" in value for value in extra.values()):
        raise NetworkError("refused: a header value must be one short line")
    return extra


def _checked(headers: Mapping[str, str] | None) -> dict[str, str]:
    """Extra request headers of a caller: never one the client sets itself, never a line break."""
    extra = dict(headers or {})
    if any(name.lower() in RESERVED_HEADERS for name in extra):
        raise NetworkError("refused: a reserved header cannot be set by the caller")
    if any("\r" in value or "\n" in value for value in extra.values()):
        raise NetworkError("refused: a header value cannot hold a line break")
    return extra


def _headers(response: httpx.Response) -> tuple[tuple[str, str], ...]:
    return tuple((name.lower(), value) for name, value in response.headers.multi_items())[:MAX_HEADERS]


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


@dataclass(frozen=True)
class TlsInfo:
    """What a TLS handshake showed. `certificate` is the server's DER certificate, untrusted bytes."""

    host: str
    address: str
    protocol: str | None
    cipher: str | None
    trusted: bool  # the chain and the name were accepted by this system's certificate store
    verify_error: str | None
    certificate: bytes


class TlsProber(Protocol):
    """What plugins may call on the TLS client (the safe client, or a recording wrapper)."""

    def probe(self, host: str) -> TlsInfo: ...


class SafeTlsClient:
    """Opens one TLS handshake on port 443 of a public address, reads the certificate and closes.

    Nothing is sent after the handshake. The address is checked once and the connection goes to
    that very address, so a second DNS answer cannot redirect it to a private one.
    """

    def __init__(
        self,
        *,
        timeout: float,
        min_interval: float = 1.0,
        resolve: Resolve = system_resolve,
        connect: Callable[[tuple[str, int], float], socket.socket] = socket.create_connection,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._timeout = timeout
        self._min_interval = min_interval
        self._resolve = resolve
        self._connect = connect
        self._sleep = sleep
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()

    def _pace(self, host: str) -> None:
        _reserve(self._lock, self._last, host, self._min_interval, self._sleep)

    def _public_address(self, host: str) -> str:
        """Resolve once, refuse unless every address is public, and return the one to connect to."""
        try:
            addresses = [ipaddress.ip_address(host).compressed]
        except ValueError:
            addresses = self._resolve(host)
        if not addresses:
            raise NetworkError(f"cannot resolve {host}")
        for address in addresses:
            if not ipaddress.ip_address(address).is_global:
                raise NetworkError(f"refused {host}: it resolves to a non-public address")
        return addresses[0]

    def probe(self, host: str) -> TlsInfo:
        address = self._public_address(host)
        self._pace(host)
        verified = ssl.create_default_context()
        verified.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            return self._handshake(host, address, verified, trusted=True, error=None)
        except ssl.SSLCertVerificationError as exc:
            reason = str(exc.verify_message or exc.reason or "certificate rejected")[:200]
        # The certificate was rejected: look at it anyway, without trusting it, to say why.
        unverified = ssl.create_default_context()
        unverified.check_hostname = False
        # Read-only inspection: the handshake ends, nothing is sent over this connection.
        unverified.verify_mode = ssl.CERT_NONE  # nosec B501
        return self._handshake(host, address, unverified, trusted=False, error=reason)

    def _handshake(
        self, host: str, address: str, context: ssl.SSLContext, *, trusted: bool, error: str | None
    ) -> TlsInfo:
        try:
            with self._connect((address, 443), self._timeout) as raw:
                raw.settimeout(self._timeout)
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    certificate = tls.getpeercert(binary_form=True) or b""
                    cipher = tls.cipher()
                    return TlsInfo(
                        host, address, tls.version(), cipher[0] if cipher else None, trusted, error, certificate
                    )
        except ssl.SSLCertVerificationError:
            raise
        except TimeoutError as exc:
            raise NetworkError(f"{host} did not answer the TLS handshake in time") from exc
        except ssl.SSLError as exc:
            raise NetworkError(f"TLS handshake with {host} failed ({exc.reason or exc.__class__.__name__})") from exc
        except OSError as exc:
            raise NetworkError(f"cannot connect to {host} on port 443 ({exc.__class__.__name__})") from exc
