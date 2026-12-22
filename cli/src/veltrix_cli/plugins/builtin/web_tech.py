"""Web technologies and protective headers of a site, from one ordinary page request.

This plugin contacts the target directly: it asks for the home page over HTTPS, once, as any
visitor does. It runs only when the investigation's scope authorizes direct contact, and the
CLI refuses any request to a host outside the scope (redirects included: a redirect to another
host is recorded, not followed).

What it keeps: the status, the page title, the technologies suggested by headers, cookie names
and the page source, the protective headers present or absent, and the names and attributes of
cookies. Cookie values are never kept (they can be session secrets); the stored evidence has
them replaced.
"""

import html
import re
from datetime import datetime
from typing import ClassVar
from urllib.parse import urljoin

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.net import HttpResponse
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin._common import HIGH, LOW, MEDIUM, concrete, now
from veltrix_cli.plugins.builtin.fingerprints import (
    COOKIE_RULES,
    GENERATOR,
    HEADER_RULES,
    HTML_RULES,
    SECURITY_HEADERS,
    TITLE,
    Rule,
)
from veltrix_cli.sanitize import clean_text

MAX_BYTES = 3_000_000
SCAN_BYTES = 500_000  # signatures are looked for in the first part of the page only
MAX_COOKIES = 30
SOURCE = "web"
GENERATOR_VERSION = re.compile(r"^(.{1,80}?)\s+v?(\d{1,4}(?:\.\d{1,4}){0,3})\b")

HEADER_REASON = "Declared by the server in the '{header}' header of this response; servers can hide, change or fake it."
COOKIE_REASON = "Suggested by the name of a cookie the site set ({cookie}); other software can use the same name."
HTML_REASON = "A pattern typical of this technology was found in the page source; other software can produce it."
GENERATOR_REASON = "Declared by the page itself in its generator meta tag; it can be removed or changed."
SEEN_REASON = "Observed directly in the response to one HTTPS request; another page or another day may differ."


def _detection(
    rule: Rule, signal: str, version: str | None, confidence: float, reason: str, response: HttpResponse, at: datetime
) -> Observation:
    return Observation(
        type="web.technology",
        value=rule.name,
        source=SOURCE,
        source_url=response.url,
        collected_at=at,
        method="direct",
        confidence=confidence,
        confidence_reason=reason,
        extra={"category": rule.category, "version": version, "signal": clean_text(signal, limit=200)},
    )


def _first_match(rules: tuple[Rule, ...], text: str) -> list[tuple[Rule, str | None, str]]:
    found = []
    for rule in rules:
        match = rule.pattern.search(text)
        if match:
            version = match.groupdict().get("version")
            found.append((rule, version, match.group(0)))
    return found


def _cookie(value: str) -> tuple[str, dict[str, object]]:
    """Name and attributes of a Set-Cookie header. The value is dropped here, never returned."""
    pair, *attributes = value.split(";")
    name = clean_text(pair.split("=", 1)[0], limit=100)
    flags = {a.strip().split("=", 1)[0].lower(): a.strip() for a in attributes if a.strip()}
    same_site = flags.get("samesite", "").split("=", 1)[-1] if "samesite" in flags else None
    return name, {"secure": "secure" in flags, "httponly": "httponly" in flags, "samesite": same_site}


class _Analysis:
    """Observations from one page response, built step by step."""

    def __init__(self, response: HttpResponse, at: datetime) -> None:
        self.response = response
        self.at = at
        self.out: list[Observation] = []
        self.detected: dict[str, Observation] = {}

    def seen(self, kind: str, value: str, extra: dict[str, object] | None = None) -> None:
        self.out.append(
            Observation(
                type=kind,
                value=value,
                source=SOURCE,
                source_url=self.response.url,
                collected_at=self.at,
                method="direct",
                confidence=HIGH,
                confidence_reason=SEEN_REASON,
                extra=extra or {},
            )
        )

    def detect(self, rule: Rule, signal: str, version: str | None, confidence: float, reason: str) -> None:
        # One observation per technology: the most reliable signal wins.
        current = self.detected.get(rule.name)
        if current is None or confidence > (current.confidence or 0):
            self.detected[rule.name] = _detection(rule, signal, version, confidence, reason, self.response, self.at)

    def status(self) -> None:
        response = self.response
        self.seen("web.response", f"HTTP {response.status}", {"url": response.url, "media_type": response.media_type})
        if 300 <= response.status < 400:
            location = next((v for n, v in response.headers if n == "location"), "")
            self.seen(
                "web.redirect",
                clean_text(urljoin(response.url, location), limit=500),
                {"followed": False, "why": "the redirect leads outside the investigation's scope"},
            )

    def headers(self) -> None:
        for name, value in self.response.headers:
            for rule, version, signal in _first_match(HEADER_RULES.get(name, ()), value):
                self.detect(rule, f"{name}: {signal}", version, MEDIUM, HEADER_REASON.format(header=name))

    def cookies(self) -> None:
        cookies = [_cookie(v) for n, v in self.response.headers if n == "set-cookie"][:MAX_COOKIES]
        for cookie, attributes in cookies:
            self.seen("web.cookie", cookie, attributes)
            for rule, version, _signal in _first_match(COOKIE_RULES, cookie):
                self.detect(rule, f"cookie {cookie}", version, LOW, COOKIE_REASON.format(cookie=cookie))

    def page(self) -> None:
        if "html" not in (self.response.media_type or ""):
            return
        page = self.response.body[:SCAN_BYTES].decode("utf-8", "replace")
        if title := TITLE.search(page):
            self.seen("web.title", clean_text(html.unescape(title.group(1)), limit=300))
        for pattern in GENERATOR:
            if generator := pattern.search(page):
                content = clean_text(html.unescape(generator.group(1)), limit=120)
                named = GENERATOR_VERSION.match(content)
                product, version = (named.group(1), named.group(2)) if named else (content, None)
                self.detect(
                    Rule(product, "generator", pattern), f"generator: {content}", version, MEDIUM, GENERATOR_REASON
                )
                break
        for rule, version, signal in _first_match(HTML_RULES, page):
            self.detect(rule, signal, version, LOW, HTML_REASON)

    def protection(self) -> None:
        present = dict(self.response.headers)
        for header in SECURITY_HEADERS:
            if header in present:
                self.seen("web.security_header", f"{header}: present", {"value": clean_text(present[header])})
            else:
                self.seen("web.security_header", f"{header}: absent")


def analyse(response: HttpResponse, at: datetime) -> list[Observation]:
    """Observations from one page response. Pure: no network, testable on synthetic responses."""
    analysis = _Analysis(response, at)
    analysis.status()
    analysis.headers()
    analysis.cookies()
    analysis.page()
    technologies = sorted(analysis.detected.values(), key=lambda o: o.value.lower())
    analysis.protection()
    return analysis.out[:] + technologies


class WebTechPlugin(Plugin):
    name: ClassVar[str] = "web-tech"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Web technologies, protective headers and cookie attributes, from one HTTPS request to the home page."
    )
    author: ClassVar[str] = "VELTRIX OSINT"
    module: ClassVar[str] = "technology"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.DOMAIN})
    method: ClassVar[str] = "direct"

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.DOMAIN)

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        response = context.require_http().get_page(f"https://{target.value}/", max_bytes=MAX_BYTES)
        return analyse(response, now())

    def health_check(self, context: PluginContext) -> Health:
        # Checking would mean contacting a target: nothing is sent outside an investigation.
        return Health(HealthStatus.OK, "no third-party source; contacts in-scope targets only, during collection")
