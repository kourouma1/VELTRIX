"""Malware distribution URLs reported to abuse.ch URLhaus, for a host or one URL.

The host or URL is sent to abuse.ch, with the analyst's key. A URL in URLhaus was reported as
serving malware; the site is often compromised or shared, so its owner may not be responsible.
"""

from datetime import datetime
from typing import Any, ClassVar
from urllib.parse import urlencode

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import NetworkError
from veltrix_cli.plugins.base import Health, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin import _abusech
from veltrix_cli.plugins.builtin._common import MEDIUM, concrete, now
from veltrix_cli.sanitize import clean_text

HOST_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/host/"
URL_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"
FORM = "application/x-www-form-urlencoded"
MAX_URLS = 100
MAX_PAYLOADS = 20
URL_REASON = (
    "Reported to URLhaus as serving malware. Malware is often put on compromised sites or shared hosting: "
    "this does not mean the owner of the host is behind it. The status is the one URLhaus last checked."
)
ABSENT_REASON = "URLhaus holds no report for it. URLhaus only knows what was reported: absence proves nothing."
BLOCKLIST_REASON = "Listing status that URLhaus reports from another blocklist, at the time of the query."
PAYLOAD_REASON = (
    "File URLhaus downloaded from this URL, identified by its SHA-256; the malware name is the one given "
    "by the signature that matched it, which can be wrong."
)


def query_host(context: PluginContext, host: str) -> dict[str, Any]:
    return _abusech.post(context, HOST_ENDPOINT, urlencode({"host": host}).encode(), FORM)


def _text(entry: dict[str, Any], key: str, limit: int = 200) -> str | None:
    value = entry.get(key)
    return clean_text(str(value), limit=limit) if value not in (None, "") else None


def _tags(entry: dict[str, Any]) -> list[str]:
    tags = entry.get("tags")
    return [clean_text(str(t), limit=60) for t in tags[:20]] if isinstance(tags, list) else []


class UrlhausPlugin(Plugin):
    name: ClassVar[str] = "urlhaus"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Malware URLs reported to abuse.ch URLhaus (free key `abusech_auth_key`; the host or URL is sent to abuse.ch)."
    )
    author: ClassVar[str] = "VELTRIX OSINT"
    module: ClassVar[str] = "threat"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.IP, TargetType.DOMAIN, TargetType.URL})
    required_configuration: ClassVar[tuple[str, ...]] = (_abusech.KEY,)

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.IP, TargetType.DOMAIN, TargetType.URL)
        _abusech.key(context)

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        if target.type is TargetType.URL:
            data = _abusech.post(context, URL_ENDPOINT, urlencode({"url": target.value}).encode(), FORM)
            endpoint = URL_ENDPOINT
        else:
            data = query_host(context, target.value)
            endpoint = HOST_ENDPOINT
        collected = now()
        status = data.get("query_status")
        if status == "no_results":
            return [
                Observation(
                    "urlhaus.not_listed",
                    "no report",
                    "abuse.ch",
                    endpoint,
                    collected,
                    confidence=MEDIUM,
                    confidence_reason=ABSENT_REASON,
                )
            ]
        if status != "ok":
            raise NetworkError(f"URLhaus did not accept the query ({clean_text(str(status), limit=60)})")
        entries = [data] if target.type is TargetType.URL else data.get("urls")
        observations = [
            self._url(entry, endpoint, collected)
            for entry in (entries if isinstance(entries, list) else [])[:MAX_URLS]
            if isinstance(entry, dict) and _text(entry, "url", 2048)
        ]
        observations += self._blocklists(data, endpoint, collected)
        if target.type is TargetType.URL:
            observations += self._payloads(data, endpoint, collected)
        return observations

    @staticmethod
    def _url(entry: dict[str, Any], endpoint: str, collected: datetime) -> Observation:
        return Observation(
            type="urlhaus.malware_url",
            value=_text(entry, "url", 2048) or "",
            source="abuse.ch",
            source_url=endpoint,
            collected_at=collected,
            confidence=MEDIUM,
            confidence_reason=URL_REASON,
            extra={
                "status": _text(entry, "url_status"),
                "threat": _text(entry, "threat"),
                "date_added": _text(entry, "date_added"),
                "last_online": _text(entry, "last_online"),
                "tags": _tags(entry),
                "reference": _text(entry, "urlhaus_reference", 300),
                "evidence_locator": endpoint,
            },
        )

    @staticmethod
    def _blocklists(data: dict[str, Any], endpoint: str, collected: datetime) -> list[Observation]:
        lists = data.get("blacklists")
        if not isinstance(lists, dict):
            return []
        return [
            Observation(
                "urlhaus.blocklist",
                f"{clean_text(str(name), limit=40)}: {clean_text(str(state), limit=60)}",
                "abuse.ch",
                endpoint,
                collected,
                confidence=MEDIUM,
                confidence_reason=BLOCKLIST_REASON,
            )
            for name, state in sorted(lists.items())
            if str(state) not in ("not listed", "")
        ]

    @staticmethod
    def _payloads(data: dict[str, Any], endpoint: str, collected: datetime) -> list[Observation]:
        payloads = data.get("payloads")
        found = []
        for entry in payloads[:MAX_PAYLOADS] if isinstance(payloads, list) else []:
            digest = str(entry.get("response_sha256", "")).lower() if isinstance(entry, dict) else ""
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                continue
            found.append(
                Observation(
                    "urlhaus.payload",
                    digest,
                    "abuse.ch",
                    endpoint,
                    collected,
                    confidence=MEDIUM,
                    confidence_reason=PAYLOAD_REASON,
                    extra={
                        "file_type": _text(entry, "file_type"),
                        "signature": _text(entry, "signature"),
                        "first_seen": _text(entry, "firstseen"),
                    },
                )
            )
        return found

    def health_check(self, context: PluginContext) -> Health:
        return _abusech.health(context, lambda: query_host(context, "example.com"))
