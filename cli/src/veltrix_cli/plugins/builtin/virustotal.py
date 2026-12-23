"""VirusTotal: what security engines and the community say about an IP, a domain or a URL.

Lookups only. Nothing is ever submitted for analysis: a URL VirusTotal never saw is reported as
unknown, it is not sent for scanning (a submission would share it with every VirusTotal user and
make the scanners visit it). The value is sent to VirusTotal (Google) with the analyst's key, in
the x-apikey header. The free public API allows 4 requests a minute and is for non-commercial
use: the requests are spaced 15 seconds apart.
"""

import base64
import json
from datetime import UTC, datetime
from typing import Any, ClassVar
from urllib.parse import quote

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.plugins.base import Health, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin._apikey import KeyedApi
from veltrix_cli.plugins.builtin._common import LOW, MEDIUM, concrete, now
from veltrix_cli.sanitize import clean_text

API = KeyedApi("VirusTotal", "virustotal_api_key", "x-apikey", "https://www.virustotal.com/ (account, API key)")
BASE = "https://www.virustotal.com/api/v3"
GUI = "https://www.virustotal.com/gui"
MAX_ENGINES = 40
FLAGGING = ("malicious", "suspicious")
STATS = ("malicious", "suspicious", "harmless", "undetected", "timeout")
DETECTIONS_REASON = (
    "Verdicts of the security engines at VirusTotal's last analysis. Engines disagree and make mistakes: one or "
    "two detections among many are often false positives, and a clean result does not mean safe."
)
ENGINE_REASON = "Verdict of one security engine at VirusTotal's last analysis; engines often disagree."
CATEGORY_REASON = "Category given by a web filtering vendor, as VirusTotal reports it; vendors disagree."
REPUTATION_REASON = "VirusTotal community score (votes of its users): an opinion, easily skewed."
ABSENT_REASON = (
    "VirusTotal holds no record of it, and nothing was submitted: absence only means nobody had it analysed."
)
KEEP_ATTRIBUTES = (
    "last_analysis_stats",
    "last_analysis_date",
    "reputation",
    "total_votes",
    "categories",
    "tags",
    "asn",
    "as_owner",
    "country",
    "network",
)


def url_id(url: str) -> str:
    """The identifier VirusTotal gives a URL: its base64url form without padding."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def endpoint(target: Target) -> tuple[str, str]:
    """The API URL to ask, and the VirusTotal page a person can open."""
    match target.type:
        case TargetType.IP:
            return f"{BASE}/ip_addresses/{quote(target.value, safe='')}", f"{GUI}/ip-address/{target.value}"
        case TargetType.DOMAIN:
            return f"{BASE}/domains/{quote(target.value, safe='')}", f"{GUI}/domain/{target.value}"
        case _:
            identifier = url_id(target.value)
            return f"{BASE}/urls/{identifier}", f"{GUI}/url/{identifier}"


def _when(value: object) -> str | None:
    if type(value) is int and value > 0:
        return datetime.fromtimestamp(value, UTC).isoformat()
    return None


def _count(stats: dict[str, Any], key: str) -> int:
    value = stats.get(key)
    return value if type(value) is int and value >= 0 else 0


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


class VirusTotalPlugin(Plugin):
    name: ClassVar[str] = "virustotal"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "VirusTotal engine verdicts, vendor categories and community score for an IP, a domain or a URL; lookups "
        "only, never a submission (key `virustotal_api_key`; the value is sent to VirusTotal; 4 requests a minute)."
    )
    author: ClassVar[str] = "VELTRIX OSINT"
    module: ClassVar[str] = "threat"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.IP, TargetType.DOMAIN, TargetType.URL})
    required_configuration: ClassVar[tuple[str, ...]] = (API.secret,)

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.IP, TargetType.DOMAIN, TargetType.URL)
        API.key(context)

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        url, page = endpoint(target)
        response = API.get(context, url)
        collected = now()
        if response.status == 404:
            return [
                Observation(
                    "virustotal.not_found",
                    "no record",
                    "virustotal",
                    url,
                    collected,
                    confidence=MEDIUM,
                    confidence_reason=ABSENT_REASON,
                    extra={"link": page},
                )
            ]
        data = API.data(response).get("data")
        attributes = data.get("attributes") if isinstance(data, dict) else None
        if not isinstance(attributes, dict):
            return []
        observations = [self._detections(attributes, url, page, collected)]
        observations += self._engines(attributes, url, collected)
        categories = attributes.get("categories")
        if isinstance(categories, dict):
            names = sorted({c for v in categories.values() if (c := clean_text(str(v), limit=80).lower())})
            observations += [
                Observation(
                    "virustotal.category",
                    name,
                    "virustotal",
                    url,
                    collected,
                    confidence=LOW,
                    confidence_reason=CATEGORY_REASON,
                )
                for name in names[:20]
            ]
        reputation = attributes.get("reputation")
        if type(reputation) is int:
            votes = _dict(attributes.get("total_votes"))
            observations.append(
                Observation(
                    "virustotal.reputation",
                    str(reputation),
                    "virustotal",
                    url,
                    collected,
                    confidence=LOW,
                    confidence_reason=REPUTATION_REASON,
                    extra={"votes_harmless": _count(votes, "harmless"), "votes_malicious": _count(votes, "malicious")},
                )
            )
        return observations

    @staticmethod
    def _detections(attributes: dict[str, Any], url: str, page: str, collected: datetime) -> Observation:
        stats = _dict(attributes.get("last_analysis_stats"))
        counts = {key: _count(stats, key) for key in STATS}
        total = sum(counts.values())
        value = f"{counts['malicious']} malicious, {counts['suspicious']} suspicious of {total} engines"
        return Observation(
            type="virustotal.detections",
            value=value,
            source="virustotal",
            source_url=url,
            collected_at=collected,
            confidence=MEDIUM,
            confidence_reason=DETECTIONS_REASON,
            extra={
                **counts,
                "engines": total,
                "last_analysis": _when(attributes.get("last_analysis_date")),
                "link": page,
                "tags": [clean_text(str(t), limit=60) for t in attributes.get("tags") or []][:20]
                if isinstance(attributes.get("tags"), list)
                else [],
            },
        )

    @staticmethod
    def _engines(attributes: dict[str, Any], url: str, collected: datetime) -> list[Observation]:
        results = attributes.get("last_analysis_results")
        if not isinstance(results, dict):
            return []
        flagged = []
        for engine, result in sorted(results.items()):
            if not isinstance(result, dict) or result.get("category") not in FLAGGING:
                continue
            verdict = clean_text(str(result.get("result") or result["category"]), limit=120)
            flagged.append(
                Observation(
                    "virustotal.engine",
                    f"{clean_text(str(engine), limit=60)}: {verdict}",
                    "virustotal",
                    url,
                    collected,
                    confidence=LOW,
                    confidence_reason=ENGINE_REASON,
                    extra={"category": result.get("category")},
                )
            )
        return flagged[:MAX_ENGINES]

    def redact_evidence(self, url: str, body: bytes) -> bytes:
        """Keep the verdicts and categories: the WHOIS text and certificates, which can name people, go."""
        try:
            data = json.loads(body)
        except ValueError:
            return body
        item = data.get("data") if isinstance(data, dict) else None
        if not isinstance(item, dict) or not isinstance(item.get("attributes"), dict):
            return body  # an error answer: nothing personal in it
        attributes = item["attributes"]
        kept = {k: attributes[k] for k in KEEP_ATTRIBUTES if k in attributes}
        results = attributes.get("last_analysis_results")
        if isinstance(results, dict):
            kept["last_analysis_results"] = {
                engine: result
                for engine, result in results.items()
                if isinstance(result, dict) and result.get("category") in FLAGGING
            }
        return json.dumps(
            {"data": {"id": item.get("id"), "type": item.get("type"), "attributes": kept}}, sort_keys=True
        ).encode()

    def health_check(self, context: PluginContext) -> Health:
        return API.health(context, lambda: API.data(API.get(context, f"{BASE}/domains/example.com")))
