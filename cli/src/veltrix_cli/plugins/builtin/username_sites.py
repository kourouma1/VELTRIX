"""A username on some 550 sites, from their public profile pages, with the rules of Sherlock.

The username is sent to every site whose rule accepts it. Each answer is classified found,
absent or unclear (see `sites`). A "found" is kept only when the site's rule was checked first:
it must find the account the rule gives as existing, and not a name made up at random. These
checks are kept for 7 days in the plugin's private cache, so the sites are asked once per name
afterwards.

What is kept: for each account found, its address, the site and the rule that matched; for the
search, the number of sites in each outcome and the names of the unclear and unreliable ones.
The pages themselves are never kept, in the observations or in the evidence: a profile page is
personal data. Sites marked as adult content by Sherlock are not asked.

A username does not identify a person: unrelated people often use the same name, and a page
rule is weaker than an official API. Each account is a lead to open and check by hand.
"""

import json
import os
import re
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import NetworkError, ValidationError
from veltrix_cli.net import HttpClient, HttpResponse
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin import sites
from veltrix_cli.plugins.builtin._common import LOW, concrete, now
from veltrix_cli.plugins.builtin.sites import Calibration, Outcome, SiteRule, Verdict

WORKERS = 16
PAGE_BYTES = 400_000  # the beginning of a page is enough to recognize it
VALIDITY = timedelta(days=7)
CHECK_VALIDITY = timedelta(days=7)
CHECK_FILE = "rule-checks.json"
HEALTH_SITES = ("Wikipedia", "Reddit", "YouTube")
FOUND_REASON = (
    "The site's profile page answered like an existing account, by a rule that found a known account and "
    "not a made-up name. A page rule is weaker than an official API, and a username does not identify a "
    "person: unrelated people use the same name. Open the page and verify before linking it to anyone."
)
SEARCH_REASON = "Counts of the sites asked, by outcome. An absent account proves nothing about a person."


@dataclass(frozen=True)
class SiteResult:
    rule: SiteRule
    outcome: Outcome  # UNCLEAR also covers an unreliable rule, told apart by `unreliable`
    reason: str
    unreliable: bool = False


class RuleChecks:
    """The checks of the rules, kept per site for a week in the plugin's private cache."""

    def __init__(self, folder: Path | None, manifest: str, clock: datetime) -> None:
        self._path = folder / CHECK_FILE if folder else None
        self._manifest = manifest
        self._clock = clock
        self._lock = threading.Lock()
        self._checks: dict[str, dict[str, Any]] = self._load()
        self.changed = False

    def _load(self) -> dict[str, dict[str, Any]]:
        if self._path is None or not self._path.is_file():
            return {}
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}  # a damaged cache is ignored: the rules are checked again
        if not isinstance(data, dict) or data.get("manifest") != self._manifest:
            return {}
        entries = data.get("sites")
        return {k: v for k, v in entries.items() if isinstance(v, dict)} if isinstance(entries, dict) else {}

    def get(self, site: str) -> Calibration | None:
        with self._lock:
            entry = self._checks.get(site)
        if not entry or not isinstance(entry.get("reliable"), bool) or not isinstance(entry.get("reason"), str):
            return None
        try:
            checked = datetime.fromisoformat(str(entry.get("checked_at")))
        except ValueError:
            return None
        if checked.tzinfo is None or not self._clock - CHECK_VALIDITY <= checked <= self._clock:
            return None
        return Calibration(entry["reliable"], entry["reason"])

    def put(self, site: str, check: Calibration) -> None:
        if check.reliable is None:
            return  # "could not tell today" is asked again next time
        with self._lock:
            self._checks[site] = {
                "reliable": check.reliable,
                "reason": check.reason,
                "checked_at": self._clock.isoformat(),
            }
            self.changed = True

    def save(self) -> None:
        if self._path is None or not self.changed:
            return
        payload = json.dumps({"manifest": self._manifest, "sites": self._checks}, sort_keys=True)
        handle, temporary = tempfile.mkstemp(dir=self._path.parent, prefix=".checks-")
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                stream.write(payload)
            os.chmod(temporary, 0o600)
            os.replace(temporary, self._path)
        except OSError:
            Path(temporary).unlink(missing_ok=True)  # the next run checks the rules again


def _fetch(http: HttpClient, rule: SiteRule, name: str, timeout: float) -> HttpResponse:
    return http.get_source_page(
        rule.address(name),
        max_bytes=PAGE_BYTES,
        timeout=timeout,
        follow_redirects=rule.follow_redirects,
        headers=dict(rule.headers),
    )


def check_site(rule: SiteRule, name: str, http: HttpClient, checks: RuleChecks, timeout: float) -> SiteResult:
    """One site: its rule checked (or read from the cache), then the username asked."""
    try:
        calibration = checks.get(rule.name)
        if calibration is None:
            calibration = sites.calibrate(
                rule, lambda value: _fetch(http, rule, value, timeout), sites.made_up_name(rule)
            )
            checks.put(rule.name, calibration)
        if calibration.reliable is False:
            return SiteResult(rule, Outcome.UNCLEAR, calibration.reason, unreliable=True)
        verdict: Verdict = sites.classify(rule, _fetch(http, rule, name, timeout))
    except NetworkError as exc:
        return SiteResult(rule, Outcome.UNCLEAR, exc.message)
    if verdict.outcome is Outcome.FOUND and calibration.reliable is None:
        return SiteResult(
            rule, Outcome.UNCLEAR, f"looks found, but the rule could not be checked: {calibration.reason}"
        )
    return SiteResult(rule, verdict.outcome, verdict.reason)


def _tally(results: list[SiteResult]) -> list[dict[str, object]]:
    """Why sites stayed unclear, by kind of reason, most frequent first."""
    counts: dict[str, int] = {}
    for result in results:
        kind = re.split(r"[:(]", result.reason, maxsplit=1)[0].strip()[:80] or "unknown"
        counts[kind] = counts.get(kind, 0) + 1
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [{"reason": reason, "sites": count} for reason, count in ranked]


class UsernameSitesPlugin(Plugin):
    name: ClassVar[str] = "username-sites"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Accounts with this username on some 550 sites, recognized from their public profile pages with the "
        "rules of the Sherlock project (the name is sent to each site). Pages are never kept."
    )
    author: ClassVar[str] = "VELTRIX OSINT, site rules by the Sherlock Project (MIT)"
    module: ClassVar[str] = "people"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.USERNAME})
    max_evidence_items: ClassVar[int] = 2000  # three small answers per site at most, without their pages
    time_budget_seconds: ClassVar[float] = 900.0  # some 1,700 requests the first time a name is asked

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.USERNAME)
        if set(target.value) <= {".", "-", "_"}:
            raise ValidationError("a username needs at least one letter or digit")
        if len(target.value) > sites.MAX_NAME:
            raise ValidationError("a username of more than 64 characters is not asked to sites")

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        manifest = sites.bundled()
        rules = sites.applicable(manifest, target.value)
        http = context.require_http()
        checks = RuleChecks(context.cache_dir, f"{manifest.sha256}:{sites.ENGINE}", now())
        try:
            with ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="sites") as pool:
                results = list(
                    pool.map(lambda rule: check_site(rule, target.value, http, checks, context.timeout_seconds), rules)
                )
        finally:
            checks.save()
        decided = [r for r in results if r.outcome is not Outcome.UNCLEAR]
        if rules and not decided:
            raise NetworkError(f"none of the {len(rules)} sites could be checked (blocked, unreachable or unreliable)")
        collected = now()
        observations = [self._found(r, target.value, collected) for r in results if r.outcome is Outcome.FOUND]
        observations.append(self._search(results, manifest, len(manifest.rules) - len(rules), collected))
        return observations

    @staticmethod
    def _found(result: SiteResult, name: str, collected: datetime) -> Observation:
        rule = result.rule
        return Observation(
            type="account.found",
            value=rule.address(name, probe=False),
            source=rule.slug,
            source_url=rule.address(name),
            collected_at=collected,
            confidence=LOW,
            confidence_reason=FOUND_REASON,
            valid_until=collected + VALIDITY,
            extra={
                "platform": rule.slug,
                "platform_name": rule.name,
                "username": name,
                "detection": rule.rule,
                "reason": result.reason,
                "rules": "Sherlock",
            },
        )

    @staticmethod
    def _search(
        results: list[SiteResult], manifest: sites.Manifest, not_asked: int, collected: datetime
    ) -> Observation:
        def names(chosen: list[SiteResult]) -> list[str]:
            return sorted(r.rule.name for r in chosen)

        found = [r for r in results if r.outcome is Outcome.FOUND]
        absent = [r for r in results if r.outcome is Outcome.ABSENT]
        unreliable = [r for r in results if r.unreliable]
        unclear = [r for r in results if r.outcome is Outcome.UNCLEAR and not r.unreliable]
        return Observation(
            type="account.search",
            value=f"{len(found)} found, {len(absent)} absent, {len(unclear)} unclear, "
            f"{len(unreliable)} unreliable rules, on {len(results)} sites",
            source="sherlock-rules",
            source_url="https://github.com/sherlock-project/sherlock",
            collected_at=collected,
            confidence=None,
            confidence_reason=SEARCH_REASON,
            valid_until=collected + VALIDITY,
            extra={
                "asked": len(results),
                "found": len(found),
                "absent": len(absent),
                "unclear": len(unclear),
                "unreliable": len(unreliable),
                "not_asked": not_asked,  # the name does not fit their rule, or adult content
                "unclear_sites": names(unclear),
                "unclear_reasons": _tally(unclear),
                "unreliable_sites": names(unreliable),
                "rules_commit": manifest.commit,
                "rules_sha256": manifest.sha256,
            },
        )

    def redact_evidence(self, url: str, body: bytes) -> bytes:
        """Profile pages are personal data: only the status, address and headers stay, and the hash."""
        return b""

    def health_check(self, context: PluginContext) -> Health:
        try:
            manifest = sites.bundled()
        except (OSError, ValueError, KeyError) as exc:
            return Health(HealthStatus.UNAVAILABLE, f"site list unreadable: {exc}")
        chosen = [r for r in manifest.rules if r.name in HEALTH_SITES]
        http = context.require_http()
        reliable = 0
        for rule in chosen:
            try:
                check = sites.calibrate(
                    rule,
                    lambda value, rule=rule: _fetch(http, rule, value, context.timeout_seconds),  # type: ignore[misc]
                    sites.made_up_name(rule),
                )
            except NetworkError:
                continue
            reliable += check.reliable is True
        summary = f"{len(manifest.rules)} site rules (Sherlock {manifest.commit[:7]})"
        if chosen and reliable == 0:
            return Health(HealthStatus.DEGRADED, f"{summary}; none of {', '.join(HEALTH_SITES)} could be checked")
        return Health(HealthStatus.OK, f"{summary}; {reliable}/{len(chosen)} test sites answer as their rule says")
