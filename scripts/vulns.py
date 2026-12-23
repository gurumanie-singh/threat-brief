"""Official facts about CVEs: score, product, and whether attackers use them.

Two public sources, no keys and no cost:
  - CISA's Known Exploited Vulnerabilities list (what attackers are using now)
  - the CVE Program's own records (score, affected product)

Results are cached in data/vulns.json. If a source is unreachable the cached
facts are used, and the site still builds.
"""

from __future__ import annotations

import json
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from scripts.download import download
from scripts.severity import level_for_score
from scripts.textclean import one_line

logger = logging.getLogger(__name__)

# CISA publishes the same list in both places; GitHub's copy is the easier one to reach.
KEV_URLS = (
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
)
CVE_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{cve}.json"
SITES = ("raw.githubusercontent.com", "cisa.gov")

MAX_LOOKUPS_PER_RUN = 80
RECHECK_AFTER = timedelta(hours=20)
RECHECK_UNSCORED = timedelta(hours=3)  # scores often appear a few hours after the news


def fetch_json(url: str) -> Any:
    return json.loads(download(url, SITES, seconds=20).decode("utf-8"))


def _name(value: Any) -> str:
    """A vendor or product. Hundreds of organisations write these records, so they are cleaned like any feed."""
    return one_line(str(value or ""))[:80].strip()


def _day(value: Any) -> str:
    return value if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) else ""


def cve_url(cve: str) -> str:
    _, year, number = cve.split("-")
    return CVE_URL.format(year=year, bucket=int(number) // 1000, cve=cve)


def _best_score(record: dict[str, Any]) -> float | None:
    """The CVE's base score: v3 when present (what most stories quote), else v4."""
    containers = record.get("containers", {})
    blocks = [containers.get("cna", {})] + list(containers.get("adp", []))
    by_version: dict[str, float] = {}
    for block in blocks:
        for metric in block.get("metrics", []) or []:
            for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0"):
                value = (metric.get(key) or {}).get("baseScore")
                if isinstance(value, (int, float)) and 0 < value <= 10:
                    by_version[key] = max(float(value), by_version.get(key, 0.0))
    for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0"):
        if key in by_version:
            return by_version[key]
    return None


def parse_cve_record(record: dict[str, Any]) -> dict[str, Any]:
    containers = record.get("containers", {})
    affected = (containers.get("cna", {}).get("affected") or [{}])[0]
    exploited = False
    for block in containers.get("adp", []) or []:
        for metric in block.get("metrics", []) or []:
            other = metric.get("other") or {}
            if other.get("type") == "kev":
                exploited = True
            if other.get("type") == "ssvc":
                for option in (other.get("content") or {}).get("options", []):
                    exploited = exploited or str(option.get("Exploitation", "")).lower() == "active"
    unknown = {"", "n/a", "unknown", "unspecified"}
    vendor, product = _name(affected.get("vendor")), _name(affected.get("product"))
    return {
        "score": _best_score(record),
        "vendor": "" if vendor.lower() in unknown else vendor,
        "product": "" if product.lower() in unknown else product,
        "exploited": exploited,
    }


def parse_kev(catalog: dict[str, Any]) -> dict[str, dict[str, Any]]:
    entries = {}
    for item in catalog.get("vulnerabilities", []):
        entries[item["cveID"].upper()] = {
            "vendor": _name(item.get("vendorProject")),
            "product": _name(item.get("product")),
            "added": _day(item.get("dateAdded")),
            "due": _day(item.get("dueDate")),
            "ransomware": item.get("knownRansomwareCampaignUse", "").lower() == "known",
        }
    return entries


def _load_kev(fetch: Callable[[str], Any]) -> dict[str, dict[str, Any]]:
    for url in KEV_URLS:
        try:
            entries = parse_kev(fetch(url))
            if entries:
                logger.info("Exploited list: %d entries from %s", len(entries), url.split("/")[2])
                return entries
        except Exception as exc:  # network trouble must never stop the site
            logger.warning("Exploited list unavailable from %s: %s", url.split("/")[2], exc)
    return {}


def _needs_lookup(entry: dict[str, Any] | None, now: datetime) -> bool:
    if not entry or "checked" not in entry:
        return True
    if entry.get("score") is not None and entry.get("exploited"):
        return False
    wait = RECHECK_UNSCORED if entry.get("score") is None else RECHECK_AFTER
    try:
        return now - datetime.fromisoformat(entry["checked"]) > wait
    except ValueError:
        return True


def refresh(
    cves: Iterable[str],
    cache: dict[str, dict[str, Any]],
    *,
    now: datetime | None = None,
    fetch: Callable[[str], Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Return facts for the given CVEs, updating stale ones in the order given."""
    fetch = fetch or fetch_json
    now = now or datetime.now(timezone.utc)
    wanted = list(dict.fromkeys(cves))
    facts = {cve: dict(cache.get(cve, {})) for cve in wanted}

    due = [cve for cve in wanted if _needs_lookup(facts[cve], now)][:MAX_LOOKUPS_PER_RUN]

    def look_up(cve: str) -> tuple[str, dict[str, Any] | None]:
        try:
            return cve, parse_cve_record(fetch(cve_url(cve)))
        except Exception as exc:
            logger.debug("No record for %s: %s", cve, exc)
            return cve, None

    if due:
        with ThreadPoolExecutor(max_workers=8) as pool:
            for cve, parsed in pool.map(look_up, due):
                if parsed is not None:
                    facts[cve].update(parsed)
                facts[cve]["checked"] = now.isoformat(timespec="seconds")
        logger.info("CVE records: looked up %d of %d", len(due), len(wanted))

    kev = _load_kev(fetch) if wanted else {}
    for cve in wanted:
        if cve in kev:
            facts[cve]["kev"] = kev[cve]
            facts[cve]["exploited"] = True
    for entry in facts.values():
        if entry.get("score") is not None:
            entry["level"] = level_for_score(entry["score"])
    return facts


def load_cache(path: Path) -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_cache(path: Path, facts: dict[str, dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(facts, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8"
    )
