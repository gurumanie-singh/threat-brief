"""Keep the story archive: add what is new, fix what is old, drop what expired.

data/days/YYYY-MM-DD.json holds one small record per story: title, source,
link, times, text and CVE ids. Everything a reader sees (severity, tags,
advice) is worked out from these records when the site is built.
"""

from __future__ import annotations

import logging
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, tzinfo
from typing import Any, Iterable

from scripts import vulns
from scripts.config import DAYS_DIR, IMPORT_DIR, VULNS_FILE, all_sites, get_settings, load_feeds_config
from scripts.enrich import describe, importance
from scripts.fetch_feeds import fetch_all_feeds
from scripts.safety import safe_link
from scripts.textclean import one_line, plain_text
from scripts.utils import (
    day_files, day_of, get_timezone, now_utc, read_json, to_utc, url_key, utc_string, write_json,
)

logger = logging.getLogger(__name__)

FIELDS = ("id", "title", "source", "link", "published", "fetched", "text", "cves")
_ID = re.compile(r"[0-9a-f]{16}")  # It names a file, so nothing else will do.

# Sentences the old version generated itself and mixed into the stored text.
_GENERATED = re.compile(
    r"^(?:This story is part of the recurring|This aligns with ongoing|This reflects continued use of|"
    r"This fits the broader|Assessed severity:|Referenced vulnerabilities:)[^\n]*$",
    re.M,
)
_RENAMED_SOURCES = {"CISA Alerts": "CISA"}
# The old version also replaced some apostrophes with a space: "Canada s regulators".
_LOST_APOSTROPHE = re.compile(r"(?<=[A-Za-z]) (s|t|re|ve|ll) (?=[A-Za-z])")


def upgrade_record(old: dict[str, Any]) -> dict[str, Any]:
    """Convert a story saved by an earlier version to today's format."""
    if "text" in old and "sections" not in old:
        return {field: old[field] for field in FIELDS if field in old}
    pieces: list[str] = []
    seen: set[str] = set()
    sections = old.get("sections") or {}
    for part in [old.get("summary", "")] + [
        sections.get(name, "") for name in ("overview", "technical", "impact", "mitigation")
    ]:
        cleaned = _LOST_APOSTROPHE.sub(r"’\1 ", plain_text(_GENERATED.sub("", part or "")))
        key = re.sub(r"\W+", "", cleaned.lower())
        if cleaned and key not in seen and not any(key in other for other in seen):
            seen.add(key)
            pieces.append(cleaned)
    return {
        "id": old["id"],
        "title": _LOST_APOSTROPHE.sub(r"’\1 ", one_line(old["title"])),
        "source": _RENAMED_SOURCES.get(old["source"], old["source"]),
        "link": old["link"],
        "published": utc_string(to_utc(old["published"])),
        "fetched": utc_string(to_utc(old.get("fetched_at") or old["published"])),
        "text": "\n\n".join(pieces)[:9000],
        "cves": sorted(old.get("cves") or []),
    }


def merge(stored: list[dict[str, Any]], incoming: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """One record per page. Known stories take the feed's latest wording but keep
    their page address and first publication time. Returns (records, new count)."""
    by_page: dict[str, dict[str, Any]] = {}
    for record in sorted(stored, key=lambda r: r["published"]):
        by_page.setdefault(url_key(record["link"]), record)
    new = 0
    for record in incoming:
        key = url_key(record["link"])
        known = by_page.get(key)
        if known is None:
            by_page[key] = record
            new += 1
            continue
        known["title"] = record["title"]
        known["source"] = record["source"]
        if len(record["text"]) >= len(known["text"]) * 0.6:
            known["text"] = record["text"]
        known["cves"] = sorted(set(known["cves"]) | set(record["cves"]))
    return sorted(by_page.values(), key=lambda r: r["published"], reverse=True), new


def apply_daily_limit(
    by_day: dict[str, list[dict[str, Any]]], limit: int, score: Any
) -> dict[str, list[dict[str, Any]]]:
    """If a day overflows, the least important stories go, never simply the oldest.

    One source gets at most half of a day. A hacked feed that sends hundreds of
    alarming stories can then not push out everybody else's.
    """
    half = max(1, limit // 2)
    for day, records in by_day.items():
        if len(records) <= half:
            continue
        kept: list[dict[str, Any]] = []
        count: Counter[str] = Counter()
        for record in sorted(records, key=score, reverse=True):
            if len(kept) < limit and count[record["source"]] < half:
                kept.append(record)
                count[record["source"]] += 1
        if len(kept) < len(records):
            logger.warning("%s: kept the %d most important of %d stories", day, len(kept), len(records))
            by_day[day] = sorted(kept, key=lambda r: r["published"], reverse=True)
    return by_day


def load_records(sites: Iterable[str]) -> list[dict[str, Any]]:
    """Every stored story in today's format, newest first.

    A story stays only while its link leads to a site in feeds.yaml, so a source that
    is taken out of that file takes its stories along.
    """
    records = []
    for path in day_files(DAYS_DIR) + sorted(IMPORT_DIR.glob("*.json")):
        for old in read_json(path, []):
            try:
                record = upgrade_record(old)
                record["link"] = safe_link(record["link"], sites)
                if not record["link"] or not _ID.fullmatch(record["id"]):
                    raise ValueError("its link or its id is not allowed")
                records.append(record)
            except (KeyError, TypeError, ValueError, AttributeError) as exc:
                logger.warning("%s: left out a record (%s)", path.name, exc)
    return sorted(records, key=lambda r: r["published"], reverse=True)


def save_records(records: list[dict[str, Any]], zone: tzinfo, limit: int, score: Any) -> int:
    """Write one file per day, touching only the days that changed."""
    by_day: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        by_day[day_of(to_utc(record["published"]), zone)].append(record)
    apply_daily_limit(by_day, limit, score)
    changed = sum(write_json(DAYS_DIR / f"{day}.json", items) for day, items in by_day.items())
    for path in day_files(DAYS_DIR):
        if path.stem not in by_day:
            path.unlink()
            changed += 1
    for path in IMPORT_DIR.glob("*.json"):
        path.unlink()  # Its stories now live in the day files.
    return changed


def process(incoming: list[dict[str, Any]] | None = None, now: datetime | None = None) -> int:
    """Run one update. Returns the number of new stories."""
    config = load_feeds_config()
    settings = get_settings(config)
    now = now or now_utc()
    incoming = fetch_all_feeds(config) if incoming is None else incoming

    records, _ = merge(load_records(all_sites(config)), [])
    oldest = utc_string(now - timedelta(days=settings["max_retention_days"]))
    records, new = merge(records, [r for r in incoming if r["published"] >= oldest])
    records = [r for r in records if r["published"] >= oldest]

    # Newest stories first, so the front page is complete even when there is a backlog.
    newest_first = sorted(records, key=lambda r: r["published"], reverse=True)
    facts = vulns.refresh([c for r in newest_first for c in r["cves"]], vulns.load_cache(VULNS_FILE), now=now)
    vulns.save_cache(VULNS_FILE, facts)

    def score(record: dict[str, Any]) -> tuple[float, str]:
        try:
            story = describe(
                record["title"], record["text"], record["link"], stored_cves=record["cves"],
                vuln_facts=facts, vendor_keywords=config.get("vendor_keywords"),
            )
        except Exception:  # generate_site leaves out the same story, and says so
            return -100.0, record["published"]
        return importance(story), record["published"]

    zone = get_timezone(settings["timezone"])
    changed = save_records(records, zone, settings["max_articles_per_day"], score)
    logger.info("Archive: %d stories, %d new, %d day files changed", len(records), new, changed)
    return new


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    process()


if __name__ == "__main__":
    sys.exit(main())
