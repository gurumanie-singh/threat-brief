"""Fetch every feed and turn each entry into one plain record."""

from __future__ import annotations

import calendar
import logging
import socket
import sys
from datetime import datetime, timedelta, timezone
from typing import Any

import feedparser

from scripts.config import load_feeds_config
from scripts.severity import extract_cves
from scripts.textclean import one_line, plain_text, shorten
from scripts.utils import article_id, is_safe_url, now_utc, url_key, utc_string

logger = logging.getLogger(__name__)

USER_AGENT = "threat-brief/2.0 (+https://github.com/gurumanie-singh/threat-brief)"
TIMEOUT_SECONDS = 30

# How much of a feed's own text to keep. News feeds get an excerpt; government
# advisories are public documents and hold the details in the body.
NEWS_CHARACTERS = 1200
OFFICIAL_CHARACTERS = 9000


def _body(entry: Any) -> str:
    """The fullest text the feed itself provides."""
    candidates = [part.get("value", "") for part in entry.get("content") or []]
    candidates.append(entry.get("summary") or entry.get("description") or "")
    return max((plain_text(c) for c in candidates), key=len, default="")


def _published(entry: Any, fetched: datetime) -> datetime:
    """Publication time in UTC. feedparser has already applied the feed's own offset."""
    parsed = entry.get("published_parsed") or entry.get("updated_parsed")
    if not parsed:
        return fetched
    moment = datetime.fromtimestamp(calendar.timegm(parsed), tz=timezone.utc)
    # A feed clock that runs fast must not pin a story to the top.
    return fetched if moment > fetched + timedelta(minutes=5) else moment


def parse_entry(entry: Any, feed: dict[str, Any], fetched: datetime) -> dict[str, Any] | None:
    title = one_line(entry.get("title") or "")
    link = (entry.get("link") or "").strip()
    if not title or not is_safe_url(link):
        if title:
            logger.warning("Skipped %r: unsafe or missing link", title[:60])
        return None
    full_text = _body(entry)
    official = bool(feed.get("official"))
    limit = OFFICIAL_CHARACTERS if official else NEWS_CHARACTERS
    text = full_text if len(full_text) <= limit else (
        full_text[:limit].rsplit("\n", 1)[0] if official else shorten(full_text, limit)
    )
    return {
        "id": article_id(title, link),
        "title": title,
        "source": feed["name"],
        "link": link,
        "published": utc_string(_published(entry, fetched)),
        "fetched": utc_string(fetched),
        "text": text,
        # Taken from the full text, before it is shortened.
        "cves": extract_cves(f"{title} {full_text}")[:60],
    }


def fetch_feed(feed: dict[str, Any], fetched: datetime) -> list[dict[str, Any]]:
    previous = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(TIMEOUT_SECONDS)
        parsed = feedparser.parse(feed["url"], agent=USER_AGENT)
    except Exception as exc:
        logger.error("%s: could not be fetched (%s)", feed["name"], exc)
        return []
    finally:
        socket.setdefaulttimeout(previous)

    records = []
    for entry in parsed.entries:
        try:
            record = parse_entry(entry, feed, fetched)
        except Exception as exc:
            logger.warning("%s: skipped a broken entry (%s)", feed["name"], exc)
            continue
        if record:
            records.append(record)

    if records:
        newest = max(r["published"] for r in records)
        logger.info("%s: %d entries, newest %s", feed["name"], len(records), newest[:16].replace("T", " "))
    else:
        reason = getattr(parsed, "bozo_exception", "") or f"HTTP {parsed.get('status', '?')}"
        logger.warning("%s: no entries (%s)", feed["name"], reason)
    return records


def fetch_all_feeds(config: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Every entry from every feed, newest first, one record per page."""
    config = config or load_feeds_config()
    fetched = now_utc().replace(microsecond=0)
    by_page: dict[str, dict[str, Any]] = {}
    for feed in config["feeds"]:
        for record in fetch_feed(feed, fetched):
            by_page.setdefault(url_key(record["link"]), record)
    records = sorted(by_page.values(), key=lambda r: r["published"], reverse=True)
    logger.info("Fetched %d entries from %d feeds", len(records), len(config["feeds"]))
    return records


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    for record in fetch_all_feeds()[:10]:
        print(f"  {record['published']}  {record['source']:<18} {record['title'][:80]}")


if __name__ == "__main__":
    sys.exit(main())
