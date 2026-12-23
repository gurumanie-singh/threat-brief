"""Fetch every feed and turn each entry into one plain record."""

from __future__ import annotations

import calendar
import io
import json
import logging
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from typing import Any

import feedparser

from scripts.config import ROOT_DIR, host_of, load_feeds_config, sites_of
from scripts.download import download
from scripts.safety import safe_link
from scripts.severity import extract_cves
from scripts.textclean import one_line, plain_text, shorten
from scripts.utils import article_id, now_utc, to_utc, url_key, utc_string

logger = logging.getLogger(__name__)

# Far more than any feed sends. Without a limit, one could bury all the others.
MAX_ENTRIES = 150
TITLE_CHARACTERS = 240

# What reading one feed may take. It normally needs a second and 60 MB.
READ_SECONDS = 30
READ_MEMORY = 1_500_000_000
READER = [sys.executable, "-m", "scripts.fetch_feeds", "--read"]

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
    title = shorten(one_line(entry.get("title") or ""), TITLE_CHARACTERS)
    link = safe_link(entry.get("link") or "", sites_of(feed))
    if not title or not link:
        logger.warning("%s: skipped %r, which links to %r", feed["name"], title[:60], (entry.get("link") or "")[:80])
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


def read_feed(body: bytes, feed: dict[str, Any], fetched: datetime) -> list[dict[str, Any]]:
    """Every entry of a downloaded feed that can be used."""
    # As a stream: given plain bytes, feedparser would first try them as the name of a local file.
    parsed = feedparser.parse(io.BytesIO(body), response_headers={"content-location": feed["url"]})
    records = []
    for entry in parsed.entries[:MAX_ENTRIES]:
        try:
            record = parse_entry(entry, feed, fetched)
        except Exception as exc:
            logger.warning("%s: skipped a broken entry (%s)", feed["name"], exc)
            continue
        if record:
            records.append(record)

    if not records:
        logger.warning("%s: no entries (%s)", feed["name"], parsed.get("bozo_exception") or "the feed is empty")
    return records


def fetch_feed(feed: dict[str, Any], fetched: datetime) -> list[dict[str, Any]]:
    """Download one feed, and read it in a process of its own.

    A file can be made to keep its reader busy for hours, or to fill the memory. It
    then only stops itself: that process is ended, and all other feeds still arrive.
    """
    try:
        body = download(feed["url"], (host_of(feed), *sites_of(feed)))
        reader = subprocess.run(
            [*READER, json.dumps([feed, utc_string(fetched)])],
            input=body, stdout=subprocess.PIPE, timeout=READ_SECONDS, check=True, cwd=ROOT_DIR,
        )
        records = json.loads(reader.stdout)
    except subprocess.TimeoutExpired:
        logger.error("%s: left out, because reading it took longer than %d seconds", feed["name"], READ_SECONDS)
        return []
    except subprocess.CalledProcessError:
        logger.error("%s: left out, because reading it failed", feed["name"])
        return []
    except Exception as exc:
        logger.error("%s: could not be fetched (%s)", feed["name"], exc)
        return []
    if records:
        newest = max(r["published"] for r in records)
        logger.info("%s: %d entries in %d KB, newest %s", feed["name"], len(records), len(body) // 1024, newest[:16].replace("T", " "))
    return records


def _read_apart(question: str) -> None:
    """The process that fetch_feed starts: the feed comes in, its records go out."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (READ_MEMORY, READ_MEMORY))
    except (ImportError, ValueError, OSError):
        pass  # not every system can limit memory; the time limit still holds
    feed, fetched = json.loads(question)
    json.dump(read_feed(sys.stdin.buffer.read(), feed, to_utc(fetched)), sys.stdout)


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
    """Print the newest stories of each feed the way readers will see them.

    Run this after adding a feed to feeds.yaml: python -m scripts.fetch_feeds
    """
    from scripts.enrich import describe

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stdout)
    fetched = now_utc().replace(microsecond=0)
    for feed in load_feeds_config()["feeds"]:
        print()
        records = sorted(fetch_feed(feed, fetched), key=lambda r: r["published"], reverse=True)
        for record in records[:10]:
            story = describe(record["title"], record["text"], record["link"], stored_cves=record["cves"])
            section = story["topic"] if story["kind"] == "news" else f"{story['kind']}, left out"
            print(f"  {record['published'][:16].replace('T', ' ')}  {story['title']}  ({section})")
            print(f"      {story['summary'] or 'No summary in the feed'}")
            print(f"      {record['link']}")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--read"]:
        _read_apart(sys.argv[2])
    else:
        main()
