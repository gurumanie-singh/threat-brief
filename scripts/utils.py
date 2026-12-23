"""Small helpers: story identity, dates, and the per-day story files."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import unicodedata
from datetime import datetime, timezone, tzinfo
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

logger = logging.getLogger(__name__)

# ── Identity ─────────────────────────────────────────────────────────────


def is_safe_url(url: str) -> bool:
    """Only http(s) links may reach the site, never javascript: or data:."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    return parsed.scheme.lower() in {"http", "https"} and bool(parsed.netloc)


def url_key(url: str) -> str:
    """The same page always gives the same key: no query, fragment or doubled slashes."""
    parsed = urlparse(url.strip())
    host = parsed.netloc.lower().removeprefix("www.")
    path = re.sub(r"/{2,}", "/", parsed.path).rstrip("/").lower()
    return f"{host}{path}"


def article_id(title: str, link: str) -> str:
    """Short, stable name for a story's page."""
    text = unicodedata.normalize("NFKD", title).encode("ascii", "ignore").decode("ascii")
    text = re.sub(r"\s+", " ", text.lower()).strip()
    parsed = urlparse(link)
    address = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}".lower()
    return hashlib.sha256(f"{text}|{address}".encode("utf-8")).hexdigest()[:16]


# ── Dates ────────────────────────────────────────────────────────────────


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def to_utc(value: str | datetime) -> datetime:
    """Any stored time as an aware UTC datetime."""
    moment = datetime.fromisoformat(value) if isinstance(value, str) else value
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def utc_string(moment: datetime) -> str:
    """One fixed format, so sorting the text also sorts the times."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def day_of(moment: datetime, zone: tzinfo) -> str:
    return moment.astimezone(zone).strftime("%Y-%m-%d")


def human_date(day: str, *, weekday: bool = False, year: bool = True) -> str:
    """"2026-12-22" -> "22 December 2026"."""
    try:
        parsed = datetime.strptime(day, "%Y-%m-%d")
    except (TypeError, ValueError):
        return day
    text = f"{parsed.day} {parsed:%B}" + (f" {parsed.year}" if year else "")
    return f"{parsed:%A} {text}" if weekday else text


def get_timezone(name: str) -> ZoneInfo:
    try:
        return ZoneInfo(name or "UTC")
    except Exception:
        logger.warning("Unknown time zone %r in feeds.yaml, using UTC", name)
        return ZoneInfo("UTC")


# ── Story files: data/days/YYYY-MM-DD.json ───────────────────────────────


def write_json(path: Path, data: Any) -> bool:
    """Write only when the content changed. Returns True when it did."""
    text = json.dumps(data, indent=1, ensure_ascii=False) + "\n"
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)
    return True


def read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except (json.JSONDecodeError, OSError) as exc:
        logger.warning("Could not read %s: %s", path.name, exc)
        return default


_DAY_FILE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def day_files(folder: Path) -> list[Path]:
    return sorted(p for p in folder.glob("*.json") if _DAY_FILE.match(p.stem))
