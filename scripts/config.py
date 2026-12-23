"""Paths, settings from feeds.yaml, and email details from the environment."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from scripts.safety import on_site

ROOT_DIR = Path(__file__).resolve().parent.parent
FEEDS_FILE = ROOT_DIR / "feeds.yaml"
DATA_DIR = ROOT_DIR / "data"
DAYS_DIR = DATA_DIR / "days"
IMPORT_DIR = DATA_DIR / "import"
STATE_FILE = DATA_DIR / "state.json"
VULNS_FILE = DATA_DIR / "vulns.json"
REFERENCE_DIR = ROOT_DIR / "reference"
TEMPLATES_DIR = ROOT_DIR / "templates"
DOCS_DIR = ROOT_DIR / "docs"

DEFAULT_SETTINGS: dict[str, Any] = {
    "timezone": "UTC",
    "brief_minutes": 10,
    "max_retention_days": 30,
    "max_articles_per_day": 80,
    "site_title": "Threat Brief",
    "site_description": "The day's cybersecurity news in plain English.",
    "site_base_url": "",
}


def load_feeds_config() -> dict[str, Any]:
    if not FEEDS_FILE.exists():
        raise FileNotFoundError(f"Feed config not found: {FEEDS_FILE}")
    with open(FEEDS_FILE, encoding="utf-8") as handle:
        config = yaml.safe_load(handle)
    feeds = (config or {}).get("feeds")
    if not isinstance(feeds, list) or not feeds:
        raise ValueError("feeds.yaml needs a non-empty 'feeds' list")
    for feed in feeds:
        if not feed.get("url") or not feed.get("name"):
            raise ValueError(f"Each feed needs a 'name' and a 'url': {feed}")
        if not on_site(feed["url"], [host_of(feed)]):
            raise ValueError(f"The address of {feed['name']} must start with https://")
    return config


def host_of(feed: dict[str, Any]) -> str:
    return urlsplit(feed["url"]).hostname or ""


def sites_of(feed: dict[str, Any]) -> tuple[str, ...]:
    """The sites its stories may link to: the feed's own, or the ones feeds.yaml lists under "links"."""
    return tuple(str(feed.get("links") or host_of(feed).removeprefix("www.")).split())


def all_sites(config: dict[str, Any]) -> tuple[str, ...]:
    return tuple(site for feed in config["feeds"] for site in sites_of(feed))


def get_settings(config: dict[str, Any] | None = None) -> dict[str, Any]:
    config = config or load_feeds_config()
    settings = {**DEFAULT_SETTINGS, **(config.get("settings") or {})}
    settings["site_base_url"] = str(settings["site_base_url"] or "").rstrip("/")
    return settings


def email_settings() -> dict[str, Any]:
    """Email details, read when needed so tests and local runs can change them."""
    port = os.getenv("SMTP_PORT", "").strip()
    return {
        "sender": os.getenv("EMAIL_SENDER", "").strip(),
        "password": os.getenv("EMAIL_PASSWORD", ""),
        "receiver": os.getenv("EMAIL_RECEIVER", "").strip(),
        "host": os.getenv("SMTP_HOST", "").strip() or "smtp.gmail.com",
        "port": int(port) if port.isdigit() else 587,
    }


def email_is_set_up() -> bool:
    details = email_settings()
    return bool(details["sender"] and details["password"] and details["receiver"])
