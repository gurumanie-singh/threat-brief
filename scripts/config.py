"""Paths, settings from feeds.yaml, and email details from the environment."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml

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
    return config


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
