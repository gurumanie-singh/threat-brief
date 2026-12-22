import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)


def record(title, *, text="", hours_ago=2.0, source="BleepingComputer", link=None, cves=()):
    """A stored story, published some hours before NOW."""
    from datetime import timedelta

    from scripts.utils import article_id, utc_string

    link = link or "https://example.com/" + "-".join(title.lower().split())[:80]
    moment = utc_string(NOW - timedelta(hours=hours_ago))
    return {
        "id": article_id(title, link), "title": title, "source": source, "link": link,
        "published": moment, "fetched": moment, "text": text or f"{title}. More details follow here.",
        "cves": sorted(cves),
    }


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    """Point every module at an empty data and docs folder, and block the network."""
    from scripts import fetch_feeds, generate_site, process_articles, scheduler, vulns

    data = tmp_path / "data"
    paths = {
        "DATA_DIR": data, "DAYS_DIR": data / "days", "IMPORT_DIR": data / "import",
        "VULNS_FILE": data / "vulns.json", "STATE_FILE": data / "state.json",
    }
    for module in (process_articles, generate_site, scheduler):
        for name, value in paths.items():
            if hasattr(module, name):
                monkeypatch.setattr(module, name, value)

    def offline(*args, **kwargs):
        raise OSError("no network in tests")

    monkeypatch.setattr(vulns, "fetch_json", offline)
    monkeypatch.setattr(vulns.refresh, "__kwdefaults__", {**vulns.refresh.__kwdefaults__, "fetch": offline})
    monkeypatch.setattr(fetch_feeds.feedparser, "parse", offline)
    return tmp_path
