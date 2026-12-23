"""Storing stories: nothing important is lost, times are real, and old files upgrade."""

import json
from datetime import timedelta

from conftest import NOW, record

from scripts import process_articles
from scripts.process_articles import apply_daily_limit, merge, process, upgrade_record
from scripts.utils import to_utc, url_key, utc_string

OLD_RECORD = {
    "id": "abc", "title": "Danfoss AK-SM &amp; friends", "source": "CISA Alerts",
    "link": "https://www.cisa.gov/news-events/ics-advisories/icsa-26-1",
    "published": "2026-12-22T17:30:00+05:30", "fetched_at": "2026-12-22T12:00:00+00:00",
    "summary": "View CSAF", "severity": "low", "cvss": 3.1, "cves": ["CVE-2026-1"],
    "sections": {
        "overview": "View CSAF",
        "technical": "A flaw was found in the controller. Danfoss s advice doesn t change.",
        "impact": "A flaw was found in the controller.",
        "mitigation": "Assessed severity: LOW. CVSS score: 3.1/10.",
        "context": "This reflects continued use of phishing as an initial-access path.",
    },
}


def test_old_records_upgrade_without_their_generated_text():
    new = upgrade_record(OLD_RECORD)
    assert new["title"] == "Danfoss AK-SM & friends"
    assert new["source"] == "CISA"
    assert new["published"] == "2026-12-22T12:00:00Z"
    assert "Assessed severity" not in new["text"] and "continued use of phishing" not in new["text"]
    assert new["text"].count("A flaw was found") == 1
    assert "Danfoss’s advice doesn’t change." in new["text"]
    assert "severity" not in new and "cvss" not in new
    assert upgrade_record(new) == new  # safe to run on every update


def test_order_follows_real_time_not_the_text_of_the_offset():
    late = utc_string(to_utc("2026-12-21T18:00:00-05:00"))   # 23:00 UTC
    early = utc_string(to_utc("2026-12-21T23:30:00+05:30"))  # 18:00 UTC
    assert late > early


def test_a_full_day_drops_the_least_important_story_not_the_oldest():
    day = {"2026-12-22": [
        record("Who knew DNA could secure data storage", hours_ago=1),
        record("A funding round", hours_ago=2),
        record("F5 warns of an actively exploited BIG-IP flaw", hours_ago=10),
        record("Two flaws in a printer", hours_ago=3, source="CISA"),
    ]}
    kept = apply_daily_limit(day, 2, lambda r: "exploited" in r["title"])["2026-12-22"]
    assert len(kept) == 2 and any("F5" in r["title"] for r in kept)


def test_the_same_page_is_stored_once_and_keeps_its_address():
    first = record("Critical VMware flaws", link="https://example.com/a/")
    again = record("Four critical VMware flaws", link="https://www.example.com//a?utm=x", hours_ago=1)
    records, new = merge([first], [again])
    assert new == 0 and len(records) == 1
    assert records[0]["title"] == "Four critical VMware flaws"
    assert records[0]["id"] == first["id"] and records[0]["published"] == first["published"]
    assert url_key("https://Example.com/a/?b=1#c") == url_key("https://www.example.com/a")


def test_an_update_with_no_feeds_and_no_network_loses_nothing(workspace):
    process_articles.write_json(process_articles.DAYS_DIR / "2026-12-22.json", [record("One"), record("Two")])
    process(incoming=[], now=NOW)
    files = list(process_articles.DAYS_DIR.glob("*.json"))
    assert sum(len(json.loads(f.read_text())) for f in files) == 2


def test_import_folder_is_merged_once_and_expired_stories_go(workspace):
    process_articles.write_json(process_articles.IMPORT_DIR / "restored.json", [
        record("Restored story", hours_ago=48), record("Ancient story", hours_ago=24 * 45),
    ])
    process(incoming=[record("Fresh story")], now=NOW)
    titles = {r["title"] for r in process_articles.load_records(["bleepingcomputer.com"])}
    assert titles == {"Restored story", "Fresh story"}
    assert not list(process_articles.IMPORT_DIR.glob("*.json"))
    before = {f: f.stat().st_mtime_ns for f in process_articles.DAYS_DIR.glob("*.json")}
    process(incoming=[], now=NOW + timedelta(minutes=1))
    assert before == {f: f.stat().st_mtime_ns for f in process_articles.DAYS_DIR.glob("*.json")}
