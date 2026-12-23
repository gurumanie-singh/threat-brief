"""The promise of the site: the day's news, in order, in under ten minutes."""

from datetime import timedelta

from conftest import NOW, record

from scripts.brief import build_brief, group_coverage, merge_reports, names_in_the_news
from scripts.enrich import describe
from scripts.utils import to_utc

VENDORS = {"Cisco": ["Cisco"], "Apple": ["Apple", "iPhone"], "Microsoft": ["Microsoft"], "Barracuda": ["Barracuda"]}


def article(title, facts=None, **details):
    stored = record(title, **details)
    described = describe(stored["title"], stored["text"], stored["link"], stored_cves=stored["cves"],
                         vuln_facts=facts or {}, vendor_keywords=VENDORS)
    return {**described, "id": stored["id"], "source": stored["source"], "link": stored["link"],
            "raw_title": stored["title"], "text": stored["text"], "published": stored["published"],
            "when": to_utc(stored["published"])}


def stories(*articles, facts=None):
    context = {"vuln_facts": facts or {}, "vendor_keywords": VENDORS}
    return [merge_reports(group, context) for group in group_coverage(list(articles))]


def busy_day(count):
    return stories(*[
        article(f"Company number {n} confirms data breach at site {n * 7919}", hours_ago=1 + n % 20,
                text=f"Company {n * 7919} said intruders copied files. " + "It described what happened in detail. " * 4)
        for n in range(count)
    ])


def test_never_longer_than_ten_minutes_even_on_a_huge_day():
    brief = build_brief(busy_day(150), now=NOW)
    assert brief.minutes <= 10
    assert brief.left_out > 0
    assert len(brief.stories) + brief.left_out == 150


def test_an_attacked_flaw_comes_first_and_makes_the_headline():
    brief = build_brief(stories(
        article("Regional bank opens an office", hours_ago=1),
        article("Hackers exploit critical Cisco firewall flaw in attacks", hours_ago=20,
                text="Cisco released a patch for the flaw, which needs no login."),
    ), now=NOW)
    assert brief.urgent[0]["title"].startswith("Hackers exploit")
    assert brief.headline == "Cisco users should update today."
    assert brief.urgent[0]["todo"] == "If you use Cisco products, install the latest update."


def test_a_quiet_day_says_so():
    brief = build_brief(stories(article("Regional bank opens an office")), now=NOW)
    assert "right now" not in brief.headline and not brief.urgent


def test_no_stories_at_all():
    brief = build_brief([], now=NOW)
    assert brief.stories == [] and brief.minutes == 1 and brief.headline


def test_the_same_event_from_two_sources_is_one_story():
    merged = stories(
        article("SonicWall warns of critical SMA1000 flaw targeted in attacks", hours_ago=5,
                text="SonicWall warned customers that attackers target a critical SMA1000 flaw."),
        article("SonicWall Warns of Attacks on Critical SMA1000 Vulnerability", hours_ago=3, source="The Hacker News",
                text="SonicWall warned that a critical SMA1000 flaw is under attack."),
        article("Monash clinic data breach exposes patient files", hours_ago=4),
    )
    assert len(merged) == 2
    both = next(s for s in merged if "SonicWall" in s["title"])
    assert {s["name"] for s in both["sources"]} == {"BleepingComputer", "The Hacker News"}


def test_opinion_and_promotions_stay_out():
    brief = build_brief(stories(
        article("[Virtual Event] Cybersecurity Outlook 2027"),
        article("How to Build a Better SOC"),
        article("Acme confirms data breach"),
    ), now=NOW)
    assert [s["title"] for s in brief.stories] == ["Acme confirms data breach"]


def test_industrial_advisories_share_one_line():
    link = "https://www.cisa.gov/news-events/ics-advisories/icsa-26-{}"
    text = "Successful exploitation of this vulnerability could allow an attacker to execute arbitrary code. v3 9.8 CVSS"
    brief = build_brief(stories(
        article("Danfoss AK-SM 8xxA Series", link=link.format(1), text=text, source="CISA"),
        article("Siemens COMOS", link=link.format(2), text=text, source="CISA"),
        article("Acme confirms data breach"),
    ), now=NOW)
    assert brief.equipment["title"] == "CISA published 2 security advisories for industrial equipment"
    assert "9.8" in brief.equipment["summary"]


def test_danfoss_is_critical_now():
    story = article("Danfoss AK-SM 8xxA Series", link="https://www.cisa.gov/news-events/ics-advisories/icsa-26-1", source="CISA",
                    text="CVSS Version Base Score Severity Vector 3.1 9.8 CRITICAL CVSS:3.1/AV:N/AC:L Do not click web links in phishing emails.")
    assert story["severity"] == "critical" and story["cvss"] == 9.8
    assert story["summary"] != "View CSAF"


def test_a_weekend_reaches_back_further():
    brief = build_brief(stories(*[
        article(f"Firm {n * 7919} confirms data breach", hours_ago=30 + n) for n in range(9)
    ]), now=NOW)
    assert brief.hours > 24 and len(brief.stories) == 9


def test_official_facts_beat_missing_ones():
    facts = {"CVE-2026-5": {"score": 9.1, "exploited": True, "kev": {
        "vendor": "Acme", "product": "Box", "due": "2027-01-10", "ransomware": False, "added": ""}}}
    story = article("Acme Box flaw patched", cves=["CVE-2026-5"], facts=facts, text="Acme patched a flaw, CVE-2026-5, in Box.")
    assert story["attacked"] == "yes" and story["cvss"] == 9.1
    assert "10 January" in story["todo"]


def test_names_in_the_news_are_names():
    groups = group_coverage([
        article(f"Firm {n * 7919} hit by gang", hours_ago=n + 1,
                text=f"The critical attack on firm {n * 7919} was claimed by ShinyHunters after the breach.")
        for n in range(4)
    ])
    names = [n["name"] for n in names_in_the_news(groups, NOW - timedelta(days=7))]
    assert "ShinyHunters" in names
    assert not {"critical", "attack", "hackers", "breach"} & {n.lower() for n in names}


# ── From the first live run with the new feeds, 22 December 2026 ──


def test_accents_do_not_split_a_story():
    merged = stories(
        article("1 Million Email Addresses Exposed in Nestle Data Breach", source="SecurityWeek", hours_ago=2,
                text="A leaked copy of Nestle’s Entra ID directory contains employee and guest information, including email addresses and names."),
        article("Nestlé data breach exposed information of 1 million accounts", hours_ago=12,
                text="Breach notification service Have I Been Pwned says attackers who breached the systems of Swiss food giant "
                     "Nestlé stole the email addresses and other personal information of more than 1 million accounts."),
        *[article(f"Firm {n * 7919} confirms data breach", hours_ago=n + 1) for n in range(12)],
    )
    assert len([s for s in merged if "nestl" in s["title"].lower()]) == 1


def test_the_worst_critical_flaws_are_in_the_first_section():
    brief = build_brief(stories(
        article("OpenWrt Patches 13-Year-Old Router Web Interface Flaw That Can Give Attackers Root Access",
                text="OpenWrt released version 25.12.7 this week to fix a critical flaw that lets anyone able to reach a router's "
                     "web interface run commands as root without logging in, the project said."),
        article("Acme confirms data breach"),
    ), now=NOW)
    assert [s["title"][:7] for s in brief.urgent] == ["OpenWrt"]
    assert brief.headline == "One serious flaw needs a patch today."


def test_a_vendor_named_in_passing_does_not_lift_a_breach():
    passing = article("Acme data breach exposes staff files", text="A leaked copy of the Microsoft directory was posted online.")
    plain = article("Acme data breach exposes staff files", text="A leaked copy of the staff directory was posted online.")
    assert stories(passing)[0]["points"] == stories(plain)[0]["points"]


def test_a_merged_story_leads_with_the_report_that_says_what_happened():
    merged = stories(
        article("Apple Resolves iOS Zero-Day Linked to Highly Targeted Attack", source="SecurityWeek", hours_ago=3,
                text="OpenAI’s new model assisted the investigation into CVE-2026-145459, a flaw that can lead to arbitrary code execution."),
        article("Apple patches MobileBackup zero-day flaw exploited in attacks", hours_ago=2,
                text="Apple has released security updates to fix a high-severity zero-day flaw exploited in targeted attacks against iOS devices."),
        *[article(f"Firm {n * 7919} confirms data breach", hours_ago=n + 1) for n in range(12)],
    )
    apple = next(s for s in merged if "Apple" in s["title"])
    assert len(apple["sources"]) == 2 and apple["summary"].startswith("Apple has released security updates")


def test_the_same_fact_is_not_said_twice():
    story = article("1 Million Email Addresses Exposed in Acme Data Breach", text="The leak contains email addresses.")
    assert [fact["text"] for fact in story["why"]] == ["1 million email addresses affected."]
