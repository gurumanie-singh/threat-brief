"""Which section a story lands in, and what stays out of the brief."""

import pytest

from scripts.enrich import describe
from scripts.topics import kind_of, topic_for


@pytest.mark.parametrize("title, summary, topic", [
    ("US Charges Two Suspected ShinyHunters Hackers Held in France", "They allegedly took part in ShinyHunters operations.", "law"),
    ("US charges ShinyHunters members of operating BreachForums hacker forum", "The Department of Justice announced charges.", "law"),
    ("Archetyp dark web marketplace admin gets nine years in prison", "The founder was sentenced in Germany.", "law"),
    ("Microsoft CEO Satya Nadella Takes Aim at AI Labs’ Pricing for Cyber Defense",
     "Nadella echoed concerns about the increasingly low barrier to sophisticated cyberattacks.", "research"),
    ("Yazio data breach exposes personal data of 26.5 million users", "The app suffered a data breach.", "breaches"),
    ("Hackers target Libyan state-owned telecom provider, disrupting government services", "The company is working to contain an attack.", "attacks"),
    ("Pig Butchering Scam Adds Mobile Malware to Steal Crypto, Keychains", "A cryptocurrency investment scam found new ways to steal funds.", "scams"),
    ("OpenWrt Patches 13-Year-Old Router Web Interface Flaw That Can Give Attackers Root Access", "It fixes a critical flaw.", "flaws"),
    ("OpenAI warns GPT-6.2 Astra will hit usage limits 40% faster because it fixed a bug", "The bug discounted usage.", "research"),
    ("Microsoft fixes Microsoft 365 bug blocking access to Office apps", "Customers could not open Office applications.", "research"),
])
def test_topic(title, summary, topic):
    assert topic_for(title, summary) == topic


@pytest.mark.parametrize("title, kind", [
    ("2026: The Year Cybersecurity Changed Speed", "column"),
    ("How SelectQuote Turned Compliance Into Better Access Control", "column"),
    ("Hollie Hennessy: OT has no air gap. Here's what leaders must fix", "column"),
    ("Weekly Recap: 1Password Breach, iPhone Attacks, Drupal Exploit", "roundup"),
    ("[Webinar] Stop Ransomware Before It Starts", "promo"),
    ("NordVPN Black Friday Deal: Get 78% off VPN plans in 2026", "promo"),
    ("Guitar Center says 4.3 million had payment card info stolen during Black Friday breach", "news"),
    ("Hackers Hit 2 Polish Energy Companies, Cause Disruption", "news"),
    ("Microsoft Releases December 2026 Security Updates", "news"),
])
def test_kind(title, kind):
    assert kind_of(title, "") == kind


JAPAN = "https://www.jpcert.or.jp/english/at/2026/at260042.html"


@pytest.mark.parametrize("title, shown", [
    ("Security Alert: Alert Regarding Multiple Vulnerabilities (CVE-2026-1111, and CVE-2026-2222) in Movable Type",
     "JPCERT/CC Warns of Multiple Vulnerabilities in Movable Type"),
    ("Security Alert: [Updated] Alert Regarding OS Command Injection Vulnerability (CVE-2026-1111) in Movable Type",
     "JPCERT/CC Warns of an OS Command Injection Vulnerability in Movable Type"),
    ("Security Alert: Microsoft Releases December 2026 Security Updates", "Microsoft Releases December 2026 Security Updates"),
])
def test_japanese_alerts_get_a_readable_headline(title, shown):
    assert describe(title, "", JAPAN)["title"] == shown


def test_an_alert_without_text_is_summed_up_from_official_scores():
    facts = {"CVE-2026-1111": {"score": 9.8}, "CVE-2026-2222": {"score": 5.3}}
    story = describe("Security Alert: Alert Regarding Vulnerabilities in Movable Type", "", JAPAN,
                     stored_cves=list(facts), vuln_facts=facts)
    assert story["summary"].endswith("about 2 flaws. The most serious scores 9.8 out of 10.")
    assert story["todo"] == "If you use Movable Type, install the latest update."


@pytest.mark.parametrize("says, shown", [
    ("allow an unauthenticated remote attacker to take full control of the device", "could let an attacker take full control of the device."),
    ("allow modification of database records", "could allow modification of database records."),
    ("result in a denial-of-service condition", "could result in a denial-of-service condition."),
])
def test_equipment_advisories_read_as_sentences(says, shown):
    link = "https://www.cisa.gov/news-events/ics-advisories/icsa-26-1"
    story = describe("Acme PLC", f"Successful exploitation of this vulnerability could {says}.", link)
    assert story["summary"] == f"A flaw in Acme PLC {shown}"


@pytest.mark.parametrize("title, product", [
    ("OpenWrt Patches 13-Year-Old Router Web Interface Flaw That Can Give Attackers Root Access", "OpenWrt"),
    ("FL Studio tells users 'please update' to fix code execution flaw", "FL Studio"),
    ("JPCERT/CC Warns of Multiple Vulnerabilities in Movable Type", "Movable Type"),
    ("CISA warns of critical unpatched flaw in Danfoss refrigeration controllers", "Danfoss"),
    ("Hackers Exploit Critical Flaw to Hijack Routers", ""),
    ("Researchers Fix Flaw Nobody Noticed", ""),
])
def test_advice_names_the_product_only_when_the_headline_does(title, product):
    from scripts.enrich import _product_in_headline
    assert _product_in_headline(title) == product


@pytest.mark.parametrize("text, device", [
    ("Apple has released updates to fix a zero-day flaw exploited in attacks against iOS devices.", "an iPhone or iPad"),
    ("Apple fixed a flaw in macOS that lets apps skip privacy checks.", "a Mac"),
    ("Apple patched the flaw in iOS 26.5 and macOS 26.5.", "an iPhone, iPad or Mac"),
])
def test_apple_advice_names_the_device(text, device):
    story = describe("Apple patches zero-day flaw exploited in attacks", text, "https://example.com/a", vendor_keywords={"Apple": ["Apple", "iOS"]})
    assert story["todo"] == f"If you use {device}, install the latest update."
