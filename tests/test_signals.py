"""Claims shown to readers must be backed by the wording."""

import pytest

from scripts.signals import abilities, exploitation, fix_status, people_affected
from scripts.topics import kind_of, topic_for


@pytest.mark.parametrize("title, status", [
    ("Hackers exploit critical FortiWeb flaw to create rogue admin accounts", "yes"),
    ("Hackers Exploited CVSS 10.0 Hex.pm RCE Flaw to Compromise Servers", "yes"),
    ("Cisco warns of max severity firewall flaw exploited in attacks", "yes"),
    ("Apple Patches iPhone Zero-Day Suspected of Exploitation in Targeted Attacks", "suspected"),
    ("No evidence that the flaw was exploited in attacks", ""),
    ("The bug could be exploited to run code", ""),
    ("Researchers demonstrate a new attack on smart locks", ""),
])
def test_exploitation(title, status):
    assert exploitation(title, "") == status


@pytest.mark.parametrize("text, status", [
    ("Unpatched Cacti zero-day flaw lets attackers in", "none"),
    ("Hackers target unpatched servers after the vendor patched the flaw", "available"),
    ("Acme released an emergency patch for the bug", "available"),
    ("Acme was breached", ""),
])
def test_fix_status(text, status):
    assert fix_status(text, "") == status


def test_people_affected_reads_the_largest_group():
    assert people_affected("The breach exposed data of 26.5 million users.") == (26_500_000, "26.5 million users")
    assert people_affected("Hackers stole records of more than 1 million accounts.")[1] == "more than 1 million accounts"
    assert people_affected("The company has 26.5 million users.") is None  # nothing happened to them


def test_abilities():
    assert abilities("Unauthenticated remote code execution") == ["run_code", "no_login"]


@pytest.mark.parametrize("title, kind", [
    ("[Virtual Event] Cybersecurity Outlook 2027", "promo"),
    ("Weekly Recap: Zero-Days, Worms and More", "roundup"),
    ("How to Keep Your Security Picture Current When Attackers Move at AI Speed", "column"),
    ("Agentic Attack on German Engine Diagnostics Rapidly Infects Supply Chain", "news"),
    ("Allstate blames service disruptions on AI-driven cyberattacks", "news"),
])
def test_news_is_kept_apart_from_everything_else(title, kind):
    assert kind_of(title, "") == kind


def test_topics():
    assert topic_for("AGCO cyberattack disrupts manufacturing", "") == "attacks"
    assert topic_for("Yazio data breach exposes personal data of 26.5 million users", "") == "breaches"
    assert topic_for("Two arrested over ransomware attacks", "") == "law"
    assert topic_for("Citrix patches six critical NetScaler flaws", "") == "flaws"
