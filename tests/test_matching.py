"""Keywords match whole words. "rat" in "cyberattack" once tagged 136 stories as malware."""

import pytest
import yaml

from scripts.config import FEEDS_FILE
from scripts.enrich import places_in, terms_in
from scripts.matching import contains_any, labels_for


@pytest.mark.parametrize("text, terms, expected", [
    ("A cyberattack disrupted operations", ["RAT"], False),
    ("Two flaws were found", ["AWS"], False),
    ("The dispatch system", ["patch"], False),
    ("Enforce the source of each resource", ["RCE"], False),
    ("A remote access trojan (RAT) was used", ["RAT"], True),
    ("Several RATs were found", ["RAT"], True),
    ("Exploitation began", ["exploit*"], True),
    ("Supply-chain attack", ["supply chain attack"], True),
    ("Leaky AWS buckets", ["AWS"], True),
])
def test_whole_words(text, terms, expected):
    assert contains_any(text, terms) is expected


def test_the_real_configuration_does_not_repeat_the_old_mistakes():
    config = yaml.safe_load(FEEDS_FILE.read_text(encoding="utf-8"))
    text = "LG Energy Solution cyberattack disrupts operations. Two flaws were enforced at the source by laptops."
    assert labels_for(text, config["tag_keywords"]) == ["vulnerability"]  # "flaws" is right; malware and apt are not
    assert labels_for(text, config["vendor_keywords"]) == []


def test_places_are_names_not_look_alikes():
    assert places_in("Polish energy giants hit by cyberattacks") == ["PL"]
    assert places_in("How to polish your report for us") == []
    assert places_in("Banks across Latin America") == ["LATAM"]
    assert places_in("Germany and the EU warn") == ["DE"]  # Europe adds nothing beside a country


def test_glossary_terms_come_back_in_reading_order():
    assert terms_in("A zero-day lets ransomware gangs in") == ["zero-day", "ransomware"]
