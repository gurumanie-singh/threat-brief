"""One colour per kind of news, readable in both themes, and never the only clue."""

import re

import pytest
from conftest import NOW, record

from scripts import generate_site, process_articles
from scripts.config import ROOT_DIR
from scripts.generate_site import KINDS, TONES, figures, tone_of
from scripts.topics import TOPICS

CSS = (ROOT_DIR / "static" / "style.css").read_text(encoding="utf-8")


def colours(selector):
    block = CSS[CSS.index(selector + " {\n  --bg"):]
    return dict(re.findall(r"--([\w-]+): (#[0-9a-f]{3,6});", block[:block.index("}")]))


def contrast(one, two):
    def light(colour):
        colour = colour.lstrip("#")
        colour = "".join(c * 2 for c in colour) if len(colour) == 3 else colour
        parts = [int(colour[i:i + 2], 16) / 255 for i in (0, 2, 4)]
        parts = [p / 12.92 if p <= 0.04045 else ((p + 0.055) / 1.055) ** 2.4 for p in parts]
        return 0.2126 * parts[0] + 0.7152 * parts[1] + 0.0722 * parts[2]

    high, low = sorted((light(one), light(two)), reverse=True)
    return (high + 0.05) / (low + 0.05)


@pytest.mark.parametrize("theme", [":root", ':root[data-theme="light"]'])
def test_every_colour_is_readable_on_its_background(theme):
    palette = colours(theme)
    for name in ("ink", "ink-2", "ink-3", "alert", *set(TONES.values())):
        assert contrast(palette[name], palette["bg"]) >= 4.5, name
    assert contrast(palette["ink-2"], palette["bg"]) >= 7  # the text people actually read


def test_every_topic_has_a_colour_and_a_name():
    assert set(TONES) == set(KINDS) == set(TOPICS)
    for tone in {*TONES.values(), "alert"}:
        assert f'[data-tone="{tone}"]' in CSS


def test_red_is_kept_for_flaws_under_attack():
    assert tone_of({"topic": "flaws", "attacked": "yes"}) == "alert"
    assert tone_of({"topic": "flaws", "attacked": "suspected"}) == "alert"
    assert tone_of({"topic": "flaws", "attacked": ""}) == "flaws"
    assert tone_of({"topic": "breaches", "attacked": "yes"}) == "breaches"


@pytest.mark.parametrize("text, shown", [
    ("More than 26.5 million users affected.", "More than <b>26.5 million</b> users affected."),
    ("Severity: up to 9.8 out of 10.", "Severity: up to <b>9.8</b> out of 10."),
    ("65,000 patients affected.", "<b>65,000</b> patients affected."),
    ("Hits 7-Zip and Log4j <b>.", "Hits 7-Zip and Log4j &lt;b&gt;."),
])
def test_key_numbers_stand_out(text, shown):
    assert str(figures(text)) == shown


@pytest.fixture
def front(workspace):
    process_articles.process(now=NOW, incoming=[
        record("Hackers exploit critical Cisco firewall flaw in attacks", text="Cisco released a patch for the flaw."),
        record("Libyan telecom confirms data breach affecting 2 million users", hours_ago=3, text="The Libyan operator said files were copied."),
        record("Polish airline data breach exposes 3 million passengers", hours_ago=4, text="The Polish carrier said records were stolen."),
    ])
    generate_site.generate_site(now=NOW, docs=workspace / "docs")
    return workspace / "docs"


def test_stories_say_what_and_where_in_words(front):
    html = (front / "index.html").read_text(encoding="utf-8")
    assert re.search(r'<span class="topic">Data breach</span><span>Libya</span>', html)
    assert re.search(r'<span class="topic">Data breach</span><span>Poland</span>', html)
    assert 'data-tone="alert"' in html and 'data-tone="breaches"' in html


def test_the_same_advice_is_given_once(front):
    html = (front / "index.html").read_text(encoding="utf-8")
    assert html.count("be wary of calls and emails") == 1


@pytest.mark.parametrize("address, claimed", [
    ("https://news.example.com", "news.example.com\n"),
    ("https://someone.github.io/threat-brief", None),
    ("", None),
])
def test_a_custom_domain_is_claimed_from_the_settings(tmp_path, address, claimed):
    generate_site._claim_domain(address, tmp_path)
    file = tmp_path / "CNAME"
    assert (file.read_text() if file.exists() else None) == claimed


def test_a_domain_set_by_hand_survives_an_update(tmp_path):
    (tmp_path / "CNAME").write_text("mine.example.org")
    generate_site._claim_domain("https://someone.github.io/threat-brief", tmp_path)
    assert (tmp_path / "CNAME").read_text() == "mine.example.org"
