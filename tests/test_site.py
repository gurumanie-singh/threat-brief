"""Build the whole site from a few stories and check what a visitor would meet."""

import re
from html.parser import HTMLParser

import pytest
from conftest import NOW, record

from scripts import generate_site, process_articles

ATTACK = "Hackers exploit critical Cisco firewall flaw in attacks"
SCRIPT = "Acme <script>alert(1)</script> breach exposes 2 million users"


@pytest.fixture
def site(workspace):
    process_articles.process(now=NOW, incoming=[
        record(ATTACK, text="Cisco released a patch for the zero-day flaw. It needs no login.", cves=["CVE-2026-1"]),
        record("Cisco Firewall Flaw Exploited in Attacks, Patch Now", source="The Hacker News", hours_ago=4,
               text="Cisco patched a critical firewall flaw that hackers exploit in attacks."),
        record(SCRIPT, hours_ago=3, text='Acme said "hello" <img src=x onerror=alert(1)> to 2 million users after the breach.'),
        record("Regional bank opens an office", hours_ago=40),
        record("Weekly Recap: Everything", hours_ago=5),
    ])
    docs = workspace / "docs"
    generate_site.generate_site(now=NOW, docs=docs)
    return docs


class Tags(HTMLParser):
    """Every tag on a page with its attributes, as a browser would see them."""

    def __init__(self, html):
        super().__init__()
        self.found = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.found.append((tag, dict(attrs)))

    def having(self, attribute, value):
        return [attributes for _, attributes in self.found if attributes.get(attribute) == value]


def read(path):
    return path.read_text(encoding="utf-8")


def test_every_internal_link_leads_somewhere(site):
    broken = []
    for page in site.rglob("*.html"):
        if page.name == "404.html":
            continue  # uses full addresses, because GitHub serves it at any depth
        for target in re.findall(r'(?:href|src)="([^"]+)"', read(page)):
            path = target.split("#")[0].split("?")[0]
            if path and not re.match(r"[a-z]+:", path) and not (page.parent / path).exists():
                broken.append((page.name, target))
    assert broken == []


def test_every_anchor_on_the_front_page_exists(site):
    html = read(site / "index.html")
    ids = set(re.findall(r'\bid="([^"]+)"', html))
    assert {a for a in re.findall(r'href="#([^"]+)"', html)} <= ids
    assert {a for a in re.findall(r'aria-controls="([^"]+)"', html)} <= ids


def test_feed_text_cannot_inject_markup(site):
    for page in site.rglob("*.html"):
        html = read(page)
        assert "<script>alert" not in html and "<img src=x" not in html


def test_only_our_own_scripts_can_run(site):
    for page in site.rglob("*.html"):
        tags = Tags(read(page))
        if tags.having("http-equiv", "refresh"):
            continue
        policy = tags.having("http-equiv", "Content-Security-Policy")[0]["content"]
        assert "default-src 'none'" in policy and "unsafe" not in policy
        # The policy blocks code and styles written into a page, so the page must not rely on any.
        for name, attributes in tags.found:
            assert not [a for a in attributes if a == "style" or a.startswith("on")]
            assert name != "style"
            if name == "script" and attributes.get("type") != "application/json":
                assert "assets/" in attributes["src"]


def test_a_page_reaches_no_other_site(site):
    for page in site.rglob("*.html"):
        policy = Tags(read(page)).having("http-equiv", "Content-Security-Policy")[0]["content"]
        sources = dict(rule.split(" ", 1) for rule in policy.split("; "))
        assert {value for rule, value in sources.items() if rule.endswith("-src")} == {"'none'", "'self'"}


def test_every_page_knows_the_front_page(site):
    # app.js asks for it from here, to replace the redirect that some browsers saved for it.
    for page in site.rglob("*.html"):
        tags = Tags(read(page))
        if page.name == "404.html" or tags.having("http-equiv", "refresh"):
            continue
        assert (page.parent / tags.having("class", "wordmark")[0]["href"]).resolve() == (site / "index.html").resolve()


def test_details_are_offered_only_when_there_are_some(site):
    html = read(site / "index.html")
    for story_id in re.findall(r'articles/(\w+)\.html">Details', html):
        page = read(site / "articles" / f"{story_id}.html")
        assert any(part in page for part in ("The flaw", "More from", "Related stories")) or page.count('rel="noopener"') > 3
    assert "Read full analysis" not in html


def test_merged_reports_keep_working_addresses(site):
    pages = [read(p) for p in (site / "articles").glob("*.html")]
    assert any('http-equiv="refresh"' in page for page in pages)


def test_archive_lists_news_only(site):
    html = read(site / "archive" / "index.html")
    assert "Regional bank opens an office" in html and "Weekly Recap" not in html


def test_a_second_build_changes_nothing_but_the_clock(site):
    before = {p: p.read_bytes() for p in site.rglob("*.html")}
    generate_site.generate_site(now=NOW, docs=site)
    assert before == {p: p.read_bytes() for p in site.rglob("*.html")}


def test_expired_pages_are_removed(site):
    stale = site / "articles" / "gone.html"
    stale.write_text("old")
    generate_site.generate_site(now=NOW, docs=site)
    assert not stale.exists()


def test_the_site_builds_with_no_stories(workspace):
    docs = workspace / "docs"
    generate_site.generate_site(now=NOW, docs=docs)
    assert "No stories yet" in read(docs / "index.html")


def test_a_flaw_id_stays_in_one_piece():
    marked = str(generate_site.explain("Tracked as CVE-2026-145459, it <b>runs</b> code.", ["CVE"], "abc"))
    assert '<span class="nb">CVE-2026-145459</span></button>' in marked and "&lt;b&gt;" in marked
