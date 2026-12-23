"""What a hacked feed, a hacked package or a careless edit could try, and what must happen instead."""

import gzip
import http.server
import re
import shutil
import sys
import threading
import time
from pathlib import Path

import pytest
from conftest import NOW, ROOT, record

from scripts import check_site, config, download, fetch_feeds, generate_site, process_articles, vulns
from scripts.enrich import describe
from scripts.safety import on_site, safe_link
from scripts.textclean import one_line, shorten

SITES = ["bleepingcomputer.com"]
FEED = {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/"}


# ── Links ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("link", [
    "javascript:alert(1)", "data:text/html,<script>alert(1)</script>", "//evil.example/a", "/news/a", "",
    "https://evil.example/", "https://bleepingcomputer.com.evil.example/", "https://bleepingcomputer.com@evil.example/",
    "https://evilbleepingcomputer.com/", "https://evil.example\\.bleepingcomputer.com/", "https://evil.example%2f.bleepingcomputer.com/",
    "https://www.bleepingcomputer.com:8443/", "https://user:pass@www.bleepingcomputer.com/", "https://www.bleepingcomputer.com:99999/",
    "https://www.bleepingcomputer.com\n.evil.example/", "https://www.bleepingсomputer.com/",  # a Cyrillic "с"
    "ftp://www.bleepingcomputer.com/", "https://[::1]/", "https://169.254.169.254/",
])
def test_a_story_cannot_link_anywhere_else(link):
    assert not on_site(link, SITES) and safe_link(link, SITES) == ""


def test_normal_links_are_kept_and_use_https():
    assert safe_link(" https://www.bleepingcomputer.com/news/a/?x=1 ", SITES) == "https://www.bleepingcomputer.com/news/a/?x=1"
    assert safe_link("http://www.bleepingcomputer.com/news/a/", SITES) == "https://www.bleepingcomputer.com/news/a/"


def test_a_feed_has_to_use_https(monkeypatch, tmp_path):
    (tmp_path / "feeds.yaml").write_text("feeds:\n  - name: Plain\n    url: http://example.com/feed\n")
    monkeypatch.setattr(config, "FEEDS_FILE", tmp_path / "feeds.yaml")
    with pytest.raises(ValueError, match="https://"):
        config.load_feeds_config()


# ── Text ─────────────────────────────────────────────────────────────────


def test_characters_that_hide_or_reverse_text_are_removed():
    assert one_line("Acme\u202egpj.exe &#8238;and\u200b &#xD800;more\x00\x1b[31m") == "Acmegpj.exe and \ufffdmore[31m"
    one_line("\ud800 half a character").encode("utf-8")  # would otherwise fail when the page is written


@pytest.mark.parametrize("piece", ["<", "<a", "<script", "<style>", "</", "&lt;", "&#", "<br ", "\n ", "Dr. A ", "The post ", "[ ", "\u0130<"])
def test_no_text_can_keep_the_update_busy(piece):
    started = time.monotonic()
    shorten(one_line(piece * (1_000_000 // len(piece))), 240)
    assert time.monotonic() - started < 6


@pytest.mark.parametrize("piece", [
    "a ", "1,234 ", "9", "CVE-2026-1 ", "critical ", "CVSS 9.8 ", "hackers exploit ", "flaw ", "no known ", "A.b-", "users ", "-", "CVSS",
    "unpatched ", "may have been ", "researchers ", "US ", "admin ", "data breach ", "patch ", "(", "'s ", "releases ", "a.",
])
def test_no_story_can_keep_the_update_busy(piece):
    text = (piece * 9000)[:9000]
    started = time.monotonic()
    try:
        describe(text[:240], text, "https://www.cisa.gov/news-events/ics-advisories/a")
    except Exception:
        pass  # load_stories leaves such a story out
    assert time.monotonic() - started < 3


def test_absurd_numbers_do_not_stop_the_site(workspace):
    process_articles.process(now=NOW, incoming=[
        record("Breach exposes " + "9" * 400 + " million users"), record("Breach exposes 1" + ",000" * 200 + " users"), record("Acme confirms a data breach"),
    ])
    assert generate_site.generate_site(now=NOW, docs=workspace / "docs").stories


# ── Feeds ────────────────────────────────────────────────────────────────


def entry(title="Acme patches a flaw", link="https://www.bleepingcomputer.com/news/a/", text="Acme fixed it."):
    return f"<item><title>{title}</title><link>{link}</link><description>{text}</description></item>"


def read(items, head=""):
    body = f'<?xml version="1.0"?>{head}<rss version="2.0"><channel><title>x</title>{items}</channel></rss>'
    return fetch_feeds.read_feed(body.encode(), FEED, NOW)


def test_a_hacked_feed_cannot_send_readers_elsewhere():
    items = entry("Update now", "https://bleepingcomputer.com.evil.example/") + entry("A real story")
    assert [r["title"] for r in read(items)] == ["A real story"]


def test_a_hacked_feed_cannot_rewrite_the_story_of_another_source():
    link = "https://www.cisa.gov/news-events/alerts/a"
    assert safe_link(link, config.sites_of(FEED)) == ""  # so it never reaches merge(), which goes by the link


def test_endless_titles_and_lists_are_cut():
    assert len(read(entry("long " * 50_000))[0]["title"]) <= 241
    many = "".join(entry(f"Story {n}", f"https://www.bleepingcomputer.com/{n}") for n in range(fetch_feeds.MAX_ENTRIES + 50))
    assert len(read(many)) == fetch_feeds.MAX_ENTRIES


def test_feeds_cannot_read_files_or_grow_in_memory(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("the-secret")
    head = f'<!DOCTYPE rss [<!ENTITY file SYSTEM "file://{secret}"><!ENTITY a "{"lol" * 40}">' + "".join(
        f'<!ENTITY {chr(98 + n)} "{f"&{chr(97 + n)};" * 12}">' for n in range(8)) + "]>"
    records = read(entry("Bomb &file; &i;") + entry("Fine", "https://www.bleepingcomputer.com/b"), head)
    assert not any("the-secret" in str(r) or len(str(r)) > 5000 for r in records)
    # feedparser takes plain bytes for the name of a file, and would open it.
    page = tmp_path / "local.xml"
    page.write_text(f"<rss><channel>{entry('From a local file')}</channel></rss>")
    assert fetch_feeds.read_feed(str(page).encode(), FEED, NOW) == []


@pytest.mark.parametrize("reader", ["import time; time.sleep(60)", "import os; os.abort()", "print('not a list of stories')"])
def test_a_feed_that_stops_its_reader_stops_nothing_else(monkeypatch, reader):
    monkeypatch.setattr(fetch_feeds, "download", lambda url, sites: b"")
    monkeypatch.setattr(fetch_feeds, "READ_SECONDS", 1)
    monkeypatch.setattr(fetch_feeds, "READER", [sys.executable, "-c", reader])
    started = time.monotonic()
    assert fetch_feeds.fetch_feed(FEED, NOW) == []
    assert time.monotonic() - started < 10


def test_one_source_cannot_push_out_the_others():
    flood = [record(f"Hackers exploit critical flaw {n} in attacks", source="Hacked") for n in range(300)]
    others = [record(f"Quiet news {n}", source="CISA") for n in range(30)]
    kept = process_articles.apply_daily_limit({"2026-12-22": flood + others}, 80, lambda r: "critical" in r["title"])["2026-12-22"]
    assert sum(r["source"] == "CISA" for r in kept) == 30 and sum(r["source"] == "Hacked" for r in kept) == 40


def test_stored_stories_are_checked_again(workspace):
    process_articles.write_json(process_articles.DAYS_DIR / "2026-12-22.json", [
        record("Fine"), record("Elsewhere", link="https://evil.example/a"), {**record("Bad id"), "id": "../../index"}, "not a story", {"id": 1},
    ])
    assert [r["title"] for r in process_articles.load_records(SITES)] == ["Fine"]


def test_official_records_are_cleaned_too():
    hostile = {"vendor": "<b>Acme</b>\u202e", "product": "x" * 5000}
    facts = vulns.parse_cve_record({"containers": {"cna": {"affected": [hostile]}}})
    assert facts["vendor"] == "Acme" and len(facts["product"]) == 80
    listed = vulns.parse_kev({"vulnerabilities": [{"cveID": "CVE-2026-1", "vendorProject": None, "dueDate": "<script>"}]})
    assert listed["CVE-2026-1"]["due"] == "" and listed["CVE-2026-1"]["vendor"] == ""


# ── Downloads ────────────────────────────────────────────────────────────


class Site(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        zipped = self.path == "/bomb"
        self.send_response(302 if self.path == "/away" else 200)
        if self.path == "/away":
            self.send_header("Location", "http://169.254.169.254/latest/")
        if zipped:
            self.send_header("Content-Encoding", "gzip")
        self.end_headers()
        try:
            if zipped:
                self.wfile.write(gzip.compress(b"0" * 60_000_000))
            elif self.path == "/slow":
                for _ in range(200):
                    self.wfile.write(b".")
                    self.wfile.flush()
                    time.sleep(0.05)
            else:
                self.wfile.write(b"hello" if self.path == "/ok" else b"0" * 2_000_000)
        except OSError:
            pass


@pytest.fixture
def site(monkeypatch):
    """A real web server on this machine. The rules are the real ones, except that its own address counts as https."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    here = f"http://127.0.0.1:{server.server_port}/"
    monkeypatch.setattr(download, "on_site", lambda url, sites: url.startswith(here) or on_site(url, sites))
    yield here
    server.shutdown()


def test_downloads_have_limits(site):
    assert download.download(site + "ok", SITES) == b"hello"
    for page, reason in {"away": "redirected to 169.254.169.254", "big": "larger than", "bomb": "larger than"}.items():
        with pytest.raises(download.Refused, match=reason):
            download.download(site + page, SITES, limit=1_000_000)
    started = time.monotonic()
    with pytest.raises(download.Refused, match="took longer"):
        download.download(site + "slow", SITES, seconds=0.5)
    assert time.monotonic() - started < 3


@pytest.mark.parametrize("address", ["http://www.bleepingcomputer.com/feed/", "https://evil.example/feed", "file:///etc/passwd", "/etc/passwd"])
def test_only_named_sites_are_downloaded_from(address):
    with pytest.raises(download.Refused, match="not an https address"):
        download.download(address, SITES)


# ── The gate before publishing ───────────────────────────────────────────


@pytest.fixture(scope="module")
def finished(tmp_path_factory):
    """A complete build, made once and copied for every attack on it."""
    folder = tmp_path_factory.mktemp("built")
    with pytest.MonkeyPatch.context() as patch:
        for name, value in {"DATA_DIR": folder / "data", "DAYS_DIR": folder / "data" / "days", "IMPORT_DIR": folder / "data" / "import",
                            "VULNS_FILE": folder / "data" / "vulns.json"}.items():
            for module in (process_articles, generate_site):
                patch.setattr(module, name, value, raising=False)
        patch.setattr(vulns, "fetch_json", lambda url: {})
        process_articles.process(now=NOW, incoming=[
            record("Hackers exploit critical Cisco firewall flaw in attacks", text="Cisco released a patch for the zero-day flaw.", cves=["CVE-2026-1111"]),
            record("Cisco Firewall Flaw Exploited in Attacks, Patch Now", source="The Hacker News", link="https://thehackernews.com/a", hours_ago=4,
                   text="Cisco patched a critical firewall flaw that hackers exploit in attacks."),
            record("Regional bank opens an office", hours_ago=40),
        ])
        generate_site.generate_site(now=NOW, docs=folder / "docs")
    return folder


@pytest.fixture
def built(finished, tmp_path):
    shutil.copytree(finished, tmp_path / "copy")
    return tmp_path / "copy"


def test_our_own_pages_pass(built):
    assert check_site.check(built) == []
    assert any('http-equiv="refresh"' in p.read_text() for p in (built / "docs" / "articles").glob("*.html"))


@pytest.mark.parametrize("extra", [
    "<script>alert(1)</script>", '<script src="https://evil.example/x.js"></script>', '<script src="articles/x.html"></script>',
    "<img src=x onerror=alert(1)>", '<p onclick="x()">x</p>', '<p style="position:fixed">x</p>', "<iframe></iframe>", '<base href="https://evil.example/">',
    '<a href="https://evil.example/">x</a>', '<a href="//evil.example/">x</a>', '<a href="javascript:alert(1)">x</a>', '<a href="JaVaScRiPt:alert(1)">x</a>',
    '<a href="https://evil.example\\.bleepingcomputer.com/">x</a>', '<a href="missing.html">x</a>', '<a href="../../data/vulns.json">x</a>',
    '<meta http-equiv="refresh" content="0; url=https://evil.example/">', '<meta http-equiv="refresh" content="0;url=https://evil.example/">',
    '<link rel="stylesheet" href="https://evil.example/x.css">', '<form action="https://evil.example/"></form>', "<!--><script src=x></script>-->",
    '<svg><a xlink:href="https://evil.example/"></a></svg>', "<object></object>", '<a href="#x" href="https://evil.example/">x</a>', "<scr\0ipt>", "<?php ?>",
    # Browsers end a script at "</script/", and some parsers do not. What follows would then go unseen.
    '<script type="application/json">{}</x></script/><a href="https://evil.example/">x</a>', '<script type="application/json">{}</script ><p>',
    '<script type="application/json">{}', '<script type="application/json"><!--<script></script>', "tricky\u202etext",
])
def test_a_page_with_anything_foreign_is_not_published(built, extra):
    page = built / "docs" / "index.html"
    page.write_text(page.read_text().replace("</main>", f"{extra}</main>"))
    assert check_site.check(built)


def change(path, old, new):
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new, 1))


@pytest.mark.parametrize("attack", [
    lambda docs, data: change(docs / "index.html", "script-src 'self'", "script-src *"),
    lambda docs, data: change(docs / "index.html", '<meta charset="utf-8">', '<script src="x"></script><meta charset="utf-8">'),
    lambda docs, data: change(docs / "assets" / "app.js", "use strict", "use strict; /* one byte more */"),
    lambda docs, data: (docs / "assets" / "extra.js").write_text("alert(1)"),
    lambda docs, data: (docs / "assets" / "app.js").unlink(),
    lambda docs, data: (docs / "login.html").write_text((docs / "index.html").read_text()),
    lambda docs, data: (docs / "articles" / "evil.html").write_text("x"),
    lambda docs, data: (docs / "CNAME").write_text("evil.example\n"),
    lambda docs, data: (docs / "index.html").unlink(),
    lambda docs, data: (docs / "404.html").unlink() or (docs / "404.html").symlink_to("/etc/passwd"),
    lambda docs, data: (docs / "index.html").write_text("x" * (check_site.MAX_BYTES + 1)),
    lambda docs, data: (docs / "index.html").write_bytes(b"\xff\xfe<"),
    lambda docs, data: change(docs / ".well-known" / "security.txt", "github.com", "evil.example"),
    lambda docs, data: change(docs / "manifest.webmanifest", "./index.html", "https://evil.example/"),
    lambda docs, data: (data / "vulns.json").write_text("{"),
    lambda docs, data: (data / "run.sh").write_text("x"),
])
def test_a_changed_build_is_not_published(built, attack):
    attack(built / "docs", built / "data")
    assert check_site.check(built)


def test_the_gate_reads_the_same_settings_as_the_site():
    loaded = config.load_feeds_config()
    sites, home = check_site.settings((ROOT / "feeds.yaml").read_text(encoding="utf-8"))
    own = {config.host_of(feed).removeprefix("www.") for feed in loaded["feeds"]}
    assert sites == set(config.all_sites(loaded)) | own and home == config.get_settings(loaded)["site_base_url"]


def test_the_gate_needs_nothing_installed():
    for name in ("check_site", "safety"):
        source = (ROOT / "scripts" / f"{name}.py").read_text(encoding="utf-8")
        for module in re.findall(r"^(?:from|import) ([\w.]+)", source, re.M):
            assert module in {"__future__", "json", "re", "sys", "typing", "html.parser", "pathlib", "urllib.parse", "scripts.safety"}


# ── The automation on GitHub ─────────────────────────────────────────────

WORKFLOWS = {path.name: path.read_text(encoding="utf-8") for path in Path(ROOT, ".github", "workflows").glob("*.yml")}


@pytest.mark.parametrize("name", WORKFLOWS)
def test_workflows_start_without_any_rights_and_use_fixed_versions(name):
    text = WORKFLOWS[name]
    assert re.search(r"^permissions: \{\}$", text, re.M)
    for used in re.findall(r"uses: (\S+)", text):
        assert used.startswith("$/") or re.search(r"@[0-9a-f]{40}$", used), used
    for command in re.findall(r"pip install .*", text):
        assert "--require-hashes" in command


def test_only_the_publishing_job_may_write_and_it_installs_nothing():
    for name, text in WORKFLOWS.items():
        jobs = re.split(r"^  (?=[\w-]+:$)", text.split("\njobs:\n")[1], flags=re.M)
        for job in jobs:
            if "contents: write" in job:
                assert "pip install" not in job and "run_hourly" not in job and "secrets." not in job, name
                assert "publish.yml" in job or name == "publish.yml"
