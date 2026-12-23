"""Reading a feed: real dates, clean text, and one bad feed never stops the rest."""

from datetime import datetime, timezone

from scripts import fetch_feeds

FEED = """<?xml version="1.0"?><rss version="2.0"><channel><title>T</title>
<item><title>Acme&amp;#8217;s breach &amp;amp; more</title><link>https://example.com/a</link>
<pubDate>Tue, 22 Dec 2026 17:30:00 +0530</pubDate><description>&lt;p&gt;Acme lost files.&lt;/p&gt;</description></item>
<item><title>Bad link</title><link>javascript:alert(1)</link><description>x</description></item>
<item><title>From the future</title><link>https://example.com/b</link>
<pubDate>Fri, 01 Jan 2027 00:00:00 +0000</pubDate><description>Later than now.</description></item>
</channel></rss>"""
NOW = datetime(2026, 12, 22, 18, tzinfo=timezone.utc)


def test_reads_a_feed(tmp_path):
    path = tmp_path / "feed.xml"
    path.write_text(FEED)
    first, second = fetch_feeds.fetch_feed({"name": "T", "url": str(path)}, NOW)
    assert first["title"] == "Acme’s breach & more" and first["text"] == "Acme lost files."
    assert first["published"] == "2026-12-22T12:00:00Z"
    assert second["published"] == "2026-12-22T18:00:00Z"  # a clock that runs fast cannot pin a story to the top


def test_a_broken_feed_does_not_stop_the_others(tmp_path, monkeypatch):
    good = tmp_path / "good.xml"
    good.write_text(FEED)
    bad = tmp_path / "bad.xml"
    bad.write_text("<html>Down for maintenance</html>")
    feeds = [{"name": "Bad", "url": str(bad)}, {"name": "Good", "url": str(good)}]
    assert {r["source"] for r in fetch_feeds.fetch_all_feeds({"feeds": feeds})} == {"Good"}


def test_the_feed_check_prints_what_readers_see(tmp_path, monkeypatch, capsys):
    path = tmp_path / "feed.xml"
    path.write_text(FEED)
    monkeypatch.setattr(fetch_feeds, "load_feeds_config", lambda: {"feeds": [{"name": "T", "url": str(path)}]})
    fetch_feeds.main()
    assert "Acme’s breach & more" in capsys.readouterr().out
