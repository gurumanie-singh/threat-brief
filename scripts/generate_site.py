"""Build the website into docs/ from the stored stories.

  index.html               today's brief
  daily/YYYY-MM-DD.html    the brief for each past day
  articles/<id>.html       one page per story with something to add
  archive/index.html       every story, searchable
  404.html                 for links to stories that have expired
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import shutil
import sys
from datetime import datetime, timedelta, tzinfo
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from jinja2 import Environment, FileSystemLoader
from markupsafe import Markup, escape

from scripts import vulns
from scripts.brief import (
    WORDS_PER_MINUTE, Brief, build_brief, count_words, group_coverage, merge_reports, names_in_the_news, place_names, relate,
)
from scripts.config import DATA_DIR, DOCS_DIR, ROOT_DIR, TEMPLATES_DIR, VULNS_FILE, all_sites, get_settings, load_feeds_config
from scripts.enrich import describe, glossary, readable_date, term_pattern
from scripts.process_articles import load_records
from scripts.safety import POLICY, REPOSITORY
from scripts.topics import TOPICS
from scripts.utils import day_of, get_timezone, human_date, now_utc, to_utc, utc_string, write_json

logger = logging.getLogger(__name__)

STATIC_DIR = ROOT_DIR / "static"

SECTION_NOTES = {
    "fix-first": "Flaws that are under attack, and critical ones to patch before they are.",
    "big-stories": "The rest of the news, most important first.",
}


# ── Stories ──────────────────────────────────────────────────────────────


def load_stories(config: dict[str, Any], zone: tzinfo) -> tuple[list[dict[str, Any]], list[list[dict[str, Any]]]]:
    """Every stored article, grouped into stories. Returns (stories, groups)."""
    context = {
        "vuln_facts": vulns.load_cache(VULNS_FILE),
        "tag_keywords": config.get("tag_keywords") or {},
        "vendor_keywords": config.get("vendor_keywords") or {},
    }
    articles = []
    for record in load_records(all_sites(config)):
        try:
            details = describe(record["title"], record["text"], record["link"], stored_cves=record["cves"], **context)
        except Exception as exc:  # one odd story must not take the site down
            logger.warning("Left out %r: %s", record["title"][:60], exc)
            continue
        articles.append({
            **details, "id": record["id"], "source": record["source"], "link": record["link"],
            "raw_title": record["title"], "text": record["text"],
            "published": record["published"], "when": to_utc(record["published"]),
        })
    groups = group_coverage(articles)
    stories = [merge_reports(group, context) for group in groups]
    relate(stories)
    for story in stories:
        story["day"] = day_of(story["when"], zone)
        # A page exists only when it can say more than the brief already does.
        story["has_page"] = bool(
            story["kind"] == "news"
            and (story["cve_facts"] or story["more"] or len(story["sources"]) > 1 or story["related"])
        )
    return stories, groups


# ── Templates ────────────────────────────────────────────────────────────


def explain(text: str, terms: list[str], story_id: str) -> Markup:
    """Escape the text and make the first use of each glossary term tappable."""
    spots: list[tuple[int, int, str]] = []
    for term in terms:
        match = term_pattern(term).search(text or "")
        if match and not any(match.start() < end and start < match.end() for start, end, _ in spots):
            whole = _FLAW_ID.match(text, match.start())  # "CVE-2026-1234", not just "CVE"
            spots.append((match.start(), (whole or match).end(), term))
    pieces, position = [], 0
    for start, end, term in sorted(spots):
        pieces.append(headline(text[position:start]))
        pieces.append(Markup(
            '<button class="term" type="button" aria-expanded="false" aria-controls="notes-{}" data-term="{}">{}</button>'
        ).format(story_id, term, headline(text[start:end])))
        position = end
    pieces.append(headline((text or "")[position:]))
    return Markup("").join(pieces)


_FLAW_ID = re.compile(r"CVE-\d{4}-\d+")
_KEEP_TOGETHER = re.compile(r"\b(?:(?:zero|0)-(?:day|click)s?|iOS \d[\d.]*|CVE-\d{4}-\d+|[\d,.]+ (?:million|billion))\b", re.I)


def headline(text: str) -> Markup:
    """Escape text and stop "zero-day" or "2 million" from splitting across lines."""
    pieces, position = [], 0
    for match in _KEEP_TOGETHER.finditer(text):
        pieces += [escape(text[position:match.start()]), Markup('<span class="nb">{}</span>').format(match.group(0))]
        position = match.end()
    return Markup("").join(pieces + [escape(text[position:])])


_FIGURE = re.compile(r"(?<!out of )(?<![\w.-])\d[\d,]*(?:\.\d+)?(?: (?:million|billion))?(?![\w-])")


def figures(text: str) -> Markup:
    """Escape a fact and lift out its key number: "26.5 million users affected"."""
    pieces, position = [], 0
    for match in _FIGURE.finditer(text):
        pieces += [escape(text[position:match.start()]), Markup("<b>{}</b>").format(match.group(0))]
        position = match.end()
    return Markup("").join(pieces + [escape(text[position:])])


# Every kind of news has one colour, named here and defined in style.css.
TONES = {"flaws": "flaws", "breaches": "breaches", "attacks": "attacks", "scams": "attacks", "law": "law", "research": "research"}
KINDS = {"flaws": "Software flaw", "breaches": "Data breach", "attacks": "Attack", "scams": "Scam", "law": "Law", "research": "Research"}


def tone_of(story: dict[str, Any]) -> str:
    """The colour of a story. Red is kept for flaws that attackers use, or may be using."""
    return "alert" if story["topic"] == "flaws" and story["attacked"] else TONES[story["topic"]]


def as_used(term: str, story: dict[str, Any]) -> str:
    """The term as this story writes it, so a note matches the words it explains."""
    match = term_pattern(term).search(story["summary"]) or term_pattern(term).search(story["title"])
    return match.group(0) if match else term


def sentence_list(items: list[str]) -> str:
    items = [str(item) for item in items]
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1] if items else ""


def _affected(fact: dict[str, Any]) -> str:
    kev = fact.get("kev") or {}
    vendor, product = kev.get("vendor") or fact.get("vendor", ""), kev.get("product") or fact.get("product", "")
    if not product:
        return vendor or "Not stated"
    return product if not vendor or vendor.lower() in product.lower() else f"{vendor} {product}"


def _search_text(story: dict[str, Any]) -> str:
    """Extra words a reader might search for that are not already on the row."""
    from scripts.enrich import places
    names = [places()[code]["name"] for code in story["places"]]
    words = story["cves"][:12] + story["vendors"] + story["tags"] + names + [story["summary"]]
    return re.sub(r"\s+", " ", " ".join(words))[:420]


def _environment(site: dict[str, Any], zone: tzinfo) -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)), autoescape=True, trim_blocks=True, lstrip_blocks=True,
    )
    versions = {
        name: hashlib.sha256((STATIC_DIR / name).read_bytes()).hexdigest()[:8]
        for name in ("style.css", "theme.js", "app.js", "globe.js")
    }
    env.globals.update(
        site=site, glossary=glossary(), pace=WORDS_PER_MINUTE, policy=POLICY, repository=REPOSITORY,
        asset=lambda name: f"assets/{name}?v={versions[name]}",
    )

    def date_time(moment: datetime) -> str:
        local = moment.astimezone(zone)
        return f"{local.day} {local:%B, %H:%M %Z}"

    env.filters.update(
        explain=explain, headline=headline, as_used=as_used, sentence=sentence_list, human_date=human_date, date_time=date_time,
        iso=utc_string, readable=readable_date, word_count=count_words, affected=_affected,
        figures=figures, tone=tone_of, kind=lambda story: KINDS[story["topic"]],
        where=lambda story: ", ".join(place_names(story)), search_text=_search_text, weekday_name=lambda day: f"{datetime.strptime(day, '%Y-%m-%d'):%A}",
    )
    return env


# ── Pages ────────────────────────────────────────────────────────────────


def _key(title: str) -> str:
    return re.sub(r"[^a-z]+", "-", title.lower()).strip("-")


def _sections(brief: Brief) -> list[dict[str, Any]]:
    sections = []
    if brief.urgent:
        stories = [dict(s, style="full") for s in brief.urgent] + brief.urgent_more
        sections.append({"title": "Fix first", "tone": "alert", "stories": stories})
    if brief.main:
        sections.append({"title": "Big stories", "stories": [dict(s, style="full") for s in brief.main]})
    for group in brief.groups:
        sections.append(dict(
            group, tone=TONES[group["topics"][0]],
            equipment=brief.equipment if group["title"] == "Flaws and fixes" else None,
        ))
    for section in sections:
        section["key"] = _key(section["title"])
        section["note"] = SECTION_NOTES.get(section["key"], "")
        section["count"] = len(section["stories"]) + bool(section.get("equipment"))
    return sections


def _globe_places(brief: Brief) -> list[dict[str, Any]]:
    """One light per place, each pointing at its most important story."""
    by_id = {story["id"]: story for story in brief.stories}
    lights = []
    for place in brief.places:
        stories = [by_id[story_id] for story_id in place["stories"]]
        lead = max(stories, key=lambda s: (s["attacked"] == "yes", s["points"]))
        lights.append({
            "name": place["name"], "at": place["at"], "count": len(stories), "title": lead["title"],
            "story": f"s-{lead['id']}", "tone": tone_of(lead), "alert": lead["attacked"] == "yes",
        })
    return lights


def _window_text(brief: Brief) -> str:
    return "everything from the last 24 hours" if brief.hours <= 24 else f"everything from the last {brief.hours} hours"


def _write(path: Path, html: str) -> bool:
    """Write a page only when it changed, so commits stay small."""
    html = re.sub(r"\n\s*\n+", "\n", html).strip() + "\n"
    if path.exists() and path.read_text(encoding="utf-8") == html:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")
    return True


def _redirect(target: str, title: str) -> str:
    """For a report that was merged into another story's page."""
    return (
        f'<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{POLICY}"><title>{escape(title)}</title>\n'
        f'<meta http-equiv="refresh" content="0; url={escape(target)}"><link rel="canonical" href="{escape(target)}">\n'
        f'<meta name="robots" content="noindex"></head><body><a href="{escape(target)}">{escape(title)}</a></body></html>\n'
    )


def _copy_assets(site: dict[str, Any], docs: Path) -> None:
    shutil.copytree(STATIC_DIR, docs / "assets", dirs_exist_ok=True)
    manifest = {
        "name": site["title"], "short_name": site["title"], "description": site["description"],
        "start_url": "./index.html", "scope": "./", "display": "standalone",
        "background_color": "#000000", "theme_color": "#000000",
        "icons": [
            {"src": "assets/icon-192.png", "sizes": "192x192", "type": "image/png"},
            {"src": "assets/icon-512.png", "sizes": "512x512", "type": "image/png"},
            {"src": "assets/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
        ],
    }
    (docs / "manifest.webmanifest").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")


def _claim_domain(base_url: str, docs: Path) -> None:
    """GitHub Pages serves the site at its own domain when docs/CNAME names it.

    A file that is already there stays, because GitHub writes one when the domain is set by hand.
    """
    host = urlsplit(base_url).hostname or ""
    if host and not host.endswith(".github.io"):
        (docs / "CNAME").write_text(host + "\n", encoding="utf-8")


def _reporting_address(now: datetime, base_url: str) -> str:
    """security.txt (RFC 9116): where to report a security problem. It has to carry an end date."""
    months = now.year * 12 + now.month + 6  # the first of a month, so the file changes once a month and not on every run
    return (
        f"Contact: {REPOSITORY}/security/advisories/new\n"
        f"Expires: {(months - 1) // 12}-{(months - 1) % 12 + 1:02d}-01T00:00:00Z\n"
        f"Preferred-Languages: en\n"
        f"Policy: {REPOSITORY}/security/policy\n"
        + (f"Canonical: {base_url}/.well-known/security.txt\n" if base_url else "")
    )


def _remove_stale(folder: Path, keep: set[str]) -> int:
    stale = [page for page in folder.glob("*.html") if page.name not in keep]
    for page in stale:
        page.unlink()
    return len(stale)


def generate_site(now: datetime | None = None, docs: Path = DOCS_DIR) -> Brief:
    config = load_feeds_config()
    settings = get_settings(config)
    zone = get_timezone(settings["timezone"])
    now = now or now_utc()
    site = {
        "title": settings["site_title"], "description": settings["site_description"],
        "base_url": settings["site_base_url"], "sources": [feed["name"] for feed in config["feeds"]],
    }
    env = _environment(site, zone)
    stories, groups = load_stories(config, zone)
    docs.mkdir(parents=True, exist_ok=True)
    _copy_assets(site, docs)
    _claim_domain(site["base_url"], docs)
    (docs / ".nojekyll").touch()  # GitHub then serves the folder as it is, without running it through Jekyll
    (docs / ".well-known").mkdir(exist_ok=True)
    (docs / ".well-known" / "security.txt").write_text(_reporting_address(now, site["base_url"]), encoding="utf-8")

    news = [s for s in stories if s["kind"] == "news"]
    today = day_of(now, zone)
    days = sorted({s["day"] for s in news if s["day"] <= today}, reverse=True)
    minutes = settings["brief_minutes"]
    changed = 0

    # Today
    brief = build_brief(stories, now=now, max_minutes=minutes)
    earlier = [day for day in days if day < today]
    brief_page = env.get_template("brief.html")
    changed += _write(docs / "index.html", brief_page.render(
        root="", path="", here="today", past=False, day=today, brief=brief, sections=_sections(brief),
        globe_places=_globe_places(brief), window_text=_window_text(brief), previous_day=earlier[0] if earlier else None,
        names=names_in_the_news(groups, now - timedelta(days=7)),
    ))

    # Each day
    for day in days:
        of_day = [s for s in stories if s["day"] == day]
        day_brief = build_brief(of_day, now=max(s["when"] for s in of_day), max_minutes=minutes, whole_day=True)
        changed += _write(docs / "daily" / f"{day}.html", brief_page.render(
            root="../", path=f"daily/{day}.html", here="", past=True, day=day, brief=day_brief,
            sections=_sections(day_brief), globe_places=_globe_places(day_brief), window_text="", previous_day=None, names=[],
        ))

    # Each story, plus a pointer for every report merged into it
    pages: set[str] = set()
    story_page = env.get_template("story.html")
    for story in stories:
        target = f"{story['id']}.html"
        if story["has_page"]:
            pages.add(target)
            changed += _write(docs / "articles" / target, story_page.render(
                root="../", path=f"articles/{target}", here="", story=story,
            ))
        for report in story["reports"]:
            name = f"{report}.html"
            if name != target or not story["has_page"]:
                pages.add(name)
                changed += _write(docs / "articles" / name, _redirect(
                    target if story["has_page"] else story["link"], story["title"]))

    # Archive
    listing = [{"date": day, "stories": sorted(
        (s for s in news if s["day"] == day), key=lambda s: (-s["points"], -s["when"].timestamp())
    )} for day in days]
    changed += _write(docs / "archive" / "index.html", env.get_template("archive.html").render(
        root="../", path="archive/index.html", here="archive", days=listing, topics=list(TOPICS.items()), tones=TONES,
        total=sum(len(d["stories"]) for d in listing), retention=settings["max_retention_days"],
    ))
    # GitHub serves 404.html at any depth, so its links must be absolute.
    absolute = f"{site['base_url']}/" if site["base_url"] else "/"
    changed += _write(docs / "404.html", env.get_template("404.html").render(
        root=absolute, path="404.html", here="", retention=settings["max_retention_days"],
    ))

    removed = _remove_stale(docs / "articles", pages) + _remove_stale(docs / "daily", {f"{d}.html" for d in days})
    write_json(DATA_DIR / "last_updated.json", {"updated_at_iso": utc_string(now), "timezone": settings["timezone"]})
    logger.info("Site: %d stories, %d days, %d pages changed, %d removed", len(news), len(days), changed, removed)
    return brief


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    generate_site()


if __name__ == "__main__":
    sys.exit(main())
