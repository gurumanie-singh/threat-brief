"""Build the daily brief: one ordered set of stories that fits in ten minutes.

    articles -> group duplicate coverage -> rank -> fit to the reading time

The site and the email both read from here, so they always agree.
"""

from __future__ import annotations

import logging
import math
import re
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from scripts.enrich import describe, facts_for_headline, importance, name_products, places
from scripts.topics import TOPICS

logger = logging.getLogger(__name__)

WORDS_PER_MINUTE = 200  # A little slower than average, because the subject is technical.

# ── Grouping the same story from different sources ───────────────────────

_STOP = frozenset(
    "a an the and or but in on at to for of is are was were be been being has have had do does did "
    "will would shall should may might can could this that these those with from by as not no its it "
    "they them their new now how what who where when why which all also into over more than about "
    "after before between through during says said via using used use user users up out off two three "
    "hacker hack attacker attack attacks exploit flaw vulnerability critical security cyber warn "
    "threat actor company customer million data information system software report researcher "
    "disclose confirm release affect impact allow lead including one first".split()
)
_WORD = re.compile(r"[a-z0-9][a-z0-9.\-+]*[a-z0-9]|[a-z0-9]")


def _stem(word: str) -> str:
    word = re.sub(r"'s$|’s$", "", word)
    if len(word) > 6 and word.endswith("ing"):
        return word[:-3]
    if len(word) > 5 and word.endswith("ies"):
        return word[:-3] + "y"
    if len(word) > 5 and word.endswith("ed"):
        return word[:-2]
    if len(word) > 5 and re.search(r"(?:ch|sh|x|ss)es$", word):
        return word[:-2]
    if len(word) > 3 and word.endswith("s") and not word.endswith("ss"):
        return word[:-1]
    return word


# Every outlet writes Microsoft's monthly patch day differently, so give it one shared word.
_PATCH_DAY = re.compile(
    r"patch tuesday|microsoft\b.{0,40}\b(?:patches|fixes|closes?)\b.{0,30}\b[\d,]{3,}\+? ?(?:security |patch )?(?:flaws|vulnerabilities|fixes)",
    re.I | re.S,
)


def _plain(text: str) -> str:
    """Lower case without accents, so that Nestlé and Nestle are one name."""
    split = unicodedata.normalize("NFKD", text.lower().replace("’", "'"))
    return "".join(c for c in split if not unicodedata.combining(c))


def _tokens(text: str) -> list[str]:
    words = (_stem(w) for w in _WORD.findall(_plain(text)))
    kept = [w for w in words if len(w) > 2 and w not in _STOP]
    return kept + ["~patchday"] * 4 if _PATCH_DAY.search(text) else kept


class _Similarity:
    """Compares stories by their distinctive words, so "Tauron" counts for more than "breach"."""

    def __init__(self, stories: list[dict[str, Any]]) -> None:
        self.bags = []
        document_count: Counter[str] = Counter()
        for story in stories:
            bag = Counter()
            for token in _tokens(story["title"]):
                bag[token] += 2
            for token in _tokens(story["summary"]):
                bag[token] += 1
            self.bags.append(bag)
            document_count.update(bag.keys())
        total = max(len(stories), 1)
        self.weight = {t: math.log((total + 1) / (n + 0.5)) for t, n in document_count.items()}
        self.norms = [
            math.sqrt(sum((c * self.weight[t]) ** 2 for t, c in bag.items())) or 1.0 for bag in self.bags
        ]

    def between(self, a: int, b: int) -> float:
        first, second = self.bags[a], self.bags[b]
        if len(first) > len(second):
            first, second = second, first
        dot = sum(c * second[t] * self.weight[t] ** 2 for t, c in first.items() if t in second)
        return dot / (self.norms[a] * self.norms[b])


# Two reports are one story when they are alike overall, or somewhat alike and
# both headlines carry the same rare name ("SonicWall", but not "Microsoft").
ALIKE, ALIKE_WITH_RARE_NAME, ALIKE_WHEN_ATTACKED = 0.36, 0.30, 0.27
ALIKE_ON_AVERAGE = 0.2  # to a whole group, when only one of its reports is a close match
UNCOMMON, RARE = 12, 5  # headlines per month that use the word
MAX_GAP = timedelta(hours=60)


# "CISA Flags 21 Flaws..." covers many products, so it never folds into a story about one.
_NOTICE = re.compile(r"^CISA (?:adds|flags|warns of) (?:\w+ )?(?:\d+|two|three|four|five|six|seven|eight|nine|ten)\b", re.I)


def _family(story: dict[str, Any]) -> str:
    """Breaches, attacks and scams blur together; a court case or a flaw does not."""
    return "incident" if story["topic"] in ("breaches", "attacks", "scams") else story["topic"]


def group_coverage(stories: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Group reports of the same event. Each group is ordered newest first."""
    compare = _Similarity(stories)
    headline_words = [set(_tokens(s["title"])) for s in stories]
    frequency = Counter(word for words in headline_words for word in words)
    order = sorted(range(len(stories)), key=lambda i: stories[i]["published"])
    groups: list[list[int]] = []

    def match(index: int, member: int) -> float:
        """Similarity when the pair passes the bar, otherwise 0."""
        a, b = stories[index], stories[member]
        if bool(_NOTICE.search(a["raw_title"])) != bool(_NOTICE.search(b["raw_title"])):
            return 0.0
        score = compare.between(index, member)
        shared_cves = set(a["cves"]) & set(b["cves"])
        if shared_cves and len(a["cves"]) <= 4 and len(b["cves"]) <= 4:
            score += 0.25
        shared_words = headline_words[index] & headline_words[member]
        rarest = min((frequency[w] for w in shared_words), default=10**6)
        if score >= ALIKE and (rarest <= UNCOMMON or shared_cves):
            return score
        if score >= ALIKE_WITH_RARE_NAME and rarest <= RARE and _family(a) == _family(b):
            return score
        # The same named flaw, under attack, within a day and a half: one story.
        if (
            score >= ALIKE_WHEN_ATTACKED and rarest <= UNCOMMON
            and a["attacked"] == b["attacked"] == "yes"
            and abs(a["when"] - b["when"]) <= timedelta(hours=36)
        ):
            return score
        return 0.0

    for index in order:
        story = stories[index]
        best_group, best_score = None, 0.0
        for group in groups:
            newest = stories[group[-1]]
            if story["when"] - newest["when"] > MAX_GAP:
                continue
            if story["kind"] != newest["kind"] or story["ics"] or newest["ics"]:
                continue
            scores = [match(index, member) for member in group]
            # At least half the group must match, so one loose link cannot join two events.
            # One close match is enough when the rest of the group is also about the same names.
            matches = sum(1 for value in scores if value)
            if matches * 2 < len(scores) and not (
                max(scores) >= ALIKE
                and sum(compare.between(index, member) for member in group) / len(group) >= ALIKE_ON_AVERAGE
                and any(frequency[w] <= UNCOMMON for w in set.intersection(
                    headline_words[index], *(headline_words[member] for member in group)))
            ):
                continue
            if max(scores) > best_score:
                best_group, best_score = group, max(scores)
        if best_group is not None:
            best_group.append(index)
        else:
            groups.append([index])

    return [[stories[i] for i in reversed(group)] for group in groups]


# ── Names that keep coming up ────────────────────────────────────────────

_CAPITALISED = re.compile(r"(?<![\w.])([A-Z0-9][\w.\-]*[A-Za-z][\w\-]*)")
_NOT_NAMES = frozenset(
    "AI API APIs CVE CVEs CVSS KEV RCE MFA SSO VPN IT ID IDs CEO CISO CISOs SOC CI CD OT ICS PoC HTTP HTTPS JSON SQL "
    "UEFI PQC KYC PDF URL DNS IP TV PC PCs SMS CLI SaaS CDN CDNs LLM LLMs MCP CEOs DDoS USB QR SIM SIMs GPU VM VMs "
    "Monday Tuesday Wednesday Thursday Friday Saturday Sunday January February March April May June July August "
    "September October November December Cybersecurity Infrastructure Security Agency Known Exploited "
    "Vulnerabilities Department Group Team Research Researchers Threat Intelligence Cloud Server Service "
    "Services Internet Web Remote Code Patch Update Data CISA FBI NSA NIST US UK EU U.S U.K DOJ The New Black "
    "Services App Store Google Microsoft Windows Linux Apple Android Java Python Rust Chrome".split()
)


def _name_lexicon(stories: list[dict[str, Any]]) -> set[str]:
    """Words the feeds only ever write with a capital, judged from running text."""
    capital: Counter[str] = Counter()
    lowercase: Counter[str] = Counter()
    for story in stories:
        for sentence in re.split(r"(?<=[.!?])\s+", story["summary"]):
            words = sentence.split()
            for word in words[1:]:  # The first word is capitalised anyway.
                bare = word.strip("\"'“”‘’()[],.:;!?").removesuffix("'s").removesuffix("’s")
                if not bare:
                    continue
                if _CAPITALISED.fullmatch(bare):
                    capital[bare] += 1
                elif bare.islower():
                    lowercase[bare] += 1
    place_words = {w for place in places().values() for name in place["words"] for w in name.split()}
    return {
        name for name, count in capital.items()
        if len(name) > 2 and name not in _NOT_NAMES and name not in place_words
        and not re.search(r"-[a-z]|^KB\d|^\d+$", name)  # "AI-powered", "KB5135566"
        and lowercase[name.lower()] <= count * 0.1
    }


def names_in_the_news(
    groups: list[list[dict[str, Any]]], since: datetime, *, at_least: int = 3, limit: int = 8
) -> list[dict[str, Any]]:
    """Products, companies and gangs that appear in several separate stories."""
    spelling: dict[str, Counter[str]] = defaultdict(Counter)
    lexicon = _name_lexicon([s for group in groups for s in group if not s["ics"]])
    counts: Counter[str] = Counter()
    for group in groups:
        if group[0]["when"] < since or group[0]["kind"] != "news" or group[0]["ics"]:
            continue
        words: dict[str, str] = {}
        for story in group:
            for word in re.findall(r"[\w.\-]+", story["title"] + " " + story["summary"]):
                word = word.strip(".-")
                if word in lexicon:
                    words.setdefault(word.lower(), word)  # ARTEX and Artex are one name
        counts.update(words.keys())
        for key, word in words.items():
            spelling[key][word] += 1
    named = {spelling[key].most_common(1)[0][0]: count for key, count in counts.items()}
    ranked = sorted(named.items(), key=lambda item: (-item[1], item[0].lower()))
    return [{"name": name, "count": count} for name, count in ranked if count >= at_least][:limit]


def relate(stories: list[dict[str, Any]], limit: int = 3) -> None:
    """Give each story up to three others about the same thing."""
    compare = _Similarity(stories)
    words = [set(_tokens(s["title"])) for s in stories]
    frequency = Counter(word for group in words for word in group)
    users: dict[str, list[int]] = defaultdict(list)
    for index, group in enumerate(words):
        for word in group:
            if 1 < frequency[word] <= UNCOMMON:
                users[word].append(index)
    for index, story in enumerate(stories):
        nearby = {other for word in words[index] for other in users.get(word, ())} - {index}
        ranked = sorted(((compare.between(index, other), other) for other in nearby), reverse=True)
        story["related"] = [
            stories[other] for score, other in ranked
            if score >= 0.16 and stories[other]["kind"] == "news"
        ][:limit]


# ── From a group of reports to one story ─────────────────────────────────

_ACRONYM = re.compile(r"\b[A-Z]{2,}[a-z]?\b|\b[\w]+-\d[\w\-]*\b")


def _headline_difficulty(story: dict[str, Any]) -> float:
    """Lower is easier to read. Used to pick the clearest of several headlines."""
    title = story["title"]
    return len(title) / 25 + 1.5 * len(_ACRONYM.findall(title)) + (3 if len(story["summary"]) < 60 else 0)


def _off_topic(story: dict[str, Any], group: list[dict[str, Any]]) -> float:
    """How far a summary strays from what the headlines agree on: 0 (not at all) to 1."""
    counts = Counter(word for report in group for word in set(_tokens(report["title"])))
    agreed = {word for word, count in counts.items() if count > 1 and count * 2 >= len(group)}
    return 1 - len(agreed & set(_tokens(story["summary"]))) / len(agreed) if agreed else 0.0


def merge_reports(group: list[dict[str, Any]], context: dict[str, Any]) -> dict[str, Any]:
    """One story from one or more reports, keeping every source."""
    lead = min(group, key=lambda report: _headline_difficulty(report) + 3 * _off_topic(report, group))
    others = [report for report in group if report is not lead]
    if others:
        combined = "\n\n".join([lead["text"]] + [f"{r['raw_title']}.\n\n{r['text']}" for r in others])
        story = describe(
            lead["raw_title"], combined, lead["link"],
            stored_cves=sorted({c for report in group for c in report["cves"]}), **context,
        )
        # Wording shown to readers comes from the lead report alone.
        for key in ("title", "summary", "more", "terms", "topic", "kind", "ics"):
            story[key] = lead[key]
        # The newest report knows best whether a fix exists.
        if story["topic"] == "flaws":
            story["fix"] = next((r["fix"] for r in group if r["fix"]), "")
        story["places"] = list(dict.fromkeys(p for r in [lead] + others for p in r["places"]))
    else:
        story = dict(lead)

    sources, seen = [], set()
    for report in [lead] + others:
        if report["source"] not in seen:
            seen.add(report["source"])
            sources.append({"name": report["source"], "link": report["link"], "title": report["raw_title"]})
    story.update(
        id=lead["id"], link=lead["link"], source=lead["source"], sources=sources,
        reports=[report["id"] for report in group],
        when=max(r["when"] for r in group), first=min(r["when"] for r in group),
    )
    story["points"] = importance(story, len(sources))
    story["topic_title"] = TOPICS[story["topic"]]
    return story


def _equipment_digest(stories: list[dict[str, Any]]) -> dict[str, Any] | None:
    """CISA posts industrial advisories in batches; one line covers a batch."""
    if not stories:
        return None
    ranked = sorted(stories, key=lambda s: -(s["cvss"] or 0))
    names = [re.sub(r": security advisory.*$", "", s["title"]) for s in ranked]
    worst = ranked[0]["cvss"]
    listed = names[0] if len(names) == 1 else ", ".join(names[:3])
    more = f" and {len(names) - 3} more" if len(names) > 3 else ""
    plural = "advisory" if len(names) == 1 else "advisories"
    return {
        "title": f"CISA published {len(names)} security {plural} for industrial equipment",
        "summary": f"{listed}{more}." + (f" The most serious scores {worst:g} out of 10." if worst else ""),
        "stories": ranked,
        "when": max(s["when"] for s in stories),
    }


# ── The brief ────────────────────────────────────────────────────────────

GROUPS: list[tuple[str, tuple[str, ...]]] = [
    ("Breaches", ("breaches",)),
    ("Attacks and scams", ("attacks", "scams")),
    ("Flaws and fixes", ("flaws",)),
    ("Law and policy", ("law",)),
    ("Research and industry", ("research",)),
]

URGENT_LIMIT, MAIN_LIMIT, MAIN_PER_TOPIC = 5, 5, 3
# Points a critical flaw needs for the first section while nobody attacks it yet: enough for one
# that runs code without a login, or that is in a product many people use.
PRESSING = 32
FEWEST_STORIES = 8


@dataclass
class Brief:
    generated: datetime
    start: datetime
    headline: str = ""
    detail: str = ""
    urgent: list[dict[str, Any]] = field(default_factory=list)
    urgent_more: list[dict[str, Any]] = field(default_factory=list)
    main: list[dict[str, Any]] = field(default_factory=list)
    groups: list[dict[str, Any]] = field(default_factory=list)
    equipment: dict[str, Any] | None = None
    left_out: int = 0
    minutes: int = 1
    section_minutes: dict[str, int] = field(default_factory=dict)

    @property
    def stories(self) -> list[dict[str, Any]]:
        rest = [story for group in self.groups for story in group["stories"]]
        return self.urgent + self.urgent_more + self.main + rest

    @property
    def hours(self) -> int:
        return round((self.generated - self.start).total_seconds() / 3600)

    @property
    def places(self) -> list[dict[str, Any]]:
        """Where today's stories are, busiest first."""
        found: dict[str, list[str]] = defaultdict(list)
        for story in self.stories:
            for code in story["places"][:4]:
                found[code].append(story["id"])
        reference = places()
        return [
            {"code": code, "name": reference[code]["name"], "at": reference[code]["at"], "stories": ids}
            for code, ids in sorted(found.items(), key=lambda item: (-len(item[1]), reference[item[0]]["name"]))
        ]


def place_names(story: dict[str, Any]) -> list[str]:
    """Where it happened: the two places that matter most to the story."""
    return [places()[code]["name"] for code in story["places"][:2]]


def count_words(story: dict[str, Any], style: str) -> int:
    """Words a reader sees for a story in the given style."""
    text = [story["title"]]
    if style != "line":
        text.append(story["summary"])
        text.extend(place_names(story))
    if style == "full":
        text.extend(fact["text"] for fact in story["why"])
        text.append(story["todo"])
    return sum(len(part.split()) for part in text)


_NUMBER_WORDS = "zero one two three four five six seven eight nine ten".split()


def spell(number: int) -> str:
    return _NUMBER_WORDS[number] if 0 <= number < len(_NUMBER_WORDS) else str(number)


def _short_name(story: dict[str, Any]) -> str:
    """The product or maker, short enough for a sentence."""
    in_title = [v for v in story["vendors"] if v.lower() in story["title"].lower()]
    if in_title:
        return in_title[0]
    facts = facts_for_headline(story["title"], story["cve_facts"])
    for fact in facts:
        vendor = (fact.get("kev") or {}).get("vendor", "")
        if vendor and len(vendor) < 22:
            return vendor
    if story["vendors"]:
        return story["vendors"][0]
    for fact in facts:
        vendor = fact.get("vendor", "")
        if vendor and len(vendor) < 22 and vendor.lower() in story["title"].lower():
            return vendor
    return ""


def _past_headline(urgent: list[dict[str, Any]], everything: list[dict[str, Any]]) -> tuple[str, str]:
    """The same summary for a day that is over."""
    attacked = [s for s in urgent if s["attacked"] == "yes"]
    names = list(dict.fromkeys(name for s in (attacked or urgent) if (name := _short_name(s))))[:3]
    who = f"They included {_and(names)}." if len(names) > 1 else ""
    if len(attacked) > 1:
        return f"{spell(len(attacked)).capitalize()} software flaws were under attack.", who
    if attacked:
        return (f"A flaw in {name_products(names)} was under attack." if names else "One software flaw was under attack."), ""
    if urgent:
        count = len(urgent)
        return f"{spell(count).capitalize()} serious {'flaw needed' if count == 1 else 'flaws needed'} a patch.", who
    breaches = sum(1 for s in everything if s["topic"] == "breaches")
    if breaches > 1:
        return f"{spell(breaches).capitalize()} breaches, and no urgent fixes.", ""
    return "A quiet day.", "Nothing needed urgent action."


def _and(names: list[str]) -> str:
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def _headline(urgent: list[dict[str, Any]], main: list[dict[str, Any]], everything: list[dict[str, Any]]) -> tuple[str, str]:
    """The day in one sentence, then what to do with it. States only what was counted."""
    attacked = [s for s in urgent if s["attacked"] == "yes"]
    suspected = [s for s in urgent if s["attacked"] == "suspected"]
    names = list(dict.fromkeys(name for s in (attacked or suspected or urgent) if (name := _short_name(s))))[:3]
    if names:
        start_here = f"If you use {name_products(names)}, start with the first section."
    else:
        start_here = "Start with the first section."

    if len(attacked) > 1:
        return f"{spell(len(attacked)).capitalize()} software flaws are being attacked right now.", start_here
    if attacked or (suspected and len(urgent) == 1):
        how = "Attackers are using a flaw in its software" if attacked else "A newly reported flaw may already be in use by attackers"
        if names:
            return f"{names[0]} users should update today.", f"{how}{' right now' if attacked else ''}. It is the first story below."
        return "One software flaw needs attention today.", "It is the first story below."
    if urgent:
        count = len(urgent)
        return (f"{spell(count).capitalize()} serious {'flaw needs' if count == 1 else 'flaws need'} a patch today.",
                f"None is confirmed to be under attack yet. {start_here}")
    breaches = sum(1 for s in everything if s["topic"] == "breaches")
    if breaches > 1:
        return "No urgent fixes today.", f"The news is mostly breaches: {spell(breaches)} were reported."
    if main:
        return "A quiet day.", "Nothing here needs you to act right now."
    return "No new stories yet.", "Check back after the next update."


def build_brief(
    stories: list[dict[str, Any]], *, now: datetime | None = None, max_minutes: int = 10, whole_day: bool = False
) -> Brief:
    """Choose and order the stories a reader needs, within the reading time.

    whole_day=True takes every story given (a finished day) instead of the last 24 hours.
    """
    now = now or datetime.now(timezone.utc)
    news = [s for s in stories if s["kind"] == "news" and s["when"] <= now]

    # A normal day covers 24 hours. Quiet weekends reach back a little further.
    recent, start = news, min((s["when"] for s in news), default=now)
    for hours in () if whole_day else (24, 36, 48, 72):
        start = now - timedelta(hours=hours)
        recent = [s for s in news if s["when"] > start]
        if len([s for s in recent if not s["ics"]]) >= FEWEST_STORIES:
            break

    brief = Brief(generated=now, start=start)
    brief.equipment = _equipment_digest([s for s in recent if s["ics"]])
    ranked = sorted((s for s in recent if not s["ics"]), key=lambda s: (-s["points"], -s["when"].timestamp()))

    pressing = [
        s for s in ranked
        if s["topic"] == "flaws" and (s["attacked"] or (s["severity"] == "critical" and s["points"] >= PRESSING))
    ]
    brief.urgent = pressing[:URGENT_LIMIT]
    brief.urgent_more = [dict(s, style="short") for s in pressing[URGENT_LIMIT:] if s["attacked"]]
    taken = {s["id"] for s in brief.urgent + brief.urgent_more}

    per_topic: Counter[str] = Counter()
    for story in ranked:
        if len(brief.main) >= MAIN_LIMIT:
            break
        if story["id"] in taken or story["points"] < 13 or per_topic[story["topic"]] >= MAIN_PER_TOPIC:
            continue
        brief.main.append(story)
        per_topic[story["topic"]] += 1
        taken.add(story["id"])

    budget = max_minutes * WORDS_PER_MINUTE
    spent = {"urgent": sum(count_words(s, "full") for s in brief.urgent)
             + sum(count_words(s, "short") for s in brief.urgent_more), "main": sum(count_words(s, "full") for s in brief.main)}
    if brief.equipment:
        spent["rest"] = len((brief.equipment["title"] + brief.equipment["summary"]).split())
    rest = [s for s in ranked if s["id"] not in taken]
    kept: list[dict[str, Any]] = []
    for position, story in enumerate(rest):
        for style in ("short", "line"):
            cost = count_words(story, style)
            if sum(spent.values()) + cost <= budget:
                spent["rest"] = spent.get("rest", 0) + cost
                kept.append(dict(story, style=style))
                break
        else:
            brief.left_out = len(rest) - position
            break

    for title, topics in GROUPS:
        members = [s for s in kept if s["topic"] in topics]
        if members or (title == "Flaws and fixes" and brief.equipment):
            brief.groups.append({"title": title, "topics": topics, "stories": members})

    brief.section_minutes = {name: max(1, round(words / WORDS_PER_MINUTE)) for name, words in spent.items() if words}
    brief.minutes = max(1, math.ceil(sum(spent.values()) / WORDS_PER_MINUTE))
    pressing_now = brief.urgent + brief.urgent_more
    brief.headline, brief.detail = (
        _past_headline(pressing_now, recent) if whole_day else _headline(pressing_now, brief.main, recent)
    )
    logger.log(
        logging.DEBUG if whole_day else logging.INFO,
        "Brief: %d urgent, %d main, %d more, %d left out, about %d min (last %d h)",
        len(brief.urgent), len(brief.main), len(kept), brief.left_out, brief.minutes, brief.hours,
    )
    return brief
