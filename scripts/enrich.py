"""Turn a stored article into something a reader can act on.

Nothing here is saved: every label is worked out from the stored text each time
the site is built. Improving a rule therefore improves the whole archive, and
no article can be stuck with an old mistake.
"""

from __future__ import annotations

import re
from datetime import date
from functools import lru_cache
from typing import Any

import yaml

from scripts.config import REFERENCE_DIR
from scripts.matching import _compile, labels_for
from scripts.severity import RANK, extract_cves, extract_cvss, level_for_score, rate
from scripts.signals import (
    abilities, data_exposed, exploitation, fix_status, people_affected, services_hit,
)
from scripts.textclean import rest_of, summarise
from scripts.topics import kind_of, mostly_english, topic_for

# ── Reference data ───────────────────────────────────────────────────────


@lru_cache(maxsize=None)
def glossary() -> dict[str, dict[str, Any]]:
    with open(REFERENCE_DIR / "glossary.yaml", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


@lru_cache(maxsize=None)
def places() -> dict[str, dict[str, Any]]:
    with open(REFERENCE_DIR / "places.yaml", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


@lru_cache(maxsize=None)
def _place_words() -> tuple[re.Pattern[str], dict[str, str]]:
    owner = {word: code for code, place in places().items() for word in place["words"]}
    ordered = sorted(owner, key=len, reverse=True)
    pattern = re.compile(
        r"(?<![A-Za-z0-9])(" + "|".join(re.escape(w) for w in ordered) + r")(?![A-Za-z0-9])"
    )
    return pattern, owner


def places_in(text: str) -> list[str]:
    """Place codes named in the text, most mentioned first."""
    pattern, owner = _place_words()
    counts: dict[str, int] = {}
    for match in pattern.finditer(text or ""):
        code = owner[match.group(1)]
        counts[code] = counts.get(code, 0) + 1
    # "Europe" adds nothing once a European country is named.
    regions = {"EU", "LATAM", "AF-REGION"}
    if any(code not in regions for code in counts):
        counts = {c: n for c, n in counts.items() if c not in regions} or counts
    return sorted(counts, key=lambda code: -counts[code])


_LINKED = re.compile(
    r"\b(China|Iran|Russia|North Korea|Belarus|Pakistan|India|Vietnam|Turkey|Türkiye)[- ]"
    r"(?:linked|aligned|nexus|backed|affiliated|sponsored|based (?:hackers|group|espionage))|"
    r"\b(Chinese|Iranian|Russian|North Korean|Belarusian|Pakistani|Vietnamese)(?:[- ](?:state|government|nation-state|cyber|espionage|speaking|backed|sponsored|linked))*"
    r" (?:hackers|spies|hacking group|threat actors?|espionage|APT)",
    re.I,
)


def _origin(text: str) -> str:
    """The country a report links the attackers to, if it names one."""
    match = _LINKED.search(re.sub(r"\s+", " ", text or ""))
    if not match or "speaking" in match.group(0).lower():
        return ""
    codes = places_in((match.group(1) or match.group(2)).title())
    return places()[codes[0]]["name"] if codes else ""


@lru_cache(maxsize=None)
def _term_patterns() -> list[tuple[str, re.Pattern[str]]]:
    return [(key, _compile(tuple(entry["words"]))) for key, entry in glossary().items()]


def term_pattern(term: str) -> re.Pattern[str]:
    return dict(_term_patterns())[term]


def terms_in(text: str, limit: int = 4) -> list[str]:
    """Glossary terms used in the text, in the order they appear."""
    found = []
    for key, pattern in _term_patterns():
        match = pattern.search(text or "")
        if match:
            found.append((match.start(), key))
    return [key for _, key in sorted(found)][:limit]


# ── CISA advisories for industrial equipment ─────────────────────────────

_ICS_LINK = re.compile(r"cisa\.gov/news-events/ics(?:-medical)?-advisories/", re.I)
_CONSEQUENCE = re.compile(
    r"Successful exploitation of (?:this|these) vulnerabilit(?:y|ies) (?:could|may|might) "
    r"(allow|result in|lead to|enable|cause) ([^.]{10,260})\.",
    re.I,
)


_KEV_NOTICE = re.compile(r"^CISA Adds .*Known Exploited Vulnerabilit", re.I)


def _kev_notice_title(title: str, facts: list[dict[str, Any]]) -> str:
    """"CISA Adds Three Known Exploited..." says nothing; name the products instead."""
    names: list[str] = []
    for fact in facts:
        kev = fact.get("kev") or {}
        vendor, product = kev.get("vendor", ""), kev.get("product", "")
        name = product if vendor.lower() in product.lower() or len(f"{vendor} {product}") > 34 else f"{vendor} {product}"
        name = name if len(name) <= 34 else vendor
        if name and name not in names:
            names.append(name)
    if not names:
        return title
    shown, more = names[:3], len(names) - 3
    listed = _join(shown, "and") if more <= 0 else f"{', '.join(shown)} and {more} more"
    return f"CISA confirms attackers are using flaws in {listed}"


def is_ics_advisory(link: str) -> bool:
    return bool(_ICS_LINK.search(link or ""))


def _ics_summary(text: str, product: str) -> str:
    match = _CONSEQUENCE.search(re.sub(r"\s+", " ", text))
    if not match:
        return f"CISA published a security advisory for {product}."
    verb, result = match.group(1).lower(), match.group(2).strip()
    someone = re.match(r"(?:(?:an?|the) )?(?:[\w\-]+,? ){0,4}?attackers? to (.+)", result, re.I)
    if someone:
        action = re.sub(r"^disclosure\b", "disclose", someone.group(1), flags=re.I)  # a slip CISA makes
        return f"A flaw in {product} could let an attacker {action}."
    return f"A flaw in {product} could {verb} {result}."


# ── Alerts from Japan's response team ────────────────────────────────────

_JPCERT_TITLE = re.compile(r"^Security Alert:\s*(?:\[Updated\]\s*)?(Alert Regarding\s+)?(.+)$", re.I)
_ID_LIST = re.compile(r"\s*\((?:CVE|APSB)[^)]*\)")


def _jpcert_title(title: str) -> str:
    """"Security Alert: Alert Regarding Vulnerabilities (CVE-...) in X" -> "JPCERT/CC Warns of Vulnerabilities in X"."""
    match = _JPCERT_TITLE.match(title)
    if not match:
        return title
    subject = _ID_LIST.sub("", match.group(2)).strip()
    if not match.group(1):
        return subject
    several = re.match(r"(?:multiple|several|vulnerabilities|\w+ vulnerabilities)\b", subject, re.I)
    article = "" if several else "an " if subject[:1].upper() in "AEIOU" else "a "
    return f"JPCERT/CC Warns of {article}{subject}"


def _summary_from_facts(source: str, facts: list[dict[str, Any]]) -> str:
    """For alerts that arrive as a headline only."""
    scores = [f["score"] for f in facts if f.get("score") is not None]
    if not facts:
        return f"{source} published this alert."
    if not scores:
        flaws, have = ("one flaw", "has") if len(facts) == 1 else (f"{len(facts)} flaws", "have")
        return f"{source} published this alert about {flaws} that {have} no official severity score yet."
    if len(facts) == 1:
        return f"{source} published this alert. The flaw scores {scores[0]:g} out of 10."
    return f"{source} published this alert about {len(facts)} flaws. The most serious scores {max(scores):g} out of 10."


# Boilerplate that says "phishing" or "exploitation" in every CISA advisory.
_ICS_BOILERPLATE = re.compile(
    r"(?:CISA (?:recommends|also recommends|reminds|encourages|provides)|Additional mitigation guidance|"
    r"When remote access is required|Do not click web links|Refer to (?:Recognizing|Avoiding)|"
    r"Organizations observing|No known public exploitation)[^\n]*?\.(?=\s|$)",
    re.I,
)


# ── Sentences for readers ────────────────────────────────────────────────

_MONTHS = ("January February March April May June July August September October November December").split()


def readable_date(iso: str) -> str:
    try:
        day = date.fromisoformat(iso[:10])
    except ValueError:
        return iso
    return f"{day.day} {_MONTHS[day.month - 1]}"


_CONSUMER_PRODUCTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\biPhone|\biOS\b|\biPadOS\b"), "an iPhone or iPad"),
    (re.compile(r"\bmacOS\b"), "a Mac"),
    (re.compile(r"\bGoogle Chrome\b|\bChrome (?:zero|flaw|bug|update)"), "Chrome"),
    (re.compile(r"\bAndroid\b"), "an Android phone"),
    (re.compile(r"\bWhatsApp\b"), "WhatsApp"),
    (re.compile(r"\bFirefox\b"), "Firefox"),
]


def _join(names: list[str], word: str = "or") -> str:
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + f" {word} " + names[-1]


def facts_for_headline(title: str, facts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """CVE facts about the products the headline names; all of them when it names none."""
    def named(fact: dict[str, Any]) -> bool:
        kev = fact.get("kev") or {}
        words = re.findall(
            r"[A-Za-z][\w.]{2,}",
            " ".join([kev.get("vendor", ""), kev.get("product", ""), fact.get("vendor", ""), fact.get("product", "")]),
        )
        skip = {"software", "server", "security", "platform", "gateway", "management", "email", "products", "plugin", "the", "and", "for"}
        return any(
            re.search(rf"(?<!\w){re.escape(w)}(?!\w)", title, re.I) for w in words if w.lower() not in skip
        )
    return [f for f in facts if named(f)] or facts


# Labels that are already the thing itself, so "products" would sound wrong.
_WHOLE_NAMES = {
    "Linux", "WordPress", "Android", "Drupal", "PHP", "Node.js", "Docker", "Kubernetes", "Redis", "Nginx",
    "Firefox", "Chrome", "1Password", "LastPass", "TeamViewer", "GitHub", "GitLab", "Jenkins", "WhatsApp",
}


def name_products(names: list[str]) -> str:
    """"Cisco products", "Drupal", "Cisco or Barracuda products"."""
    if not names:
        return ""
    joined = _join(names)
    return joined if all(name in _WHOLE_NAMES for name in names) else f"{joined} products"


def _affected_products(title: str, facts: list[dict[str, Any]], vendors: list[str], text: str = "") -> str:
    """What a reader would recognise: "an iPhone or iPad", "Mitel MiCollab or Drupal Core"."""
    for pattern, name in _CONSUMER_PRODUCTS:
        if pattern.search(title):
            return name
    if re.search(r"\bApple\b", title):  # "Apple patches zero-day": the text says for which device
        phone, mac = (pattern.search(text) for pattern, _ in _CONSUMER_PRODUCTS[:2])
        if phone or mac:
            return "an iPhone, iPad or Mac" if phone and mac else "a Mac" if mac else "an iPhone or iPad"
    facts = facts_for_headline(title, facts)

    names: list[str] = []
    for fact in facts:
        kev = fact.get("kev") or {}
        vendor, product = kev.get("vendor", ""), kev.get("product", "")
        if not product:
            continue
        if product.lower() in {"multiple products", "products", "server"} or len(product) > 38:
            name = f"the affected {vendor} products"
        elif vendor.lower() in product.lower():
            name = product
        else:
            name = f"{vendor} {product}"
        if name not in names:
            names.append(name)
    if len(names) > 3:
        return "any of the products named"
    if names:
        return _join(names)

    for fact in facts:
        vendor = fact.get("vendor", "")
        first = re.split(r"[ _\-/,(]", vendor)[0] if vendor else ""
        # Records name products loosely; use a name only when the headline agrees.
        for name in (fact.get("product", ""), first):
            if name and len(name) < 38 and re.search(rf"(?<!\w){re.escape(name)}(?!\w)", title, re.I):
                return name_products([name]) if name in vendors else name
    in_title = [v for v in vendors if re.search(rf"(?<!\w){re.escape(v)}(?!\w)", title, re.I)]
    chosen = in_title if 1 <= len(in_title) <= 3 else vendors if len(vendors) == 1 else []
    return name_products(chosen) or _product_in_headline(title)


# "OpenWrt Patches 13-Year-Old ..." and "... Vulnerabilities in Movable Type".
_MAKER = re.compile(
    r"^([A-Z][\w.\-]*(?: [A-Z][\w.\-]*){0,2}) (?:(?i:patche[sd]|fixe[sd]|releases|resolves|ships|addresses|plugs|urges|tells))\b"
)
_FLAW_IN = re.compile(r"(?i:flaws?|vulnerabilit(?:y|ies)|bugs?|zero-days?) in ([A-Z][\w.\-]*(?: [A-Z][\w.\-]*){0,3})(?=$|[,:;(]| [a-z])")
_NOT_A_MAKER = re.compile(r"^(?:CISA|FBI|NSA|NCSC|JPCERT|Researchers?|Hackers?|Attackers?|Experts?|Emergency|Critical|New|US|UK)\b", re.I)


def _product_in_headline(title: str) -> str:
    """The product a headline names outright, or "" when that takes guessing."""
    for pattern in (_MAKER, _FLAW_IN):
        match = pattern.search(title)
        if match and not _NOT_A_MAKER.match(match.group(1)):
            return match.group(1)
    return ""


_SEVERAL = re.compile(
    r"\b(?:flaws|vulnerabilities|bugs|zero[- ]days|0[- ]days|fixes|holes|weaknesses)\b", re.I
)


def why_it_matters(
    *, title: str, topic: str, attacked: str, fix: str, powers: list[str], score: float | None,
    level: str | None, people: tuple[int, str] | None, exposed: list[str], ransomware: bool,
    origin: str = "",
) -> list[dict[str, str]]:
    """Short facts, most important first. Each is backed by the story or by CISA."""
    lines: list[dict[str, str]] = []
    several = bool(_SEVERAL.search(title))
    this, it_lets, it_can = (
        ("at least one of these", "They can let", "They can") if several else ("this", "It lets", "It can")
    )

    def add(kind: str, text: str) -> None:
        lines.append({"kind": kind, "text": text})

    if topic == "flaws":
        if attacked == "yes":
            tail = ", including ransomware gangs" if ransomware else ""
            add("attack", f"Attackers are using {this} now{tail}.")
        elif attacked == "suspected":
            add("attack", f"Attackers may already be using {this}.")
        if fix == "none":
            add("nofix", "There is no fix yet.")
        if "run_code" in powers:
            tail = ", with no login needed" if "no_login" in powers else ""
            add("power", f"{it_lets} an attacker run their own code{tail}.")
        elif "full_control" in powers:
            add("power", f"{it_can} give an attacker full control.")
        elif "skip_login" in powers:
            add("power", f"{it_lets} an attacker in without a valid login.")
        elif "no_login" in powers:
            add("power", "An attacker needs no login.")
        elif "leak" in powers:
            add("power", f"{it_can} expose private data.")
        elif "crash" in powers:
            add("power", f"{it_can} knock a system offline.")
        if "spreads" in powers:
            add("power", "The attack spreads from machine to machine by itself.")
        if "zero_click" in powers:
            add("power", "The victim does not have to tap anything.")
        if score is not None:
            add("score", f"Severity: {'up to ' if several else ''}{score:g} out of 10.")
        elif level:
            add("score", f"Rated {level}.")
    else:
        if people:
            label = people[1]
            add("people", f"{label[0].upper()}{label[1:]} affected.")
        # "1 million email addresses affected" already says what was exposed.
        exposed = [kind for kind in exposed if not (people and kind in people[1])]
        if exposed:
            add("data", f"Exposed: {_join(exposed, 'and')}.")
        if topic == "attacks" and "spreads" in powers:
            add("power", "It spreads from machine to machine by itself.")
        if origin:
            add("origin", f"Reported link to {origin}.")
    return lines


def what_to_do(
    *, topic: str, title: str, fix: str, facts: list[dict[str, Any]], vendors: list[str],
    people: tuple[int, str] | None, exposed: list[str], product: str = "", text: str = "",
) -> str:
    """One practical sentence, or "" when there is nothing honest to advise."""
    if topic == "flaws":
        product = product or _affected_products(title, facts, vendors, text)
        if_used = f"If you use {product}, " if product else "If you use the affected software, "
        dues = sorted(
            f["kev"]["due"] for f in facts_for_headline(title, facts) if (f.get("kev") or {}).get("due")
        )
        if fix == "none":
            return f"{if_used}check the maker's advice on limiting the risk until a fix is out."
        if dues:
            return (f"{if_used}install the latest update now. "
                    f"US government agencies have until {readable_date(dues[0])}.")
        if fix == "available" or facts:
            return f"{if_used}install the latest update."
        return ""
    if topic == "breaches" and (people or exposed):
        if "passwords" in exposed:
            return "If you have an account there, change that password, and anywhere else you used it."
        return "If this includes you, be wary of calls and emails that mention it."
    return ""


# ── Entry point ──────────────────────────────────────────────────────────


def describe(
    title: str,
    text: str,
    link: str,
    *,
    stored_cves: list[str] | None = None,
    vuln_facts: dict[str, dict[str, Any]] | None = None,
    tag_keywords: dict[str, list[str]] | None = None,
    vendor_keywords: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    """Everything the site shows about one story, worked out from its text."""
    vuln_facts = vuln_facts or {}
    ics = is_ics_advisory(link)
    body = _ICS_BOILERPLATE.sub(" ", text) if ics else text
    equipment = "medical" if "ics-medical" in link else "industrial"
    display_title = f"{title}: security advisory for {equipment} equipment" if ics else title

    summary = _ics_summary(body, title) if ics else summarise(body)
    if not summary or summary.lower().rstrip(".") == title.lower().rstrip("."):
        summary = summary or ""
    searchable = f"{title}\n{body}"

    cves = sorted(set(extract_cves(searchable)) | set(stored_cves or []), reverse=True)
    facts = [dict(vuln_facts[c], id=c) for c in cves if vuln_facts.get(c)]
    if _KEV_NOTICE.match(title):
        display_title = _kev_notice_title(title, facts)
    if "jpcert.or.jp/" in link:
        title = display_title = _jpcert_title(title)
        summary = summary or _summary_from_facts("Japan’s national response team", facts)
    kind = kind_of(display_title, summary)
    if kind == "news" and not mostly_english(title):
        kind = "other-language"
    topic = topic_for(title, summary, has_cve=bool(cves), official_advisory=ics)
    is_flaw = topic == "flaws"

    # Round-ups list dozens of flaws; one of them being critical says nothing about the story.
    single_story = kind == "news" and len(cves) <= 12
    stated = extract_cvss(searchable) if (is_flaw and single_story) else None
    official = [f["score"] for f in facts if f.get("score") is not None] if (is_flaw and single_story) else []
    # One flaw: trust the score the story quotes. Several: take the worst one.
    known = [stated] if stated is not None else []
    score = max(known + (official if len(cves) != 1 or not known else []), default=None)
    if is_flaw and single_story:
        level, reason = rate(searchable, score)
    else:
        level, reason = None, ""

    attacked = exploitation(title, body) if not ics else ""
    if is_flaw and single_story and any(f.get("exploited") for f in facts):
        attacked = "yes"
    fix = fix_status(title, body)
    powers = abilities(searchable)
    people = people_affected(f"{title}. {body}")
    exposed = data_exposed(searchable)
    vendors = labels_for(f"{title}\n{summary}", vendor_keywords or {})
    ransomware = any(f.get("kev", {}).get("ransomware") for f in facts)

    return {
        "title": display_title,
        "summary": summary,
        "more": [] if ics else rest_of(body, summary),
        "kind": kind,
        "topic": topic,
        "cves": cves,
        "cve_facts": facts,
        "cvss": score,
        "severity": level,
        "severity_reason": reason,
        "attacked": attacked if is_flaw else "",
        "fix": fix if is_flaw else "",
        "powers": powers,
        "people": people,
        "exposed": exposed,
        "services": services_hit(f"{title}. {summary}"),
        "vendors": vendors,
        "tags": labels_for(searchable, tag_keywords or {}),
        "places": places_in(f"{title}. {title}. {summary}"),
        "terms": terms_in(f"{title}. {summary}"),
        "ics": ics,
        "why": why_it_matters(
            title=title, topic=topic, attacked=attacked, fix=fix, powers=powers, score=score, level=level,
            people=people, exposed=exposed if topic == "breaches" else [], ransomware=ransomware,
            origin=_origin(searchable) if topic in ("attacks", "scams", "breaches") else "",
        ) if kind == "news" else [],
        "todo": what_to_do(
            topic=topic, title=title, fix=fix, facts=facts, vendors=vendors,
            people=people, exposed=exposed, product=title if ics else "", text=body[:2000],
        ) if kind == "news" else "",
    }


def importance(story: dict[str, Any], sources: int = 1) -> float:
    """How much a reader needs this today. Higher comes first."""
    if story["kind"] != "news":
        return -100.0
    points = 0.0
    if story["topic"] == "flaws":
        points += {"yes": 42, "suspected": 26}.get(story["attacked"], 0)
        points += {"critical": 22, "high": 11, "medium": 2, "low": -4}.get(story["severity"] or "", 0)
        points += 5 * ("no_login" in story["powers"]) + 5 * ("run_code" in story["powers"])
        points += 5 * ("spreads" in story["powers"])
        points += 6 * (story["fix"] == "none" and story["severity"] in ("critical", "high"))
    else:
        points += {"attacks": 14, "breaches": 14, "law": 13, "scams": 9, "research": 2}[story["topic"]]
        if story["people"]:
            count = story["people"][0]
            points += 24 if count >= 50e6 else 18 if count >= 5e6 else 12 if count >= 5e5 else 6
        points += 4 * bool({"passwords", "health records", "ID documents", "payment card details"} & set(story["exposed"]))
        points += 5 * ("spreads" in story["powers"])
    essential = {"energy", "water", "healthcare", "transport", "government", "finance"} & set(story["services"])
    points += 7 * bool(essential)
    # A product you may run matters most for a flaw. Elsewhere it has to be what the story is about.
    title = story["title"].lower()
    points += 9 * bool(story["vendors"]) if story["topic"] == "flaws" else 5 * any(v.lower() in title for v in story["vendors"])
    points += 9 * min(sources - 1, 3)
    if story["ics"]:
        points -= 30
    return points


def severity_rank(level: str | None) -> int:
    return RANK.get(level or "", len(RANK))


__all__ = [
    "describe", "importance", "glossary", "places", "places_in", "terms_in",
    "is_ics_advisory", "readable_date", "severity_rank", "level_for_score",
]
