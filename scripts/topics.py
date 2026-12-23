"""Sort stories into plain-English sections, and keep non-news out of the brief.

Feeds mix news with sponsored how-tos, opinion columns, webinars and weekly
recaps. Those are kept in the archive, but they never take up reading time in
the daily brief.
"""

from __future__ import annotations

import re

# Section key -> title shown to readers, in reading order.
TOPICS: dict[str, str] = {
    "flaws": "Flaws and fixes",
    "breaches": "Breaches",
    "attacks": "Attacks and malware",
    "scams": "Scams and fraud",
    "law": "Law and policy",
    "research": "Research and industry",
}

_RULES: list[tuple[str, re.Pattern[str], int]] = [
    ("law", re.compile(
        r"\b(?:arrest(?:s|ed)?|sentenced|indict(?:s|ed|ments?)?|unseal(?:s|ed)?|pleads?|pleaded|charged|extradit\w+|convicted|"
        r"prosecut\w+|on trial|lawsuit|sues?|sued|fine[sd]?|settle(?:s|ment)|sanction(?:s|ed)|court|judge|"
        r"seize[sd]?|takedown|takes? down|dismantl\w+|accused of|verdict|jail(?:ed)?|prison|bail|"
        r"regulat\w+|legislation|\bbill\b|\blaws?\b|\bban(?:s|ned)?\b|orders?|mandate[sd]?|FTC|Europol|Interpol)\b", re.I), 4),
    ("breaches", re.compile(
        r"\b(?:data breach(?:es)?|breach(?:es|ed)?|data leak(?:s|ed)?|leak(?:s|ed)|stolen data|hack(?:ed)? (?:of|at)|"
        r"exposes?|exposed|exposure|discloses? (?:a |an )?(?:data |security )?(?:breach|incident)|security incident|"
        r"stole|steals? (?:customer|user|employee)|taken? offline|takes? \w+ (?:\w+ )?offline|disclosed?)\b", re.I), 4),
    ("scams", re.compile(
        r"\b(?:scams?|fraud\w*|phish(?:ing|es|ed)?|smishing|vishing|fake \w+|impersonat\w+|spoof\w*|deepfakes?|"
        r"pig butchering|skimmers?|lures?|romance|money mules?)\b", re.I), 3),
    ("attacks", re.compile(
        r"\b(?:malware|ransomware|backdoor(?:s|ed)?|trojan|infostealers?|stealer|worm|spyware|wiper|botnet|rootkit|bootkit|"
        r"loader|rat\b|hijack(?:s|ed|ing)?|cyberattacks?|attack(?:s|ed|ers)?|hackers?|campaign|espionage|spies|"
        r"supply[- ]chain|compromis\w+|poison(?:s|ed)?|targets?|targeting|sabotage)\b", re.I), 3),
    ("flaws", re.compile(
        r"\b(?:flaws?|vulnerabilit(?:y|ies)|bugs?|zero[- ]days?|0[- ]days?|rce|patch(?:es|ed)?|cve-\d+|cvss|"
        r"privilege escalation|code execution|auth(?:entication)? bypass|unpatched|exploits?|security updates?|"
        r"patch tuesday|sandbox[- ]escape|gain root)\b", re.I), 5),
    ("research", re.compile(
        r"\b(?:researchers?|study|report|survey|post-quantum|quantum|framework|predictions?|trends?|startup|"
        r"acqui\w+|funding|raises|launch(?:es|ed)?|unveils?|tool|guidance|statement|settings?|feature|"
        r"CEO|pricing|market|migration|roadmap|partnership|layoffs)\b", re.I), 2),
]

# "US charges two suspected hackers" is a court case; "service charges" and "charges ahead" are not.
_CHARGES = re.compile(
    r"\b(?:US|U\.S\.|UK|U\.K\.|DOJ|FBI|feds?|police|prosecutors?|authorities|court|justice department)\b"
    r"(?: \w+){0,2} (?:charges?|charging)\b|"
    r"\bcharges (?:\w+ )?(?:suspected|alleged|former|suspects?|hackers?|men|man|woman)\b",
    re.I,
)


# Without one of these, a fixed "bug" is an outage or a glitch, not a security flaw.
_SECURITY = re.compile(
    r"attack|exploit|hack|vulnerab|secur|cve-|leak|zero[- ]?day|0[- ]?day|code execution|malicious|\brce\b|bypass|"
    r"unauthori[sz]ed|privilege|crypto|critical|\bflaw",
    re.I,
)


def topic_for(title: str, summary: str, *, has_cve: bool = False, official_advisory: bool = False) -> str:
    """Pick the section a story belongs to. The headline counts three times."""
    if official_advisory:
        return "flaws"
    scores: dict[str, float] = {}
    for topic, pattern, weight in _RULES:
        in_title = len({m.lower() for m in pattern.findall(title)})
        in_body = len({m.lower() for m in pattern.findall(summary)})
        scores[topic] = weight * (3 * min(in_title, 2) + min(in_body, 2))
    if has_cve:
        scores["flaws"] += 8
    # A named flaw in the headline beats generic attack words around it.
    if re.search(r"\b(?:flaws?|vulnerabilit(?:y|ies)|zero[- ]days?|0[- ]days?|rce)\b", title, re.I):
        scores["flaws"] += 9
    elif re.search(r"\bbugs?\b", title, re.I) and re.search(
        r"attack|exploit|hack|vulnerab|security|cve-|leak", summary, re.I
    ):
        scores["flaws"] += 9  # "bug" alone is often just a glitch
    if re.search(r"\bbreach(?:es|ed)?\b|\bleak(?:s|ed)\b|security incident|offline\b", title, re.I):
        scores["breaches"] += 9
    if _CHARGES.search(title) or re.search(
        r"\b(?:arrest|sentenced|indict|charged|fined|settlement|seize|takedown|take down|court|police|accused|orders)", title, re.I
    ):
        scores["law"] += 9
    if not has_cve and not _SECURITY.search(f"{title} {summary}"):
        scores["flaws"] = 0
    best = max(scores, key=lambda key: scores[key])
    return best if scores[best] > 0 else "research"


# ── What is not news ─────────────────────────────────────────────────────

_PROMO = re.compile(
    r"\[(?:virtual event|webinar|sponsored|podcast|video|guest)[^\]]*\]|\bwebinars?\b|\bvirtual (?:event|summit)\b|"
    r"\bregister now\b|\b\d{1,2}% off\b|\b(?:black friday|cyber monday) (?:deals?|sales?|offers?|discounts?|savings)\b|\bfree monthly credits\b|\bpre-?series [a-e]\b|\bseries [a-e] (?:round|funding)\b|\bpodcast\b|\bebook\b|\bwhitepaper\b",
    re.I,
)
_ROUNDUP = re.compile(
    r"^(?:the )?(?:weekly |daily |monthly )?(?:recap|round-?up|threatsday|in other news|what we missed|"
    r"week in review|this week in|news roundup)\b|\bweekly recap\b|\+ ?\d+ (?:more|other|new) stories\b|and \d+ more stories",
    re.I,
)
# "How to ..." is never news, whatever else the headline says.
_HOW_TO = re.compile(r"^(?:how to|\d+ (?:ways|tips|steps|reasons|things)|lessons from)\b", re.I)

# Headlines written as advice, argument or interview rather than as an event.
_COLUMN_TITLE = re.compile(
    r"^(?:how (?!hackers|attackers|researchers|a |an |one )[\w'’]+ (?:can|turned|are|is|do|should|compress)|why|what (?!is known)|when|your|the real|the top|the hidden|the state of|inside|lessons|"
    r"\d+ (?:\w+ )?(?:ways|things|steps|priorities|lessons|predictions|questions|tips|reasons|myths|moves|ai attacks)|"
    r"how [\w ]+ got (?:a handle|ahead|control)|the importance of|a [\w ]+'s guide|the ciso'?s|privacy is|"
    r"\d{4} [\w ]*(?:trends|predictions|outlook|reset|report)|time to|don't|stop|is your|are you|rethinking|building|"
    r"beyond|from .+ to .+:|behind the|sharing isn't|who knew|citizen developer|access reviews|backup is|chatbots are|"
    r"threat hunting with|to me,)\b",
    re.I,
)
_COLUMN_TITLE_ANYWHERE = re.compile(
    r"^\d{4}: |\byear in review\b|\bthe year (?:of|that|in|\w+ \w+ed)\b|\bhere'?s (?:what|how|why)\b|\bwhat (?:to|you|cisos|leaders) (?:do|need|must|should|test)\b|\bcan afford to\b|"
    r"\bpredictions? for\b|\bbest practices\b|\bwake-up call\b|\bneeds? (?:more|five|better|\w+ deadlines)\b|"
    r"\bwho controls it\b|\blessons (?:from|learned)\b|\?$|"
    r"\bisn['’]t the\b|\bis your (?:largest|biggest)\b|\band your biggest risk\b|\bmaking margin calls\b|\bfront line of\b|"
    r"\bbiggest budget\b|\bare a shared\b|\bhow an ai agent reasons\b|\bdoesn['’]t mean\b|\bguide to\b|\bevolving role\b|"
    r"\bis slow when you\b|\bhas lived with\b|\bquestions (?:business|security) leaders\b",
    re.I,
)
_COLUMN_BODY = re.compile(
    r"\b(?:specops|wazuh|pentera|flare|token security|tines|varonis|huntress|acronis tru|criminal ip|picus|adaptive security|"
    r"outpost24|material security|passwork|threatlocker|anyrun|any\.run|keeper|nordpass|sponsored) (?:software )?(?:examines?|explains?|shows?|breaks? down|explores?|outlines?|shares?|"
    r"looks? at|walks?)\b|"
    r"\b(?:join|in) (?:us|this|our) (?:for |upcoming |live |webinar)|\b(?:learn|discover|see|find out|read) (?:how|why|what|more about)\b|"
    r"\bexplains? (?:why|how|what)\b|\bsecurity (?:leaders|teams) (?:must|need|should|can)\b|"
    r"\bhow organizations can\b|\bhere(?:'s| is) (?:how|what|why)\b|\bwhat if your\b|\byour (?:team|organization|security|soc)\b",
    re.I,
)
_EVENT_WORDS = re.compile(
    r"\b(?:hackers?|attackers?|breach\w*|exploit(?:s|ed|ing)|patch(?:es|ed)|arrest\w*|sentenced|stole|stolen|leak(?:s|ed)|"
    r"hijack\w*|warns?|discloses?|confirms?|fixes|flaws?|vulnerabilit\w+|ransomware|malware|charged|seized?|fined|suffers?|hit by)\b",
    re.I,
)


# "Jane Doe: ..." or "Jane Doe on ..." is an interview; "Agentic Attack on ..." is not.
_INTERVIEW = re.compile(
    r"^[A-Z][a-z]+ (?!Attacks?|Breach|Hack|Crackdown|Raid|Ban|Campaign|Strike|Report|Update|War|Deal|Security)"
    r"[A-Z][a-z]+(?::| on )"
)


def kind_of(title: str, summary: str) -> str:
    """'news', 'column' (opinion, how-to, sponsored), 'roundup' or 'promo'."""
    if _PROMO.search(title):
        return "promo"
    if _ROUNDUP.search(title):
        return "roundup"
    if _HOW_TO.search(title):
        return "column"
    signs = 0
    if _COLUMN_TITLE.search(title):
        signs += 2
    if _COLUMN_TITLE_ANYWHERE.search(title):
        signs += 2
    if _COLUMN_BODY.search(summary):
        signs += 2
    if _INTERVIEW.match(title) and not _EVENT_WORDS.search(title):
        signs += 2
    if _EVENT_WORDS.search(title):
        signs -= 1
    return "column" if signs >= 2 else "news"


def mostly_english(text: str) -> bool:
    letters = [c for c in text if c.isalpha()]
    if not letters:
        return False
    return sum(c < "\u0250" for c in letters) / len(letters) > 0.8
