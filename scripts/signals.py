"""Read concrete facts out of a story: attacks, fixes, impact and scale.

Each function returns only what the wording supports. The results feed both
the ranking and the plain-English lines shown under a story.
"""

from __future__ import annotations

import re

_WS = re.compile(r"\s+")


def _flat(text: str) -> str:
    return _WS.sub(" ", text or "")


# ── Is it being used in attacks? ─────────────────────────────────────────

_FLAW = (
    r"(?:flaws?|bugs?|vulnerabilit(?:y|ies)|zero[- ]days?|0[- ]days?|rce|cve-\d{4}-\d+|"
    r"exploits?|security (?:hole|issue)s?|weakness(?:es)?)"
)
_ATTACKERS = (
    r"(?:hackers?|attackers?|threat actors?|criminals?|cybercriminals?|ransomware (?:gangs?|groups?)|"
    r"gangs?|spies|state(?:-sponsored)? hackers?|ai agents?|worms?|botnets?)"
)

# Any character inside a sentence. A dot counts when it sits in a name (ASP.NET, 10.0).
_IN = r"(?:[^.;]|\.(?=\S))"

_NOT_EXPLOITED = re.compile(
    r"no (?:known |public |reported )*(?:evidence|indication|reports?|signs?|exploitation|exploits?)[^.]{0,80}"
    r"(?:exploit\w*|abuse\w*|report\w*|wild)|"
    r"(?:not|never|hasn't|haven't|has not|have not|isn't|aren't) (?:yet |currently |been |known to (?:be|have been) )*"
    r"(?:actively )?exploited|"
    r"no known public exploitation[^.]*\.|"
    r"(?:if|once|when|before (?:it is|they are|being)) (?:successfully )?exploited|"
    r"(?:could|can|may|might) (?:then |also )?(?:be (?:chained|abused|exploited)|exploit)\b",
    re.I,
)
_SUSPECTED = re.compile(
    r"(?:may|might) have been (?:actively )?exploited|"
    r"(?:reportedly|likely|possibly|suspected (?:of|to be)) (?:being )?(?:actively )?exploit\w+|"
    r"suspected (?:of )?exploitation|suspected exploitation attempts|"
    r"exploitation attempts|(?:begin|began|started?) (?:probing|scanning)|"
    r"may (?:already )?be (?:under attack|exploited)",
    re.I,
)
_CONFIRMED = re.compile(
    r"actively (?:being )?(?:exploit(?:ed|ing)|targeted)|"
    r"(?:under|sees?|seeing|faces?|facing) (?:active|mass|ongoing|widespread) (?:exploitation|attacks?)|"
    r"(?:mass|active|ongoing|in-the-wild|widespread) exploitation|\bunder attack\b|"
    r"exploited (?:in the wild|in (?:\w+[- ]){0,3}attacks?|by (?:\w+[- ]){0,3}(?:hackers?|attackers?|gangs?|groups?|actors?)|"
    r"as (?:a )?zero[- ]days?|to (?:breach|hack|hijack|deploy|install|steal|plant|gain|create|push|drop))|"
    r"exploited (?:in|before|\d+ (?:days?|weeks?|months?))|"
    r"(?:known exploited|exploited vulnerabilit)|"
    r"added (?:\w+ ){0,6}to (?:its |the )?(?:known exploited|kev)|"
    rf"{_ATTACKERS}{_IN}{{0,50}}\bexploit(?:s|ed|ing)?\b{_IN}{{0,90}}{_FLAW}|"
    rf"{_ATTACKERS} (?:now )?actively exploit\b|"
    rf"{_ATTACKERS} (?:are |is |have |has |now |begin |began |started )*(?:actively )?(?:target|abus)(?:s|es|ed|ing)?\b{_IN}{{0,70}}{_FLAW}|"
    rf"{_FLAW}{_IN}{{0,60}}(?:is|are|was|were|has been|have been|being|now) (?:actively |now |being )*(?:exploited|targeted)(?! by researchers)|"
    rf"{_FLAW}{_IN}{{0,30}}\bexploited\b|"
    r"\bzero[- ]day attacks?\b",
    re.I,
)
_RESEARCH_ONLY = re.compile(
    r"\bresearchers? (?:\w+ ){0,3}(?:demonstrat|show|chain|develop|publish|find|found|turn|trick|exploit)\w*|"
    r"proof[- ]of[- ]concept|\bPoC\b",
    re.I,
)


def exploitation(title: str, text: str) -> str:
    """'yes' (attackers are using it), 'suspected', or '' when not stated."""
    whole = _flat(f"{title}. {text}")
    cleaned = _NOT_EXPLOITED.sub(" ", whole)
    if _SUSPECTED.search(cleaned):
        # A firm statement elsewhere still wins over a hedge.
        firm = _CONFIRMED.search(_SUSPECTED.sub(" ", cleaned))
        return "yes" if firm else "suspected"
    if _CONFIRMED.search(cleaned):
        return "yes"
    return ""


# ── Is there a fix? ──────────────────────────────────────────────────────

_MACHINES = (
    r"(?:systems?|servers?|devices?|(?:web)?sites?|machines?|instances?|installations?|computers?|routers?|"
    r"appliances?|gateways?|networks?|phones?|versions?)"
)
_NO_FIX = re.compile(
    # "an unpatched flaw" has no fix; "unpatched servers" just have not installed it.
    rf"\bunpatched\b(?! (?:[\w.\-]+ ){{0,3}}{_MACHINES}\b)(?=[^.]{{0,45}}\b(?:flaws?|bugs?|vulnerabilit\w+|zero[- ]days?|0[- ]days?)\b)|"
    r"\b(?:flaws?|bugs?|vulnerabilit(?:y|ies)|zero[- ]days?)\b(?: \w+){0,3} unpatched\b|"
    rf"(?:remains?|still|left) unpatched\b(?! {_MACHINES})|"
    r"\bno (?:official |security |available )*(?:patch|fix)(?:es)?\b(?! (?:tuesday|management))|"
    r"(?:without|lacks?|awaiting|ahead of) (?:a |an |any )?(?:official )?(?:patch(?:es)?|fix(?:es)?)\b|"
    r"(?:has|have) (?:not|yet to) (?:been )?(?:patch|fix|release|issue)\w*|"
    r"(?:won't|will not) (?:be )?(?:patch|fix)\w*",
    re.I,
)
_FIX = re.compile(
    r"\bunpatched\b(?! (?:systems?|servers?|devices?|instances?|installations?|machines?|versions?))|"
    r"\bno (?:official |security |available )*(?:patch|fix|update)(?:es)?\b(?! (?:tuesday|management))|"
    r"(?:without|lacks?|awaiting|ahead of) (?:a |an |any )?(?:official )?(?:patch(?:es)?|fix(?:es)?)\b|"
    r"(?:remains?|still|is|are) unpatched|"
    r"(?:has|have) (?:not|yet to) (?:been )?(?:patch|fix|release|issue)\w*|"
    r"(?:won't|will not) (?:be )?(?:patch|fix)\w*",
    re.I,
)
_FIX = re.compile(
    r"\b(?:patch(?:es|ed)?|fix(?:es|ed)?|updates?)\b(?=[^.]{0,80}\b(?:flaws?|bugs?|vulnerabilit|zero[- ]day|issues?|releas|availab))|"
    r"\b(?:releas|issu|ship|push|roll)\w+[^.]{0,60}\b(?:patch(?:es)?|fix(?:es)?|security updates?|updates?|hotfix(?:es)?)\b|"
    r"\b(?:newly|recently|now|since)[- ]patched\b|"
    r"\b(?:has|have|had) been (?:patched|fixed|addressed|resolved)\b|"
    r"\b(?:patched|fixed|addressed|resolved) (?:in|by|with|last|this|on)\b|"
    r"\bemergency (?:patch|fix|update)\b|"
    r"\b(?:upgrade|update) to (?:version )?v?\d",
    re.I,
)


def fix_status(title: str, text: str) -> str:
    """'none' (no fix yet), 'available', or '' when the story does not say."""
    title, whole = _flat(title), _flat(f"{title}. {text}")
    if _NO_FIX.search(title):
        return "none"
    if _FIX.search(title):
        return "available"
    if _NO_FIX.search(whole):
        return "none"
    if _FIX.search(whole):
        return "available"
    return ""


# ── What can an attacker do with it? ─────────────────────────────────────

_ABILITIES: list[tuple[str, re.Pattern[str]]] = [
    ("run_code", re.compile(
        r"remote code execution|\brce\b|(?:arbitrary|remote|malicious|unauthenticated|attacker) (?:\w+ )?(?:code|commands?)|"
        r"(?:execute|run|inject)(?:s|ing)? (?:\w+[- ]){0,3}(?:code|commands?)|code execution|command injection", re.I)),
    ("no_login", re.compile(
        r"\bunauthenticated\b|\bpre-?auth(?:entication)?\b|without (?:a |any |needing (?:a )?)?(?:valid )?(?:login|logging in|password|credentials|authentication|authenticating)|"
        r"(?:requir|need)\w* no (?:login|password|authentication|credentials)|no (?:login|authentication|password) (?:is )?(?:required|needed)", re.I)),
    ("skip_login", re.compile(
        r"auth(?:entication)?[- ]bypass|bypass(?:es|ing)? (?:\w+ ){0,2}(?:authentication|login)|improper authenti\w+|"
        r"(?:hijack|take over) (?:\w+ ){0,2}accounts?|account takeover", re.I)),
    ("full_control", re.compile(
        r"privilege[- ]escalation|(?:gain|grants?|obtain|get)(?:s|ing)? (?:\w+ ){0,2}(?:root|admin(?:istrator)?|system)\b(?:[- ](?:access|privileges|rights|level))?|"
        r"(?:elevate|escalate)(?:s|d)? (?:\w+ ){0,2}privileges|low-privilege\w* [^.]{0,30}root|full (?:\w+ )?(?:takeover|control|root access|compromise)|"
        r"admin(?:istrator)? takeover", re.I)),
    ("spreads", re.compile(r"\bwormable\b|self[- ](?:spreading|propagating|replicating)|\bworm(?:s|ing)?\b", re.I)),
    ("escape", re.compile(r"(?:vm|sandbox|container|guest)[- ]escape|escape (?:the |a )?(?:vm|sandbox|container)", re.I)),
    ("zero_click", re.compile(r"\b(?:zero|0|no)[- ]click\b", re.I)),
    ("leak", re.compile(
        r"information disclosure|(?:leak|expos|disclos|steal)\w* (?:\w+ ){0,3}(?:data|memory|keys?|secrets?|credentials?|tokens?|files?)", re.I)),
    ("crash", re.compile(r"denial[- ]of[- ]service|\bdos\b|\bcrash(?:es|ing)?\b|disrupt firewalls", re.I)),
]


def abilities(text: str) -> list[str]:
    flat = _flat(text)
    found = [name for name, pattern in _ABILITIES if pattern.search(flat)]
    if "no_login" in found and "skip_login" in found:
        found.remove("skip_login")
    return found


# ── How many people? ─────────────────────────────────────────────────────

_PEOPLE = (
    r"(?:people|users|customers|patients|accounts|email addresses|individuals|passengers|employees|members|players|"
    r"citizens|residents|subscribers|guests|students|clients|card(?:s|holders)|credit cards|card numbers|records|workers|voters|drivers)"
)
_SCALE = re.compile(
    r"(?P<hedge>up to|more than|over|at least|nearly|about|around|roughly|almost|some|an estimated)?\s*"
    r"(?P<number>\d{1,3}(?:,\d{3})+|\d+(?:\.\d+)?)\s*(?P<plus>\+)?\s*(?P<unit>million|billion|thousand|[MBK]\b)?(?P<plus2>\+)?\s+"
    rf"(?:(?!(?:of|and|or|to|by)\b)[\w\-’']+\s+){{0,2}}?(?P<who>{_PEOPLE})\b",
    re.I,
)
_UNIT = {"million": 1e6, "m": 1e6, "billion": 1e9, "b": 1e9, "thousand": 1e3, "k": 1e3}
_BREACHY = re.compile(
    r"breach|leak|stole|stolen|expos|impact|affect|hack|compromis|victim|infect|scam|fraud|steal", re.I
)


def people_affected(text: str) -> tuple[int, str] | None:
    """(count, "26.5 million users") for the largest group a story mentions."""
    best: tuple[int, str] | None = None
    for sentence in re.split(r"(?<=[.!?])\s+", _flat(text)):
        if not _BREACHY.search(sentence):
            continue
        for match in _SCALE.finditer(sentence):
            number = float(match["number"].replace(",", ""))
            unit = (match["unit"] or "").lower()
            count = int(number * _UNIT.get(unit, 1))
            if count < 1000:
                continue
            hedge = (match["hedge"] or "").lower()
            if match["plus"] or match["plus2"]:
                hedge = "more than"
            words = {"m": "million", "b": "billion", "k": "thousand"}.get(unit, unit)
            label = " ".join(p for p in (hedge, match["number"], words, match["who"].lower()) if p)
            if best is None or count > best[0]:
                best = (count, label)
    return best


_DATA_KINDS: list[tuple[str, re.Pattern[str]]] = [
    ("passwords", re.compile(r"\b(?:passwords|master passwords|login credentials)\b", re.I)),
    ("health records", re.compile(r"\b(?:health|medical|patient) (?:data|records?|information)\b", re.I)),
    ("payment card details", re.compile(r"\b(?:credit|payment|debit)[- ]card|\bcard (?:numbers|details|data)\b", re.I)),
    ("ID documents", re.compile(r"\b(?:passports?|identity documents?|id verification|kyc|driver'?s licen[cs]es?)\b", re.I)),
    ("Social Security numbers", re.compile(r"social security numbers?", re.I)),
    ("email addresses", re.compile(r"\bemail addresses\b", re.I)),
    ("phone numbers", re.compile(r"\bphone numbers\b", re.I)),
    ("bank details", re.compile(r"\bbank (?:account )?(?:details|numbers|information)\b", re.I)),
    ("location data", re.compile(r"\blocation data\b", re.I)),
]


def data_exposed(text: str) -> list[str]:
    flat = _flat(text)
    if not re.search(r"breach|leak|stole|stolen|expos|steal", flat, re.I):
        return []
    return [name for name, pattern in _DATA_KINDS if pattern.search(flat)][:3]


# ── Essential services ───────────────────────────────────────────────────

_SERVICES: list[tuple[str, re.Pattern[str]]] = [
    ("energy", re.compile(r"\benergy (?:compan|sector|firm|giant|grid)\w*|power (?:grid|giant|plant|compan)\w*|electricity|\bpipelines?\b|oil and gas|utilit(?:y|ies)\b", re.I)),
    ("water", re.compile(r"\bwater (?:utilit|system|treatment|sector|supply)\w*", re.I)),
    ("healthcare", re.compile(r"\bhospitals?\b|healthcare|health system|medical device|patients?\b", re.I)),
    ("transport", re.compile(r"\bairports?\b|\bairlines?\b|railway|\brail (?:operator|network)|\bports?\b(?= (?:authority|operat|of|,))|border[- ]control", re.I)),
    ("finance", re.compile(r"\bbanks?\b|\bbanking\b|payment (?:gateway|processor)|stock exchange", re.I)),
    ("government", re.compile(r"\bgovernments?\b|\bministr(?:y|ies)\b|federal (?:agenc|organi)\w*|justice department|parliament|\bmunicipal\w*|state agenc\w*|defen[cs]e (?:ministry|contractor|sector)", re.I)),
    ("telecoms", re.compile(r"\btelecoms?\b|mobile operator|internet provider|\bISPs?\b")),
]


def services_hit(text: str) -> list[str]:
    flat = _flat(text)
    return [name for name, pattern in _SERVICES if pattern.search(flat)]
