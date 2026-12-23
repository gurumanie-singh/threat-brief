"""How serious is a flaw? Reads scores and wording; never guesses.

A story gets a rating only when something supports it: a CVSS score, or the
source describing the flaw as critical, high, medium or low. News that is not
about a flaw stays unrated, where it used to default to "medium".
"""

from __future__ import annotations

import re

LEVELS = ("critical", "high", "medium", "low")
RANK = {level: position for position, level in enumerate(LEVELS)}

_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

_NUMBER = r"\d{1,2}(?:\.\d)?"
_VERSIONS = {2.0, 3.0, 3.1, 4.0}

# A row of a CISA advisory table: "3.1  9.8  CRITICAL"
_TABLE_ROW = re.compile(rf"\b[234]\.\d\s+({_NUMBER})\s+(?:NONE|LOW|MEDIUM|HIGH|CRITICAL)\b")
# The advisory header: "v3 9.8"
_HEADER = re.compile(rf"\bv[234](?:\.\d)?\s+({_NUMBER})\b")
# "9.8-rated", "7.5-Rated"
_RATED = re.compile(rf"(?<![\d.])({_NUMBER})[- ]rated\b", re.I)
# "9.8/10", "9.8 out of 10"
_OUT_OF_TEN = re.compile(rf"(?<![\d.])({_NUMBER})\s*(?:/|out of)\s*10(?:\.0)?\b", re.I)
# "Critical ASP.NET Flaw (9.8)"
_BRACKETS = re.compile(r"\b(?:flaw|bug|vulnerability|vulnerabilities)\s*\((\d{1,2}\.\d)\)", re.I)
# Everything shortly after "CVSS", so a version can be told from a score.
_CVSS = re.compile(r"CVSS(?!:\d\.\d/)([^.\n]{0,12}(?:\.\d)?[^\n]{0,48})", re.I)
_NUMBERS_AFTER = re.compile(rf"(?<![\d.\-])(v(?:ersion)?\s*)?({_NUMBER})(?![\d%])(?!\.\d)", re.I)

_FLAW_WORD = r"(?:flaw|bug|vulnerabilit(?:y|ies)|rce|zero[- ]day|security (?:issue|hole|release)|patch(?:es)?|severity)"
_NOT_A_RATING = r"(?!\s+(?:infrastructure|national|sectors?|services?|systems?|operators?|networks?|role|industr))"
_CRITICAL_WORDS = re.compile(
    rf"\bcritical{_NOT_A_RATING}\b(?=.{{0,60}}\b{_FLAW_WORD})|"
    rf"\b(?:max(?:imum)?|critical)[- ]severity\b|\brated critical\b|"
    rf"\b{_FLAW_WORD}\b.{{0,20}}\bis critical\b",
    re.I | re.S,
)
_HIGH_WORDS = re.compile(r"\bhigh[- ]severity\b|\brated high\b", re.I)
_MEDIUM_WORDS = re.compile(r"\b(?:medium|moderate)[- ]severity\b|\brated medium\b", re.I)
_LOW_WORDS = re.compile(r"\blow[- ]severity\b|\brated low\b", re.I)


def extract_cves(text: str) -> list[str]:
    return sorted({match.upper() for match in _CVE.findall(text or "")})


def _valid(value: str) -> float | None:
    score = float(value)
    return score if 0.0 < score <= 10.0 else None


def _scores_after_cvss(text: str) -> list[float]:
    """Scores written near "CVSS", skipping the version number.

    "CVSS 3.1 Flaws Scoring 10.0" -> 10.0      "CVSS score: 9.8" -> 9.8
    "CVSS v3.1 base score of 7.5" -> 7.5       "CVSS 4.0"        -> nothing
    """
    found: list[float] = []
    for match in _CVSS.finditer(text):
        window = match.group(1)
        numbers = list(_NUMBERS_AFTER.finditer(window))
        if not numbers:
            continue
        first = numbers[0]
        value = float(first.group(2))
        said_score = re.search(r"\b(?:scor\w*|rating|rated)\b", window[:first.start()], re.I)
        is_version = bool(first.group(1)) or (value in _VERSIONS and not said_score)
        if is_version:
            following = [
                n for n in numbers[1:]
                if re.search(r"scor|rat|:|=|\bof\b|^\s*$|\(", window[first.end():n.start()], re.I)
            ]
            if not following:
                continue
            value = float(following[0].group(2))
        if 0.0 < value <= 10.0:
            found.append(value)
    return found


def extract_cvss(text: str) -> float | None:
    """The highest CVSS score a story states, or None."""
    if not text:
        return None
    scores: list[float] = []
    for pattern in (_TABLE_ROW, _HEADER, _RATED, _OUT_OF_TEN, _BRACKETS):
        if pattern is _HEADER and "CVSS" not in text:
            continue
        if pattern is _OUT_OF_TEN and not re.search(r"cvss|severity", text, re.I):
            continue
        scores.extend(s for s in (_valid(m) for m in pattern.findall(text)) if s is not None)
    scores.extend(_scores_after_cvss(text))
    return max(scores) if scores else None


def level_for_score(score: float) -> str:
    """CVSS v3 and v4 bands."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def rate(text: str, score: float | None = None) -> tuple[str | None, str]:
    """Return (level, reason). Level is None when nothing supports a rating."""
    if score is not None:
        return level_for_score(score), f"Scored {score:g} out of 10"
    for level, pattern in (
        ("critical", _CRITICAL_WORDS),
        ("high", _HIGH_WORDS),
        ("medium", _MEDIUM_WORDS),
        ("low", _LOW_WORDS),
    ):
        if pattern.search(text or ""):
            return level, f"Described as {level}"
    return None, ""
