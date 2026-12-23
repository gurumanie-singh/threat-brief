"""Whole-word keyword matching.

Keywords used to be matched as raw substrings, so "rat" matched "cyberattack"
and "aws " matched "flaws ". Everything that looks for words in a story now goes
through this module instead.

Rules for writing a keyword:
  phishing      matches the whole word, in any case
  exploit*      matches any ending: exploited, exploiting, exploitation
  RAT           contains a capital, so it must match exactly (not "rat")
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Iterable

_BEFORE = r"(?<![A-Za-z0-9])"
_AFTER = r"(?![A-Za-z0-9])"


def _term_to_regex(term: str) -> str:
    term = term.strip()
    wildcard = term.endswith("*")
    body = re.escape(term.rstrip("*")).replace(r"\ ", r"[\s\-]+")
    # Plain words may take a simple plural; exact-case terms may take a small "s".
    ending = r"[A-Za-z]*" if wildcard else r"(?:s|'s|’s)?"
    regex = f"{_BEFORE}{body}{ending}{_AFTER}"
    if term == term.lower():
        return f"(?i:{regex})"
    return regex


@lru_cache(maxsize=512)
def _compile(terms: tuple[str, ...]) -> re.Pattern[str] | None:
    cleaned = [t for t in terms if t and t.strip().strip("*")]
    if not cleaned:
        return None
    # Longest first, so "Latin America" wins over "America".
    cleaned.sort(key=len, reverse=True)
    return re.compile("|".join(_term_to_regex(t) for t in cleaned))


def contains_any(text: str, terms: Iterable[str]) -> bool:
    """True when any keyword appears in the text as a whole word."""
    pattern = _compile(tuple(str(t) for t in terms))
    return bool(pattern and pattern.search(text))


def labels_for(text: str, keyword_map: dict[str, list[str]]) -> list[str]:
    """Names from a {name: [keywords]} map whose keywords appear in the text."""
    return sorted(
        name for name, terms in (keyword_map or {}).items()
        if contains_any(text, terms or [])
    )
