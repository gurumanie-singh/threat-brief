"""Turn feed HTML into clean, readable text and pick a sensible summary."""

from __future__ import annotations

import html
import re

from scripts.safety import visible

_BLOCK_END = re.compile(r"</(?:p|div|li|ul|ol|h[1-6]|tr|table|section|blockquote)>", re.I)
_CELL_END = re.compile(r"</t[dh]>", re.I)
_LINE_BREAK = re.compile(r"<br\s*/?>", re.I)
_DROP = [
    (re.compile(rf"<{name}\b.*?</{name}>", re.I | re.S), re.compile(f"</{name}>", re.I))
    for name in ("script", "style", "figure", "figcaption", "iframe")
]
_TAG, _TAG_END = re.compile(r"<[^>]+>"), re.compile(">")

# Leftovers that feeds glue onto the end of an excerpt.
_TAIL = re.compile(
    r"\s*(?:\[\s*(?:\.\.\.|…|&#8230;)?\s*\]|"
    r"The post .{0,200}? appeared first on .{0,80}|"
    r"Continue reading.{0,80}|Read more\.?)\s*$",
    re.I | re.S,
)

_CUT_MARK = re.compile(r"\s*\[\s*(?:\.\.\.|…)\s*\]\s*")

_EMOJI = re.compile(
    "[\U0001F300-\U0001FAFF\U00002600-\U000027BF\U0000FE0F\U0000200D\U00002139\U00002B50]+"
)

# A lone word that is a heading, not a summary.
_HEADING = re.compile(
    r"^(?:tl;?dr|summary|purpose|overview|background|introduction|key takeaways|"
    r"executive summary|view csaf|at a glance)\s*:?\s*$",
    re.I,
)
_LEADING_LABEL = re.compile(r"^(?:tl;?dr|summary|overview)\s*[:\-–—]\s*", re.I)

# Full stops that do not end a sentence.
_ABBREVIATION = re.compile(
    r"(?:\b(?:[A-Z]|Inc|Corp|Ltd|Co|Dr|Mr|Ms|Mrs|St|No|vs|etc|Jr|Sr|Gen|Sen|Rep|Gov|Prof|approx|ca)"
    r"|\be\.g|\bi\.e|\ba\.k\.a)\.$"
)
_ENDED = re.compile(r"[.!?…][\"'”’)\]]*$")
# Words a finished sentence does not end on.
_UNFINISHED = re.compile(
    r"(?:\b(?:a|an|the|and|or|but|of|to|in|on|at|by|for|from|with|as|that|which|who|into|than|its|their|"
    r"his|her|is|are|was|were|be|been|has|have|had|will|can|could|may|after|before|while|when|where|via|if|not)"
    r"|[,;:–—-])$",
    re.I,
)
# "CVE-2026-1 Acme Box Path Traversal Vulnerability": a row of a list, not a sentence.
_LIST_ROW = re.compile(r"^CVE-\d{4}-\d{4,}\b[^.!?]*$")
_SENTENCE_GAP = re.compile(r"(?<=[.!?])[\"'”’)]*\s+(?=[\"'“‘(]?[A-Z0-9])")


def _remove(pattern: re.Pattern[str], end: re.Pattern[str], text: str, instead: str) -> str:
    """Replace every match, looking no further than the last place where one can end.

    In a text of a million "<" without a ">", each "<" would otherwise be followed to
    the very end in vain. That takes hours, and would stop the update for good.
    """
    last = max((match.end() for match in end.finditer(text)), default=0)
    return pattern.sub(instead, text[:last]) + text[last:]


def plain_text(markup: str) -> str:
    """Strip HTML, keeping paragraph breaks and decoding every entity."""
    if not markup:
        return ""
    text = markup
    for pattern, end in _DROP:
        text = _remove(pattern, end, text, " ")
    text = _LINE_BREAK.sub("\n", text)
    text = _CELL_END.sub(" \n", text)
    text = _BLOCK_END.sub("\n\n", text)
    text = _remove(_TAG, _TAG_END, text, "")
    # Some feeds escape twice ("&amp;amp;"), so decode until it settles.
    for _ in range(3):
        decoded = html.unescape(text)
        if decoded == text:
            break
        text = decoded
    text = visible(_EMOJI.sub("", text)).replace("\u00a0", " ")
    lines = [re.sub(r"[ \t\r\f\v]+", " ", line).strip() for line in text.split("\n")]
    text = "\n".join(lines)
    text = re.sub(r"(?<=[\w)”’\"])\s+([,;:!?])", r"\1", text)
    text = re.sub(r"(?<=[\w)”’\"])[ \t]+\.(?=\s|$)", ".", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def one_line(markup: str) -> str:
    """Clean text for a headline: no HTML, no entities, single spaces."""
    return re.sub(r"\s+", " ", plain_text(markup)).strip()


def split_sentences(text: str) -> list[str]:
    """Split into sentences without breaking on "U.S." or "Inc."."""
    flat = re.sub(r"\s+", " ", text or "").strip()
    if not flat:
        return []
    sentences: list[str] = []
    start = 0
    for gap in _SENTENCE_GAP.finditer(flat):
        candidate = flat[start:gap.start()].strip()
        if _ABBREVIATION.search(candidate[-24:]):
            continue
        # Keep a closing quote with the sentence it belongs to.
        closing = re.match(r"[\"'”’)]*", flat[gap.start():gap.end()]).group(0)
        sentences.append((candidate + closing).strip())
        start = gap.end()
    tail = flat[start:].strip()
    if tail:
        sentences.append(tail)
    return sentences


def shorten(text: str, limit: int) -> str:
    """Cut at a sentence end when possible, otherwise at a word."""
    text = re.sub(r"\s+", " ", text or "").strip()
    if len(text) <= limit:
        return text
    kept = ""
    for sentence in split_sentences(text[:limit + 1]):  # one character more, so the last sentence does not seem to fit
        joined = f"{kept} {sentence}".strip()
        if len(joined) > limit:
            break
        kept = joined
    if len(kept) >= limit * 0.4:
        return kept
    return text[:limit].rsplit(" ", 1)[0].rstrip(" ,.;:–—-") + "…"


def paragraphs(text: str) -> list[str]:
    """Paragraphs that carry a real sentence, without headings or labels."""
    result = []
    for block in re.split(r"\n\s*\n", text or ""):
        block = _TAIL.sub("", re.sub(r"\s+", " ", block)).strip()
        block = _LEADING_LABEL.sub("", _CUT_MARK.sub(" ", block)).replace("...", "…").strip()
        if not block or _HEADING.match(block):
            continue
        ends_like_sentence = bool(re.search(r"[.!?…][\"'”’)]*$", block))
        if len(block) < 40 and not ends_like_sentence:
            continue
        result.append(block)
    return result


def unrepeated(text: str, seen: set[str]) -> list[str]:
    """The sentences that are not in `seen` yet, which then includes them."""
    fresh = []
    for sentence in split_sentences(text):
        key = re.sub(r"\W+", " ", sentence).strip().lower()
        if key and key not in seen and not _LIST_ROW.match(sentence):
            seen.add(key)
            fresh.append(sentence)
    return fresh


def finish(sentences: list[str]) -> list[str]:
    """Feeds cut text at a fixed length. Never stop halfway without showing it."""
    if not sentences or _ENDED.search(sentences[-1]):
        return sentences
    *before, last = sentences
    if _UNFINISHED.search(last):
        return before or [last.rstrip(" ,;:–—-") + "…"]
    return [*before, last + ("…" if before else ".")]


def summarise(text: str, limit: int = 340, sentences: int = 2) -> str:
    """The first real sentences of a story, or "" when there are none."""
    blocks = paragraphs(text)
    if not blocks:
        return ""
    picked: list[str] = []
    for sentence in unrepeated(" ".join(blocks[:3]), set()):
        if len(sentence) < 20 and not picked:
            continue
        picked.append(sentence)
        if len(picked) >= sentences:
            break
    summary = shorten(" ".join(finish(picked)) or blocks[0], limit)
    return re.sub(r"\.\.\.$", "…", summary)


def rest_of(text: str, summary: str, limit: int = 600) -> list[str]:
    """What the excerpt says beyond the summary, kept short: the full story is the publisher's."""
    seen: set[str] = set()
    unrepeated(summary, seen)
    result: list[str] = []
    for block in paragraphs(text):
        fresh = shorten(" ".join(finish(unrepeated(block, seen))), limit)
        if len(fresh) >= 40:
            result.append(fresh)
            limit -= len(fresh)
        if limit < 120:
            break
    return result
