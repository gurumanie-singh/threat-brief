"""The rules that keep other people's text and links from doing harm.

They apply three times: when stories come in, when pages are built, and in
check_site.py before anything is published. That last check installs nothing,
so this file uses the standard library only.
"""

from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urlsplit

REPOSITORY = "https://github.com/gurumanie-singh/threat-brief"

# What a page may do. Browsers block everything else, so a script that slipped
# into a story could not run, load anything or send anything to another site.
POLICY = "; ".join((
    "default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self'", "font-src 'self'", "connect-src 'self'",
    "manifest-src 'self'", "base-uri 'none'", "form-action 'none'", "require-trusted-types-for 'script'", "trusted-types 'none'",
))

_HOST = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")

# Characters nobody can see, from first to last. "\u202Egpj.exe" reads as "exe.jpg",
# which is how a headline could be made to lie.
_INVISIBLE = (
    (0x00, 0x08), (0x0E, 0x1F), (0x7F, 0x9F),  # control codes, but not tabs and line ends
    (0x202A, 0x202E), (0x2060, 0x206F), (0x200B, 0x200F), (0x061C, 0x061C),  # reversed, joined and zero-width text
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x180B, 0x180F), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFF0, 0xFFFB),  # marks without a shape
    (0x115F, 0x1160), (0x17B4, 0x17B5), (0x3164, 0x3164), (0xFFA0, 0xFFA0),  # letters that are blank
    (0xD800, 0xDFFF),  # halves of characters, which cannot be saved
    (0xE0000, 0xE0FFF),  # tags, a hidden alphabet
)
_REMOVE = dict.fromkeys(code for first, last in _INVISIBLE for code in range(first, last + 1))


def on_site(url: str, sites: Iterable[str]) -> bool:
    """True for a plain https address on one of these sites, or on a subdomain of one."""
    try:
        parts = urlsplit(url)
        host, port = (parts.hostname or "").lower(), parts.port
    except ValueError:
        return False
    # Browsers read "https://evil.example\.good.example/" as evil.example. The pattern refuses such tricks.
    plain = parts.scheme == "https" and port is None and "@" not in parts.netloc and _HOST.fullmatch(host)
    return bool(plain) and any(host == site or host.endswith(f".{site}") for site in sites)


def safe_link(url: str, sites: Iterable[str]) -> str:
    """The address, tidied, or "" when it does not lead to one of these sites."""
    url = re.sub(r"^http://", "https://", visible(url).strip(), flags=re.I)
    return urlsplit(url).geturl() if on_site(url, sites) else ""


def visible(text: str) -> str:
    """The text without characters that readers cannot see."""
    return text.translate(_REMOVE)
