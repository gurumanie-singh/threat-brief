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
# into a story could not run, load anything or send anything.
POLICY = "; ".join((
    "default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self'", "font-src 'self'",
    "manifest-src 'self'", "base-uri 'none'", "form-action 'none'", "require-trusted-types-for 'script'", "trusted-types 'none'",
))

_HOST = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")

# Characters nobody can see: control codes, and marks that reverse or hide text.
# "\u202Egpj.exe" reads as "exe.jpg", which is how a headline could be made to lie.
_INVISIBLE = re.compile(
    "[\u0000-\u0008\u000e-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f"
    "\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ud800-\udfff\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb"
    "\U000e0000-\U000e0fff]"
)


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
    return _INVISIBLE.sub("", text)
