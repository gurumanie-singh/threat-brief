"""Download one file from another site, without trusting that site.

Every feed and every official record comes through here. A hacked or broken site
could otherwise send the update somewhere else, fill its memory, or never finish,
and take the whole news site down with it.
"""

from __future__ import annotations

import threading
import urllib.request
import zlib
from typing import Any, Iterable
from urllib.parse import urlsplit

from scripts.safety import REPOSITORY, on_site

HEADERS = {
    "User-Agent": f"threat-brief/2.0 (+{REPOSITORY})",
    "Accept": "application/rss+xml, application/atom+xml, application/json, application/xml;q=0.9, */*;q=0.5",
    "Accept-Encoding": "gzip",
}
MAX_BYTES = 8_000_000
MAX_SECONDS = 30


class Refused(Exception):
    """The other site did something this program does not allow."""


class _StayOnSite(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def __init__(self, sites: tuple[str, ...]) -> None:
        self.sites = sites

    def redirect_request(self, request: Any, response: Any, code: int, message: str, headers: Any, url: str) -> Any:
        if not on_site(url, self.sites):
            raise Refused(f"redirected to {urlsplit(url).hostname or 'an unknown place'}")
        return super().redirect_request(request, response, code, message, headers, url)


def _read(url: str, sites: tuple[str, ...], limit: int) -> bytes:
    opener = urllib.request.build_opener(_StayOnSite(sites))
    request = urllib.request.Request(url, headers=HEADERS)
    body = bytearray()
    with opener.open(request, timeout=20) as response:
        zipped = response.headers.get("Content-Encoding", "").lower() == "gzip"
        unzip = zlib.decompressobj(zlib.MAX_WBITS | 16) if zipped else None
        while chunk := response.read1(65536):
            # Unpacks only as far as the limit: a small file can hold gigabytes of nothing.
            body += unzip.decompress(chunk, limit + 1 - len(body)) if unzip else chunk
            if len(body) > limit:
                raise Refused(f"larger than {limit / 1e6:g} MB")
    return bytes(body)


def download(url: str, sites: Iterable[str], *, limit: int = MAX_BYTES, seconds: float = MAX_SECONDS) -> bytes:
    """The file at an https address on one of these sites. Raises when it breaks a limit."""
    sites = tuple(sites)
    if not on_site(url, sites):
        raise Refused("not an https address on an expected site")
    outcome: list[bytes | Exception] = []

    def work() -> None:
        try:
            outcome.append(_read(url, sites, limit))
        except Exception as exc:
            outcome.append(exc)

    # In a thread that may be left behind, because a site can keep sending one byte at a time.
    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(seconds)
    if not outcome:
        raise Refused(f"took longer than {seconds:g} seconds")
    if isinstance(outcome[0], Exception):
        raise outcome[0]
    return outcome[0]
