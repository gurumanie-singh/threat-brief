"""The last check before anything is published.

The pages are built from other people's news, with the help of other people's code.
This check depends on neither. It installs nothing, runs in a job of its own, and
compares what was built with what this repository allows. If anything is off, nothing
is published: readers keep the previous version and the run turns red.

  python -m scripts.check_site FOLDER     the folder that holds docs/ and data/
"""

from __future__ import annotations

import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from scripts.safety import POLICY, REPOSITORY, on_site, visible

ROOT = Path(__file__).resolve().parent.parent
MAX_FILES, MAX_BYTES = 5000, 5_000_000

PAGE = re.compile(r"(?:index|404|archive/index|daily/\d{4}-\d\d-\d\d|articles/[0-9a-f]{16})\.html")
DATA = re.compile(r"(?:vulns|state|last_updated|days/\d{4}-\d\d-\d\d)\.json")
OTHER = {"CNAME", ".nojekyll", ".well-known/security.txt", "manifest.webmanifest"}

# Every page has to begin like this, so the browser knows the rules before it reads anything else.
START = re.compile(
    r'<!DOCTYPE html>\s*<html lang="en"[^<>]*>\s*<head>\s*<meta charset="utf-8">\s*(?:<meta name="viewport"[^<>]*>\s*)?'
    + re.escape(f'<meta http-equiv="Content-Security-Policy" content="{POLICY}">')
)
TAGS = frozenset(
    "a article b body br button canvas circle dd details div dl dt footer form h1 h2 h3 head header html i input li link "
    "main meta nav ol option output p path script section select span strong summary svg table tbody td th thead time "
    "title tr ul".split()
)
SCRIPT = re.compile(r"assets/(?:theme|app|globe)\.js\?v=[0-9a-f]{8}")
REPORTING = re.compile(
    rf"Contact: {re.escape(REPOSITORY)}/security/advisories/new\nExpires: \d{{4}}-\d\d-01T00:00:00Z\n"
    rf"Preferred-Languages: en\nPolicy: {re.escape(REPOSITORY)}/security/policy\n(?:Canonical: https://\S+/\.well-known/security\.txt\n)?"
)


def settings(text: str) -> tuple[set[str], str]:
    """The news sites and the site's own address, from feeds.yaml.

    Read line by line, because a YAML library would be something to install.
    """
    found = re.findall(r"^\s+(?:- )?(url|links|site_base_url):[ \t]*([^#\n]*)", text, re.M)
    values = [(key, value.strip().strip("\"'")) for key, value in found]
    sites = {site for key, value in values if key == "links" for site in value.split()}
    sites |= {(urlsplit(value).hostname or "").removeprefix("www.") for key, value in values if key == "url"}
    return sites, next((value.rstrip("/") for key, value in values if key == "site_base_url"), "")


class _Page(HTMLParser):
    """Collects everything on one page that this site never writes itself."""

    def __init__(self, page: Path, docs: Path, sites: set[str], home: str) -> None:
        super().__init__()
        self.page, self.docs, self.sites, self.home = page, docs, sites, home
        self.problems: list[str] = []
        self.scripts = 0
        self.data: list[str] | None = None  # the text of the script that is being read, when it holds data
        html = page.read_text(encoding="utf-8")
        if not START.match(html):
            self.problems.append("does not start with the content security policy")
        if visible(html) != html:
            self.problems.append("holds characters that nobody can see")
        self.feed(html)
        self.close()
        # Browsers and this parser can disagree on where a script starts and ends. These counts leave no room for that.
        starts, ends = len(re.findall(r"<\s*script", html, re.I)), len(re.findall(r"<\s*/\s*script", html, re.I))
        if not starts == ends == html.count("</script>") == self.scripts or self.data is not None:
            self.problems.append("has a hidden script")

    def _local(self, address: str) -> str:
        """The part of an address inside this site, or "" when it leads elsewhere."""
        if self.home and address.startswith(f"{self.home}/"):
            return address[len(self.home) + 1:] or "index.html"
        path = re.split(r"[?#]", address)[0]
        if not path or path.startswith("/") or ":" in path or "\\" in path:
            return ""
        target = (self.page.parent / path).resolve()
        return target.relative_to(self.docs).as_posix() if target.is_relative_to(self.docs) and target.is_file() else ""

    def _may_link(self, address: str) -> bool:
        return (
            address.startswith("#") or address == REPOSITORY or bool(self._local(address))
            or on_site(address, {*self.sites, "www.cve.org"})
        )

    def handle_starttag(self, tag: str, attributes: list[tuple[str, str | None]]) -> None:
        values = {name: value or "" for name, value in attributes}
        if tag not in TAGS or len(values) != len(attributes):
            self.problems.append(f"has <{tag}>")
        for name, value in values.items():
            if name.startswith("on") or name in ("style", "srcdoc", "action", "formaction", "ping") or ":" in name:
                self.problems.append(f"has <{tag} {name}>")
            if name == "src" and tag != "script":
                self.problems.append(f"loads {value!r}")
        if tag == "script":
            self.scripts += 1
            source = values.get("src", "").removeprefix(f"{self.home}/").removeprefix("../")
            if values.get("type") == "application/json" and "src" not in values:
                self.data = []
            elif not SCRIPT.fullmatch(source):
                self.problems.append(f"runs {values.get('src', 'a script of its own')!r}")
        elif tag == "link" and values.get("rel") != "canonical":
            if not self._local(values.get("href", "")).startswith(("assets/", "manifest.")):
                self.problems.append(f"loads {values.get('href')!r}")
        elif "href" in values and not self._may_link(values["href"]):
            self.problems.append(f"links to {values['href']!r}")
        if values.get("http-equiv", "Content-Security-Policy") != "Content-Security-Policy":
            seconds, _, address = values.get("content", "").partition("; url=")
            if values["http-equiv"] != "refresh" or seconds != "0" or not self._may_link(address):
                self.problems.append(f"sends the reader to {values.get('content')!r}")

    def handle_data(self, data: str) -> None:
        if self.data is not None:
            self.data.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self.data is not None:
            if not _is_json("".join(self.data)):
                self.problems.append("has unreadable data")
            self.data = None

    def _unexpected(self, text: str) -> None:
        self.problems.append(f"has a comment or an instruction: {text[:60]!r}")

    handle_comment = handle_pi = unknown_decl = _unexpected


def _is_json(text: str) -> bool:
    try:
        json.loads(text)
    except (ValueError, RecursionError):
        return False
    return True


def _files(folder: Path) -> dict[str, Path]:
    return {path.relative_to(folder).as_posix(): path for path in sorted(folder.rglob("*")) if path.is_symlink() or not path.is_dir()}


def check(built: Path, root: Path = ROOT) -> list[str]:
    """Everything that is wrong with a finished build, in words."""
    built = built.resolve()
    docs, data = _files(built / "docs"), _files(built / "data")
    sites, home = settings((root / "feeds.yaml").read_text(encoding="utf-8"))
    problems = []

    if "index.html" not in docs:
        problems.append("docs/index.html is missing")
    if len(docs) + len(data) > MAX_FILES:
        problems.append(f"{len(docs) + len(data)} files, and {MAX_FILES} is the limit")
    for name, path in [(f"docs/{n}", p) for n, p in docs.items()] + [(f"data/{n}", p) for n, p in data.items()]:
        if path.is_symlink() or not path.is_file():
            problems.append(f"{name} is not a plain file")
        elif path.stat().st_size > MAX_BYTES:
            problems.append(f"{name} is too large")
    if problems:
        return problems

    # Scripts, styles, fonts and pictures: exactly the files in static/, byte for byte.
    ours = _files(root / "static")
    assets = {name.removeprefix("assets/"): path for name, path in docs.items() if name.startswith("assets/")}
    for name in sorted(ours.keys() | assets.keys()):
        if name not in ours or name not in assets or ours[name].read_bytes() != assets[name].read_bytes():
            problems.append(f"docs/assets/{name} is not the file in static/")

    known = root / "docs" / "CNAME"
    domains = {(urlsplit(home).hostname or "") + "\n", known.read_text(encoding="utf-8") if known.exists() else ""}
    if "CNAME" in docs and docs["CNAME"].read_text(encoding="utf-8") not in domains:
        problems.append("docs/CNAME moves the site to another address")

    if ".well-known/security.txt" in docs and not REPORTING.fullmatch(docs[".well-known/security.txt"].read_text(encoding="utf-8")):
        problems.append("docs/.well-known/security.txt names another place to report problems to")

    for name, path in docs.items():
        if PAGE.fullmatch(name):
            try:
                problems += [f"docs/{name} {problem}" for problem in _Page(path, built / "docs", sites, home).problems]
            except UnicodeDecodeError:
                problems.append(f"docs/{name} is not readable")
        elif name not in OTHER and not name.startswith("assets/"):
            problems.append(f"docs/{name} does not belong there")
    for name, path in data.items():
        if not DATA.fullmatch(name) or not _is_json(path.read_text(encoding="utf-8")):
            problems.append(f"data/{name} does not belong there or is not readable")
    if "manifest.webmanifest" in docs and "//" in docs["manifest.webmanifest"].read_text(encoding="utf-8"):
        problems.append("docs/manifest.webmanifest points to another site")
    return problems


def main() -> int:
    problems = check(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
    for problem in problems[:25]:
        print(f"  - {problem}")
    if problems:
        print(f"::error title=Not published::{len(problems)} things in the new pages are not allowed. The site keeps its previous version.")
        return 1
    print("Every page passed the check")
    return 0


if __name__ == "__main__":
    sys.exit(main())
