# Security

## Report a problem

Please report it privately with [this form](https://github.com/gurumanie-singh/threat-brief/security/advisories/new), not in a public issue. Say which page or file it is about, what you did and what happened.

Only the current version, the one on [threat-brief.forfriendsake.com](https://threat-brief.forfriendsake.com/), is maintained.

## How it is protected

The site has no server, no accounts, no cookies and nothing to send in. What can go wrong comes in through the news feeds, through the packages it is built with, or through its automation. Each has its own limits.

**Feeds.** Nothing in them is trusted, because any of them could be hacked.

- Downloads use HTTPS, go only to the sites in `feeds.yaml`, also after a redirect, and stop at 8 MB or 30 seconds (`scripts/download.py`).
- Each feed is read by its own process with a time and memory limit, so a bad one only stops itself (`scripts/fetch_feeds.py`).
- A story may only link to its own publisher. HTML and invisible characters are removed, and one source can fill at most half of a day (`scripts/safety.py`, `scripts/process_articles.py`).

**Pages.** Text is escaped. A content security policy on every page stops anything that is not part of this repository from running or loading.

**Packages and automation.**

- Every package is pinned to a checksum, and every GitHub action to a commit.
- The job that reads feeds and runs those packages cannot write to the repository. The one that can write installs nothing, and first checks every page, link, script and file (`scripts/check_site.py`). If something is off, the site keeps its previous version.
- The email password is only available to the step that sends the email.

`tests/test_safety.py` attacks each of these on every change.

## What GitHub Pages does not offer

It cannot send response headers of its own, such as `Strict-Transport-Security`, `X-Frame-Options` or `Permissions-Policy`. HTTPS is enforced by GitHub, and the pages hold nothing to log in to or to click that another site could abuse.
