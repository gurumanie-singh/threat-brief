# Threat Brief

The day's cybersecurity news from around the world, in plain English and under ten minutes.

**Read it: [threat-brief.forfriendsake.com](https://threat-brief.forfriendsake.com/)**

Threat Brief collects stories from security news sites and government agencies, groups reports of the same event, puts the most urgent first, and explains the jargon. It runs on GitHub Actions and GitHub Pages, so there is no server and nothing to pay for.

## What you get

- **One sentence for the day**, then the stories in order of urgency.
- **Fix first**: flaws that attackers are using, with what to do about each one.
- **One colour for each kind of news**, on its section, its label and its light on the globe. Red is kept for flaws under attack. A label always says the same thing in words.
- **Plain facts under each story**, such as "Attackers are using this now" or "26.5 million users affected".
- **Definitions beside the words they explain**, from [`reference/glossary.yaml`](reference/glossary.yaml).
- **A clear end.** The brief is built to fit in ten minutes, and it tells you when you are caught up.
- **A searchable archive** of the last 30 days.

No AI writes the text. Every line comes from the feed, from CISA or the CVE Program, or from a fixed sentence that a rule selected. Rules can be wrong, so read the original story before you act on it.

## How it works

```
feeds.yaml ─> fetch_feeds ─> process_articles ─> data/days/*.json      stories, stored as plain records
                                   │
                                 vulns ────────> data/vulns.json       official scores and attack reports
                                   │
                                 enrich ───────> what each story means (worked out at build time, never stored)
                                   │
                                 brief ────────> grouped, ranked and fitted to ten minutes
                                   │
                    generate_site ─┴─ send_email
                          │           daily email
                      check_site
                          │
                    docs/ (website)
```

| File in `scripts/` | What it does |
|---|---|
| `download.py`, `safety.py` | The limits on what may come in: which sites, how much, which links |
| `fetch_feeds.py` | Reads each feed and turns every entry into one record |
| `process_articles.py` | Merges new stories into the archive and removes expired ones |
| `vulns.py` | Looks up CVE scores and CISA's list of flaws under attack |
| `severity.py` | Reads CVSS scores and severity wording |
| `signals.py` | Finds the facts: under attack, fix available, people affected |
| `topics.py` | Sorts news into sections and sets opinion and promotions aside |
| `enrich.py` | Combines all of that into the sentences readers see |
| `brief.py` | Groups, ranks and fits the stories to the reading time |
| `generate_site.py` | Writes the website |
| `check_site.py` | Checks every finished page, and stops the update if anything is off |
| `send_email.py`, `scheduler.py` | Build the email and decide when it is due |

Because meaning is worked out at build time, improving a rule corrects the whole archive on the next run.

## Change what it covers

Everything is in [`feeds.yaml`](feeds.yaml): the feeds, the tags and vendors, the time zone and the reading time. A pushed change rebuilds the site within a few minutes. Taking out a feed also takes out its stories.

Keywords match whole words:

| You write | It matches |
|---|---|
| `phishing` | the word in any case |
| `exploit*` | exploited, exploiting, exploitation |
| `RAT` | only RAT, because it has a capital letter |

## Daily email

The email is off until you add three secrets under **Settings > Secrets and variables > Actions**:

| Secret | Value |
|---|---|
| `EMAIL_SENDER` | The Gmail address it is sent from |
| `EMAIL_PASSWORD` | A Gmail [app password](https://support.google.com/accounts/answer/185833), not your normal password |
| `EMAIL_RECEIVER` | Where to send it |

For a provider other than Gmail, also add `SMTP_HOST` and `SMTP_PORT`.

It goes out once a day, on the first run after 07:00 in the `timezone` set in `feeds.yaml`, and covers the last 24 hours. To test it, open **Actions > Daily email > Run workflow** and tick the box to send now. If sending fails, the run turns red.

## When it updates

The site asks GitHub to update it every hour. GitHub delays and skips scheduled runs when it is busy, so in practice expect a few updates a day. The front page always shows when it was last updated. To update it yourself, open **Actions > Update site > Run workflow**.

If you need exact timing, have an outside scheduler call GitHub's ["create a workflow dispatch event"](https://docs.github.com/en/rest/actions/workflows#create-a-workflow-dispatch-event) endpoint for `update-site.yml`.

## Run it on your computer

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

python -m scripts.run_hourly             # fetch stories and build the site
python -m scripts.check_site             # the check that runs before publishing
python -m http.server -d docs 8000       # open http://localhost:8000
python -m scripts.fetch_feeds            # show what each feed sends, after adding one
python -m scripts.send_email --preview   # print today's email
python -m scripts.scheduler              # is an email due?
python -m pytest                         # run the tests
```

## Set up your own copy

1. Fork the repository.
2. In `feeds.yaml`, set `timezone` and `site_base_url`. An address of your own, such as `https://news.example.com`, also tells GitHub Pages to use it. Then add a `CNAME` record for `news` that points to `<your-username>.github.io` where you manage the domain.
3. Under **Settings > Pages**, deploy from the `main` branch and the `/docs` folder.
4. In `scripts/safety.py`, set `REPOSITORY` to your fork.
5. Under **Actions**, enable workflows, then run **Update site** once.

## Security

Feeds are other people's text, so nothing in them is trusted. [SECURITY.md](SECURITY.md) explains the layers in between, and how to report a problem.

## Credits

- News belongs to its publishers. Threat Brief shows a short excerpt and links to each original.
- Vulnerability data: [CVE Program](https://www.cve.org/) and [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- Map outline: [Natural Earth](https://www.naturalearthdata.com/), public domain.
- Typeface: a reduced copy of [Mona Sans](https://github.com/github/mona-sans), under the SIL Open Font License.

Code is under the [MIT License](LICENSE).
