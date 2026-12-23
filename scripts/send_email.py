"""The daily email: the same brief as the front page, covering the last 24 hours."""

from __future__ import annotations

import logging
import smtplib
import ssl
import sys
from email.message import EmailMessage
from typing import Any

from jinja2 import Environment, FileSystemLoader

from scripts.brief import Brief, build_brief
from scripts.config import TEMPLATES_DIR, email_is_set_up, email_settings, get_settings, load_feeds_config
from scripts.generate_site import load_stories, sentence_list
from scripts.matching import contains_any
from scripts.utils import day_of, get_timezone, human_date, now_utc

logger = logging.getLogger(__name__)

PREFERRED_BONUS = 30


def _put_preferences_first(stories: list[dict[str, Any]], personal: dict[str, Any]) -> None:
    vendors = {str(v).lower() for v in personal.get("preferred_vendors") or []}
    keywords = [str(k) for k in personal.get("highlight_keywords") or []]
    for story in stories:
        wanted = any(v.lower() in vendors for v in story["vendors"])
        if wanted or (keywords and contains_any(f"{story['title']} {story['summary']}", keywords)):
            story["points"] += PREFERRED_BONUS


def _plain_text(brief: Brief, date: str, base_url: str) -> str:
    lines = [f"Threat Brief, {date}", "", brief.headline, brief.detail, "",
             f"{len(brief.stories)} stories, {brief.minutes} minutes.", ""]

    def add(title: str, stories: list[dict[str, Any]], full: bool) -> None:
        if not stories:
            return
        lines.extend([title.upper(), ""])
        for story in stories:
            lines.append(story["title"])
            if story["summary"]:
                lines.append(story["summary"])
            if full:
                lines.extend(f"- {fact['text']}" for fact in story["why"])
                if story["todo"]:
                    lines.append(f"What to do: {story['todo']}")
            lines.extend([f"{sentence_list([s['name'] for s in story['sources']])}: {story['link']}", ""])

    add("Fix first", brief.urgent + brief.urgent_more, True)
    add("Big stories", brief.main, True)
    for group in brief.groups:
        add(group["title"], group["stories"], False)
    if brief.equipment:
        lines.extend([brief.equipment["title"], brief.equipment["summary"], ""])
    if base_url:
        lines.append(f"Read it on the web: {base_url}/")
    return "\n".join(lines)


def build_email(brief: Brief, settings: dict[str, Any], day: str) -> dict[str, str]:
    """The subject and both versions of the message."""
    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), autoescape=True, trim_blocks=True, lstrip_blocks=True)
    env.filters["sentence"] = sentence_list
    date = human_date(day, weekday=True, year=False)
    html = env.get_template("email.html").render(
        brief=brief, date=date, base_url=settings["site_base_url"], site_title=settings["site_title"],
    )
    return {
        "subject": f"{brief.headline.rstrip('.')} ({human_date(day, year=False)})",
        "text": _plain_text(brief, date, settings["site_base_url"]),
        "html": html,
    }


def send(message: dict[str, str]) -> None:
    """Deliver the email. Raises when it cannot, so the job fails visibly."""
    details = email_settings()
    mail = EmailMessage()
    mail["Subject"] = message["subject"]
    mail["From"] = f"Threat Brief <{details['sender']}>"
    mail["To"] = details["receiver"]
    mail.set_content(message["text"])
    mail.add_alternative(message["html"], subtype="html")
    # Python checks the mail server's certificate only when it is given a context.
    # Without one, somebody in between could pose as the server and read the password.
    trusted = ssl.create_default_context()
    if details["port"] == 465:  # encrypted from the start
        server = smtplib.SMTP_SSL(details["host"], details["port"], timeout=30, context=trusted)
    else:
        server = smtplib.SMTP(details["host"], details["port"], timeout=30)
        server.starttls(context=trusted)
    with server:
        server.login(details["sender"], details["password"])
        server.send_message(mail)


def prepare() -> dict[str, str] | None:
    """Today's email from the stored stories, or None when there is nothing to say."""
    config = load_feeds_config()
    settings = get_settings(config)
    zone = get_timezone(settings["timezone"])
    now = now_utc()
    stories, _ = load_stories(config, zone)
    _put_preferences_first(stories, config.get("personalization") or {})
    brief = build_brief(stories, now=now, max_minutes=settings["brief_minutes"])
    return build_email(brief, settings, day_of(now, zone)) if brief.stories else None


def main() -> int:
    """python -m scripts.send_email: send now. Add --preview to print it instead."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    message = prepare()
    if message is None:
        logger.info("No stories to send")
        return 0
    if "--preview" in sys.argv:
        print(message["subject"], "\n\n" + message["text"])
        return 0
    if not email_is_set_up():
        logger.error("Email is not set up. See 'Daily email' in README.md")
        return 1
    send(message)
    logger.info("Email sent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
