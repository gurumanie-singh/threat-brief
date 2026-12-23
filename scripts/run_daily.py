"""Send the daily email when it is due.

  python -m scripts.run_daily            refresh the stories and send the email, if it is due
  python -m scripts.run_daily --check    only say whether it is due
  python -m scripts.run_daily --send     only send it

GitHub runs the two halves as separate steps, with the refresh in between. The
password then exists only in the last one, which reads no feeds.

  Not set up        says so and stops. This is not an error.
  Not due yet       stops.
  Sending failed    exits with an error, so the job shows red on GitHub.
"""

from __future__ import annotations

import logging
import os
import sys

from scripts.config import email_is_set_up
from scripts.generate_site import generate_site
from scripts.process_articles import process
from scripts.scheduler import email_due, mark_email_sent
from scripts.send_email import prepare, send

logger = logging.getLogger(__name__)


def _is_true(name: str) -> bool:
    return os.getenv(name, "").lower() in ("1", "true", "yes")


def is_due() -> bool:
    if not (email_is_set_up() or _is_true("EMAIL_READY")):
        # "::notice::" makes GitHub show this on the run's summary page.
        print("::notice title=Email is off::Add the EMAIL_SENDER, EMAIL_PASSWORD and EMAIL_RECEIVER secrets to turn it on.")
        return False
    due, reason = email_due(_is_true("FORCE_RUN"))
    logger.info("Email %s: %s", "due" if due else "not due", reason)
    return due


def deliver() -> int:
    message = prepare()
    if message is None:
        logger.info("No stories to send today")
        return 0
    try:
        send(message)
    except Exception as exc:
        # The type only: the text of the error could hold the address or the password.
        print(f"::error title=Email failed::{type(exc).__name__}. The next run will try again.")
        logger.error("Could not send the email: %s", type(exc).__name__)
        return 1
    mark_email_sent()
    logger.info("Email sent")
    return 0


def main(arguments: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    arguments = sys.argv[1:] if arguments is None else arguments
    if "--send" in arguments:
        return deliver()
    due = is_due()
    if "--check" in arguments:
        if os.getenv("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as outputs:
                outputs.write(f"due={str(due).lower()}\n")
        return 0
    if not due:
        return 0
    process()
    generate_site()
    return deliver()


if __name__ == "__main__":
    sys.exit(main())
