"""Send the daily email when it is due.

  Not set up        says so and stops. This is not an error.
  Not due yet       stops.
  Due               refreshes the stories first, then sends.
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


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if not email_is_set_up():
        # "::notice::" makes GitHub show this on the run's summary page.
        print("::notice title=Email is off::Add the EMAIL_SENDER, EMAIL_PASSWORD and EMAIL_RECEIVER secrets to turn it on.")
        return 0

    force = os.getenv("FORCE_RUN", "").lower() in ("1", "true", "yes")
    due, reason = email_due(force)
    logger.info("Email %s: %s", "due" if due else "not due", reason)
    if not due:
        return 0

    process()
    generate_site()
    message = prepare()
    if message is None:
        logger.info("No stories to send today")
        return 0
    try:
        send(message)
    except Exception as exc:
        # The type and server reply only; never the address or password.
        print(f"::error title=Email failed::{type(exc).__name__}. The next run will try again.")
        logger.error("Could not send the email: %s", type(exc).__name__)
        return 1
    mark_email_sent()
    logger.info("Email sent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
