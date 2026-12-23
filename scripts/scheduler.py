"""Decides when the daily email is due, and remembers when it was sent."""

from __future__ import annotations

import logging
import sys
from datetime import datetime
from typing import Any

from scripts.config import STATE_FILE, email_is_set_up, get_settings
from scripts.utils import get_timezone, now_utc, read_json, write_json

logger = logging.getLogger(__name__)

SEND_FROM_HOUR = 7  # The first run at or after 07:00 local time sends the email.


def load_state() -> dict[str, Any]:
    state = read_json(STATE_FILE, {})
    return state if isinstance(state, dict) else {}


def email_due(force: bool = False, now: datetime | None = None) -> tuple[bool, str]:
    """Return (due, reason)."""
    zone = get_timezone(get_settings()["timezone"])
    local = (now or now_utc()).astimezone(zone)
    today = f"{local:%Y-%m-%d}"
    if force:
        return True, f"forced for {today}"
    if load_state().get("last_email_date") == today:
        return False, f"already sent today, {today}"
    if local.hour < SEND_FROM_HOUR:
        return False, f"it is {local:%H:%M} in {zone}, and the email goes out from {SEND_FROM_HOUR:02d}:00"
    return True, f"due for {today}"


def mark_email_sent(now: datetime | None = None) -> None:
    zone = get_timezone(get_settings()["timezone"])
    local = (now or now_utc()).astimezone(zone)
    state = load_state()
    state.update(last_email_date=f"{local:%Y-%m-%d}", last_email_iso=local.isoformat(timespec="seconds"))
    write_json(STATE_FILE, state)


def main() -> None:
    """python -m scripts.scheduler: show whether an email would go out now."""
    due, reason = email_due()
    print(f"Email set up:  {'yes' if email_is_set_up() else 'no'}")
    print(f"Last sent:     {load_state().get('last_email_date', 'never')}")
    print(f"Due now:       {'yes' if due else 'no'} ({reason})")


if __name__ == "__main__":
    sys.exit(main())
