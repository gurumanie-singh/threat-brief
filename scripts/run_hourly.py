"""Update the site: fetch new stories, then rebuild every page."""

from __future__ import annotations

import logging
import sys

from scripts.generate_site import generate_site
from scripts.process_articles import process

logger = logging.getLogger(__name__)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    process()
    brief = generate_site()
    logger.info("Today: %s", brief.headline)
    return 0


if __name__ == "__main__":
    sys.exit(main())
