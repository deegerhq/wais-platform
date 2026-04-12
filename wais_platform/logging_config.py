"""Structured logging for the WAIS Platform."""

from __future__ import annotations

import logging
import sys

logger = logging.getLogger("wais.platform")


def setup_logging():
    """Configure structured logging. Call once at startup."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    )
    root = logging.getLogger("wais")
    root.addHandler(handler)
    root.setLevel(logging.INFO)
