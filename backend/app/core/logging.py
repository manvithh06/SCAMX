"""Logging setup.

Deliberately plain: user-submitted content is never logged, so there is no
structured-redaction layer to maintain. Call sites log identifiers and
outcomes only.
"""
from __future__ import annotations

import logging
import sys


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    if root.handlers:  # already configured (e.g. uvicorn reload)
        root.setLevel(level)
        return
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S%z",
        )
    )
    root.addHandler(handler)
    root.setLevel(level)
    # Quieten noisy libraries.
    logging.getLogger("python_multipart").setLevel(logging.WARNING)
