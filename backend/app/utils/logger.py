"""Structured PII-safe logging configuration."""

from __future__ import annotations

import logging
import sys


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure root logger for structured backend diagnostics without exposing secrets."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    root = logging.getLogger("scam_shield")
    if not root.handlers:
        handler = logging.StreamHandler(sys.stdout)
        formatter = logging.Formatter(
            fmt="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
        handler.setFormatter(formatter)
        root.addHandler(handler)
    root.setLevel(numeric_level)
    root.propagate = False
    return root


def get_logger(name: str) -> logging.Logger:
    """Return a child logger under the scam_shield namespace."""
    return logging.getLogger(f"scam_shield.{name}")
