from __future__ import annotations

import logging
import sys
from typing import Any

from app.core.config import settings

LOG_REDACTED_FIELDS = {
    "password",
    "secret",
    "token",
    "authorization",
    "cookie",
    "mfa_secret",
    "recovery_code",
    "totp",
    "otp",
    "api_key",
    "stripe_key",
    "encryption_key",
    "private_key",
    "utr",
}

REDACTED_VALUE = "[REDACTED]"


class SensitiveDataFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, dict):
            record.args = {
                k: (REDACTED_VALUE if k.lower() in LOG_REDACTED_FIELDS else v)
                for k, v in record.args.items()
            }
        elif isinstance(record.args, tuple):
            record.args = tuple(
                REDACTED_VALUE if isinstance(a, str) and any(
                    f in a.lower() for f in LOG_REDACTED_FIELDS
                ) else a
                for a in record.args
            )
        return True


def setup_logging() -> None:
    log_level = getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO)

    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)

    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)

    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(log_level)
    handler.addFilter(SensitiveDataFilter())

    if settings.LOG_FORMAT == "json":
        try:
            from pythonjsonlogger import jsonlogger

            formatter = jsonlogger.JsonFormatter(
                fmt="%(asctime)s %(name)s %(levelname)s %(message)s",
                timestamp=True,
            )
        except ImportError:
            formatter = logging.Formatter(
                "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
            )
    else:
        formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
        )

    handler.setFormatter(formatter)
    root_logger.addHandler(handler)

    logging.getLogger("passlib").setLevel(logging.WARNING)
    logging.getLogger("jose").setLevel(logging.WARNING)
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)

    logger = logging.getLogger(__name__)
    logger.info("Logging configured", extra={"level": settings.LOG_LEVEL, "format": settings.LOG_FORMAT})


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
