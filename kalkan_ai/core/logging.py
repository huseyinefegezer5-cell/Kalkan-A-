"""Structured local logging with secret redaction."""
from __future__ import annotations

import logging
from typing import Iterable

from kalkan_ai.core.sanitization import redact_credentials


class SecretRedactingFilter(logging.Filter):
    """Logging filter that strips registered secrets from emitted log records."""

    def __init__(self, secrets: Iterable[str] = ()):
        super().__init__()
        self._secrets: list[str] = [s for s in secrets if s]

    def register_secret(self, secret: str) -> None:
        if secret and secret not in self._secrets:
            self._secrets.append(secret)

    def filter(self, record: logging.LogRecord) -> bool:
        if self._secrets:
            message = record.getMessage()
            redacted = redact_credentials(message, *self._secrets)
            record.msg = redacted
            record.args = ()
        return True


def get_logger(name: str = "kalkan_ai") -> logging.Logger:
    """Return a configured local-only logger without duplicating handlers."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger
