"""Custom exception hierarchy for Kalkan AI."""
from __future__ import annotations


class KalkanError(Exception):
    """Base exception for all Kalkan AI domain errors."""


class LocalLLMError(KalkanError):
    """Raised when communication with local LM Studio fails."""


class LLMConnectionError(LocalLLMError, RuntimeError):
    """Raised when local LM Studio is unreachable, times out, or returns a transport/HTTP error."""


class LocalLLMOfflineError(LLMConnectionError):
    """Backward-compatible subclass raised when local LM Studio server is unreachable or not ready."""


class SchemaValidationError(KalkanError):
    """Raised when structured output fails Pydantic validation."""


class LLMSchemaError(SchemaValidationError, ValueError):
    """Raised when local LM Studio output is invalid JSON or fails Pydantic schema validation."""


class ImapConnectionError(KalkanError):
    """Raised when read-only IMAP operations fail."""


class DatabaseError(KalkanError):
    """Base exception for SQLite persistence failures."""


class DatabaseMigrationError(DatabaseError):
    """Raised when a schema migration fails integrity, checksum, or row-count checks."""


class BackupVerificationError(DatabaseError):
    """Raised when pre-migration SQLite online backup fails verification."""
