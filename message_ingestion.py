"""Backward-compatibility shim — all implementation lives in kalkan_ai.email.message_ingestion."""
from __future__ import annotations

from kalkan_ai.email.message_ingestion import (
    DANGEROUS_ATTACHMENT_EXTENSIONS,
    DANGEROUS_ATTACHMENT_MIMES,
    DECOY_ATTACHMENT_EXTENSIONS,
    MAX_ATTACHMENTS_AUDITED,
    MAX_MESSAGE_CHARS,
    MAX_MESSAGE_FILE_BYTES,
    extract_email_text,
    extract_message,
)

__all__ = [
    "DANGEROUS_ATTACHMENT_EXTENSIONS",
    "DECOY_ATTACHMENT_EXTENSIONS",
    "DANGEROUS_ATTACHMENT_MIMES",
    "MAX_MESSAGE_FILE_BYTES",
    "MAX_MESSAGE_CHARS",
    "MAX_ATTACHMENTS_AUDITED",
    "extract_email_text",
    "extract_message",
]
