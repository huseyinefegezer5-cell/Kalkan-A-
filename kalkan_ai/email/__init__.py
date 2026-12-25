"""Read-only email ingestion, IMAP connector, and header security analysis."""
from __future__ import annotations

from kalkan_ai.email.email_analyzer import analyze_email_headers
from kalkan_ai.email.email_connector import (
    KEYRING_SERVICE,
    MAX_IMAP_FETCH_BYTES,
    PROVIDER_PRESETS,
    ImapConfig,
    delete_imap_profile,
    fetch_recent_emails,
    load_imap_profile,
    parse_imap_folders,
    redact_credentials,
    save_imap_profile,
    test_imap_connection,
)
from kalkan_ai.email.message_ingestion import (
    MAX_ATTACHMENTS_AUDITED,
    MAX_MESSAGE_CHARS,
    MAX_MESSAGE_FILE_BYTES,
    extract_email_text,
    extract_message,
)

__all__ = [
    "analyze_email_headers",
    "KEYRING_SERVICE",
    "MAX_IMAP_FETCH_BYTES",
    "PROVIDER_PRESETS",
    "ImapConfig",
    "parse_imap_folders",
    "redact_credentials",
    "test_imap_connection",
    "fetch_recent_emails",
    "save_imap_profile",
    "load_imap_profile",
    "delete_imap_profile",
    "MAX_ATTACHMENTS_AUDITED",
    "MAX_MESSAGE_CHARS",
    "MAX_MESSAGE_FILE_BYTES",
    "extract_email_text",
    "extract_message",
]
