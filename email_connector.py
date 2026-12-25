"""Backward-compatibility shim — all implementation lives in kalkan_ai.email.email_connector."""
from __future__ import annotations

from kalkan_ai.email import email_connector as _impl
from kalkan_ai.email.email_connector import (
    KEYRING_SERVICE,
    MAX_IMAP_FETCH_BYTES,
    PROVIDER_PRESETS,
    ImapConfig,
    delete_imap_profile,
    fetch_recent_emails,
    imaplib,
    keyring,
    load_imap_profile,
    parse_imap_folders,
    redact_credentials,
    save_imap_profile,
    test_imap_connection,
)

__all__ = [
    "KEYRING_SERVICE",
    "MAX_IMAP_FETCH_BYTES",
    "PROVIDER_PRESETS",
    "ImapConfig",
    "imaplib",
    "keyring",
    "parse_imap_folders",
    "redact_credentials",
    "test_imap_connection",
    "fetch_recent_emails",
    "save_imap_profile",
    "load_imap_profile",
    "delete_imap_profile",
]
