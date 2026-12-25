"""Read-only IMAP over TLS connector with Windows Credential Manager (keyring) integration."""
from __future__ import annotations

import imaplib
import json
import socket
import ssl
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from pathlib import Path

import keyring
from keyring.errors import KeyringError, PasswordDeleteError

from kalkan_ai.core.sanitization import redact_credentials
from kalkan_ai.email.message_ingestion import extract_email_text

KEYRING_SERVICE = "KalkanAI-IMAP"
MAX_IMAP_FETCH_BYTES = 2_097_152  # 2 MB partial fetch cap

PROVIDER_PRESETS: dict[str, tuple[str, int]] = {
    "Gmail (Uygulama Şifresi)": ("imap.gmail.com", 993),
    "Outlook / Office 365": ("outlook.office365.com", 993),
    "Yandex": ("imap.yandex.com", 993),
    "Yahoo": ("imap.mail.yahoo.com", 993),
    "Özel IMAP Sunucusu": ("", 993),
}


@dataclass(frozen=True)
class ImapConfig:
    host: str
    port: int
    username: str
    password: str
    folder: str = "INBOX"
    limit: int = 10
    timeout: int = 20


def _close_imap_client(client: imaplib.IMAP4_SSL | None) -> None:
    if client is None:
        return
    try:
        client.logout()
    except Exception:
        try:
            client.shutdown()
        except Exception:
            pass


def _sanitize_imap_token(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError(f"Geçersiz kontrol karakteri tespit edildi: {field_name}")
    return cleaned


def parse_imap_folders(folder_spec: str) -> list[str]:
    """Parse comma-separated IMAP folder names, preserving order and defaulting to INBOX."""
    raw = folder_spec or "INBOX"
    folders: list[str] = []
    for part in raw.split(","):
        cleaned = _sanitize_imap_token(part, "Klasör")
        if cleaned.startswith('"') and cleaned.endswith('"') and len(cleaned) >= 2:
            cleaned = cleaned[1:-1].strip()
        if any(ch in cleaned for ch in ('"', "\\")):
            raise ValueError("Klasör adında geçersiz tırnak veya ters eğik çizgi karakteri var.")
        if cleaned and cleaned not in folders:
            folders.append(cleaned)
    return folders or ["INBOX"]


def _format_imap_folder(folder: str) -> str:
    cleaned = _sanitize_imap_token(folder, "Klasör")
    if cleaned.startswith('"') and cleaned.endswith('"') and len(cleaned) >= 2:
        cleaned = cleaned[1:-1].strip()
    if any(ch in cleaned for ch in ('"', "\\")):
        raise ValueError("Klasör adında geçersiz karakter tespit edildi.")
    return f'"{cleaned}"' if " " in cleaned else cleaned


def _connect_imap_client(config: ImapConfig) -> imaplib.IMAP4_SSL:
    host = _sanitize_imap_token(config.host, "IMAP sunucu")
    username = _sanitize_imap_token(config.username, "E-posta adresi")
    if not host:
        raise ValueError("IMAP sunucu adresi gerekli.")
    if not username or not config.password:
        raise ValueError("E-posta adresi ve uygulama şifresi gerekli.")
    if any(ch in config.password for ch in ("\r", "\n", "\x00")):
        raise ValueError("Geçersiz karakter tespit edildi: Uygulama şifresi")
    port = int(config.port)
    if not (1 <= port <= 65535):
        raise ValueError("IMAP port numarası 1 ile 65535 arasında olmalıdır.")

    context = ssl.create_default_context()
    client: imaplib.IMAP4_SSL | None = None
    try:
        client = imaplib.IMAP4_SSL(host, port, ssl_context=context, timeout=config.timeout)
        client.login(username, config.password)
        return client
    except socket.gaierror:
        _close_imap_client(client)
        raise RuntimeError(
            f"IMAP sunucu adresi çözümlenemedi ({host}). Sunucu adını ve internet bağlantınızı kontrol edin."
        ) from None
    except (TimeoutError, socket.timeout):
        _close_imap_client(client)
        raise RuntimeError(
            f"IMAP sunucusuna bağlantı zaman aşımına uğradı ({host}:{port}). Port ve güvenlik duvarı ayarlarını kontrol edin."
        ) from None
    except ConnectionRefusedError:
        _close_imap_client(client)
        raise RuntimeError(
            f"IMAP sunucusu bağlantıyı reddetti ({host}:{port}). Sunucu adresini ve TLS portunu (genellikle 993) kontrol edin."
        ) from None
    except ssl.SSLError:
        _close_imap_client(client)
        raise RuntimeError(
            f"IMAP TLS/SSL güvenlik doğrulaması başarısız oldu ({host}:{port}). Sunucu sertifikasını ve TLS portunu kontrol edin."
        ) from None
    except imaplib.IMAP4.error as exc:
        _close_imap_client(client)
        raw_low = str(exc).lower()
        if any(k in raw_low for k in ("authenticationfailed", "invalid credentials", "login failed", "application-specific")):
            raise RuntimeError(
                "IMAP kimlik doğrulaması başarısız oldu. E-posta adresinizi ve uygulama şifrenizi (App Password) kontrol edin."
            ) from None
        safe_msg = redact_credentials(str(exc), config.password)
        raise RuntimeError(f"IMAP sunucusu isteği reddetti: {safe_msg}") from None
    except Exception as exc:
        _close_imap_client(client)
        safe_msg = redact_credentials(str(exc), config.password)
        raise RuntimeError(f"IMAP bağlantısı kurulamadı: {safe_msg}") from None


def _select_readonly_folder(client: imaplib.IMAP4_SSL, folder: str) -> bool:
    """Attempt to select a folder in strict read-only mode; return False if unavailable."""
    quoted_folder = _format_imap_folder(folder)
    try:
        status, _ = client.select(quoted_folder, readonly=True)
    except imaplib.IMAP4.error:
        return False
    return status == "OK"


def test_imap_connection(config: ImapConfig) -> str:
    """Verify TLS login and read-only folder access across one or more folders."""
    folders = parse_imap_folders(config.folder)
    client = _connect_imap_client(config)
    try:
        if len(folders) == 1:
            folder = folders[0]
            if not _select_readonly_folder(client, folder):
                raise RuntimeError(f"Klasör salt okunur açılamadı: {folder}")
            status, data = client.uid("search", None, "ALL")
            if status != "OK" or not data or not data[0]:
                return "Bağlantı başarılı (salt okunur) · Klasör boş"
            total = len(data[0].split())
            return f"Bağlantı başarılı (salt okunur) · {total} mesaj bulundu"

        opened_summaries: list[str] = []
        skipped_folders: list[str] = []
        for folder in folders:
            if not _select_readonly_folder(client, folder):
                skipped_folders.append(folder)
                continue
            status, data = client.uid("search", None, "ALL")
            count = len(data[0].split()) if (status == "OK" and data and data[0]) else 0
            opened_summaries.append(f"{folder}: {count} mesaj")

        if not opened_summaries:
            raise RuntimeError(f"Hiçbir klasör salt okunur açılamadı: {', '.join(skipped_folders)}")

        summary = f"Bağlantı başarılı (salt okunur) · {', '.join(opened_summaries)}"
        if skipped_folders:
            summary += f" · Atlanan klasör: {', '.join(skipped_folders)}"
        return summary
    except Exception as exc:
        safe_msg = redact_credentials(str(exc), config.password)
        if isinstance(exc, (ValueError, RuntimeError)):
            raise type(exc)(safe_msg) from None
        raise RuntimeError(safe_msg) from None
    finally:
        _close_imap_client(client)


def fetch_recent_emails(
    config: ImapConfig,
    seen_uids: set[str] | None = None,
    warnings: list[str] | None = None,
) -> list[dict[str, str]]:
    """Fetch recent emails across comma-separated folders using readonly=True and BODY.PEEK[]."""
    folders = parse_imap_folders(config.folder)
    limit = min(max(int(config.limit), 1), 25)
    seen = seen_uids or set()
    client = _connect_imap_client(config)
    results: list[dict[str, str]] = []
    try:
        for folder in folders:
            if not _select_readonly_folder(client, folder):
                if warnings is not None:
                    warnings.append(f"'{folder}' klasörü bulunamadı veya salt okunur açılamadı; atlandı.")
                continue

            status, data = client.uid("search", None, "ALL")
            if status != "OK" or not data or not data[0]:
                continue

            all_uids = [uid.decode("ascii", errors="ignore") for uid in data[0].split() if uid]
            target_uids = [
                uid
                for uid in reversed(all_uids)
                if f"{folder}:{uid}" not in seen and uid not in seen
            ][:limit]

            for uid in target_uids:
                fetch_status, msg_data = client.uid(
                    "fetch", uid, f"(BODY.PEEK[]<0.{MAX_IMAP_FETCH_BYTES}>)"
                )
                if fetch_status != "OK" or not msg_data:
                    continue
                raw_bytes = next(
                    (part[1] for part in msg_data if isinstance(part, tuple) and len(part) > 1),
                    None,
                )
                if not raw_bytes:
                    continue
                message = BytesParser(policy=policy.default).parsebytes(raw_bytes)
                from_headers = [str(h).strip() for h in (message.get_all("From") or []) if str(h).strip()]
                sender = ", ".join(from_headers)
                subject = str(message.get("Subject", "")).strip() or "(Konusuz)"
                content = extract_email_text(message)
                results.append({
                    "uid": f"{folder}:{uid}",
                    "folder": folder,
                    "sender": sender,
                    "subject": subject,
                    "source": f"IMAP:{folder} · {subject[:60]}",
                    "content": content,
                })
        return results
    except Exception as exc:
        safe_msg = redact_credentials(str(exc), config.password)
        if isinstance(exc, (ValueError, RuntimeError)):
            raise type(exc)(safe_msg) from None
        raise RuntimeError(safe_msg) from None
    finally:
        _close_imap_client(client)


def save_imap_profile(
    profile_path: Path,
    config: ImapConfig,
    password: str,
    *,
    service_name: str = KEYRING_SERVICE,
) -> None:
    """Save non-secret IMAP settings to JSON and password to Windows Credential Manager."""
    effective_service = (service_name or KEYRING_SERVICE).strip() or KEYRING_SERVICE
    payload = {
        "host": config.host,
        "port": config.port,
        "username": config.username,
        "folder": config.folder,
        "limit": config.limit,
    }
    profile_path.parent.mkdir(parents=True, exist_ok=True)
    profile_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    if config.username and password:
        keyring.set_password(effective_service, config.username, password)


def load_imap_profile(
    profile_path: Path,
    *,
    service_name: str = KEYRING_SERVICE,
) -> dict[str, object] | None:
    """Load saved IMAP settings and retrieve password from Windows Credential Manager safely."""
    effective_service = (service_name or KEYRING_SERVICE).strip() or KEYRING_SERVICE
    if not profile_path.exists():
        return None
    try:
        data = json.loads(profile_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    username = str(data.get("username", "")).strip()
    password = ""
    if username:
        try:
            password = keyring.get_password(effective_service, username) or ""
        except KeyringError:
            password = ""
    data["password"] = password
    return data


def delete_imap_profile(
    profile_path: Path,
    username: str,
    *,
    service_name: str = KEYRING_SERVICE,
) -> None:
    """Remove saved IMAP profile JSON and delete password from Windows Credential Manager."""
    effective_service = (service_name or KEYRING_SERVICE).strip() or KEYRING_SERVICE
    try:
        if profile_path.exists():
            profile_path.unlink()
    except OSError:
        pass
    if username.strip():
        try:
            keyring.delete_password(effective_service, username.strip())
        except (PasswordDeleteError, KeyringError):
            pass
