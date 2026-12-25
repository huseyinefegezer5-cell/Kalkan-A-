"""Bounded, local-only MIME extraction for .eml/.txt messages without opening attachments."""
from __future__ import annotations

from email import policy
from email.parser import BytesParser
from html import unescape
from html.parser import HTMLParser
from pathlib import Path

from kalkan_ai.engines.attachment_analyzer import (
    DANGEROUS_ATTACHMENT_EXTENSIONS,
    DANGEROUS_ATTACHMENT_MIMES,
    DECOY_ATTACHMENT_EXTENSIONS,
    audit_mime_attachment,
)

MAX_MESSAGE_FILE_BYTES = 2 * 1024 * 1024
MAX_MESSAGE_CHARS = 12_000
MAX_ATTACHMENTS_AUDITED = 15


class _SafeHTMLTextExtractor(HTMLParser):
    """Extract visible text and link targets from HTML without executing scripts."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self._skip_depth = 0
        self._current_href: str | None = None
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in {"script", "style", "head"}:
            self._skip_depth += 1
            return
        if self._skip_depth:
            return
        if tag in {"br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4"}:
            self._chunks.append("\n")
        attr_map = dict(attrs)
        if tag in {"a", "area"}:
            href = attr_map.get("href")
            if href and href.strip():
                if self._current_href:
                    self._chunks.append(f" ({self._current_href})")
                self._current_href = href.strip()
                self.links.append(self._current_href)
        elif tag == "form":
            action = attr_map.get("action")
            if action and action.strip():
                self.links.append(action.strip())

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in {"script", "style", "head"} and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if self._skip_depth:
            return
        if tag == "a" and self._current_href:
            self._chunks.append(f" ({self._current_href})")
            self._current_href = None
        elif tag in {"p", "div", "li", "tr"}:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._skip_depth and data:
            self._chunks.append(data)

    def get_text(self) -> str:
        if self._current_href:
            self._chunks.append(f" ({self._current_href})")
            self._current_href = None
        raw = unescape("".join(self._chunks))
        lines = [line.strip() for line in raw.splitlines()]
        return "\n".join(line for line in lines if line)


def _html_to_text(html_content: str) -> tuple[str, list[str]]:
    parser = _SafeHTMLTextExtractor()
    parser.feed(html_content)
    parser.close()
    return parser.get_text(), parser.links


def _safe_decode_text_part(part) -> str:
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
        if isinstance(content, (bytes, bytearray)):
            return bytes(content).decode(part.get_content_charset() or "utf-8", errors="replace")
    except Exception:
        payload = part.get_payload(decode=True)
        if isinstance(payload, (bytes, bytearray)):
            charset = part.get_content_charset() or "utf-8"
            try:
                return bytes(payload).decode(charset, errors="replace")
            except LookupError:
                return bytes(payload).decode("utf-8", errors="replace")
    return ""


def extract_email_text(message) -> str:
    """Extract bounded plain/HTML text and in-memory attachment metadata without opening attachments."""
    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachment_audits: list[str] = []
    for part in message.walk():
        if part.is_multipart():
            continue
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        ctype = (part.get_content_type() or "").lower()
        if disposition == "attachment" or filename or ctype not in {"text/plain", "text/html"}:
            if len(attachment_audits) < MAX_ATTACHMENTS_AUDITED:
                attachment_audits.append(audit_mime_attachment(part))
            continue
        if ctype == "text/plain":
            content = _safe_decode_text_part(part)
            if content.strip():
                plain_parts.append(content)
        elif ctype == "text/html":
            content = _safe_decode_text_part(part)
            if content.strip():
                html_parts.append(content)

    all_html_links: list[str] = []
    extracted_html_texts: list[str] = []
    for html_part in html_parts:
        text, links = _html_to_text(html_part)
        if text:
            extracted_html_texts.append(text)
        for link in links:
            if link not in all_html_links:
                all_html_links.append(link)

    body = "\n".join(plain_parts).strip()
    if not body and extracted_html_texts:
        body = "\n".join(extracted_html_texts)

    from_headers = [str(v).strip() for v in (message.get_all("From") or []) if str(v).strip()]
    reply_headers = [str(v).strip() for v in (message.get_all("Reply-To") or []) if str(v).strip()]
    subject = str(message.get("Subject", "")).strip()
    auth_headers = [str(v).strip() for v in (message.get_all("Authentication-Results") or []) if str(v).strip()]
    spf_headers = [str(v).strip() for v in (message.get_all("Received-SPF") or []) if str(v).strip()]

    header_lines = [f"From: {addr}" for addr in from_headers] if from_headers else ["From: "]
    header_lines.append(f"Subject: {subject}")
    for r_addr in reply_headers[:3]:
        header_lines.append(f"Reply-To: {r_addr}")
    if auth_headers:
        header_lines.append(f"Authentication-Results: {' ; '.join(auth_headers)[:350]}")
    elif spf_headers:
        header_lines.append(f"Received-SPF: {' ; '.join(spf_headers)[:250]}")
    headers_block = "\n".join(header_lines)

    # Reserve tail budget so oversized filler text never truncates hidden HTML links or [Attachment-Audit].
    audit_section = ("\n\n" + "\n".join(attachment_audits)) if attachment_audits else ""
    preliminary_links_reserve = 900 if all_html_links else 0
    body_budget = max(0, MAX_MESSAGE_CHARS - len(headers_block) - len(audit_section) - preliminary_links_reserve - 4)
    truncated_body = body[:body_budget].rstrip()

    extra_links = [link for link in all_html_links if link not in truncated_body][:10]
    links_section = ("\n\nHTML bağlantıları: " + ", ".join(extra_links)) if extra_links else ""
    if not links_section and preliminary_links_reserve and len(body) > len(truncated_body):
        final_body_budget = max(0, MAX_MESSAGE_CHARS - len(headers_block) - len(audit_section) - 4)
        truncated_body = body[:final_body_budget].rstrip()

    main_text = f"{headers_block}\n\n{truncated_body}".strip()
    combined = f"{main_text}{links_section}{audit_section}"
    if len(combined) > MAX_MESSAGE_CHARS:
        tail = f"{links_section}{audit_section}"
        keep = max(0, MAX_MESSAGE_CHARS - len(tail))
        combined = f"{main_text[:keep].rstrip()}{tail}"
    return combined[:MAX_MESSAGE_CHARS]


def extract_message(path: str | Path) -> dict[str, str]:
    """Read only a selected .eml/.txt message; never extracts/opens attachments."""
    file_path = Path(path)
    suffix = file_path.suffix.lower()
    if suffix not in {".eml", ".txt"}:
        raise ValueError("Yalnızca .eml veya .txt mesaj dosyaları kabul edilir.")
    size = file_path.stat().st_size
    if size > MAX_MESSAGE_FILE_BYTES:
        raise ValueError("Mesaj dosyası 2 MB sınırını aşıyor; daha küçük bir metin dışa aktarımı seçin.")
    if suffix == ".eml":
        message = BytesParser(policy=policy.default).parsebytes(file_path.read_bytes())
        content = extract_email_text(message)
    else:
        content = file_path.read_text(encoding="utf-8", errors="replace")[:MAX_MESSAGE_CHARS]
    return {"source": file_path.name, "content": content}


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
