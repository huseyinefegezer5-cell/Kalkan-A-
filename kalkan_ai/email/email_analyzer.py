"""Centralized email header security analysis (From smuggling, Reply-To mismatch, SPF/DKIM/DMARC)."""
from __future__ import annotations

import re
from typing import Any

EMAIL_ADDR_RE = re.compile(r"[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})", re.I)
AUTH_FAIL_RE = re.compile(r"(?i)\b(?:spf|dkim|dmarc)\s*=\s*(?:fail|softfail|temperror|permerror)\b")


def analyze_email_headers(text: str) -> dict[str, Any]:
    """Inspect extracted email header lines for spoofing and authentication failures."""
    flags: list[str] = []
    from_lines = re.findall(r"(?im)^From:\s*(.+)$", text)
    reply_lines = re.findall(r"(?im)^Reply-To:\s*(.+)$", text)
    from_domains = {m.lower() for line in from_lines for m in EMAIL_ADDR_RE.findall(line)}
    reply_domains = {m.lower() for line in reply_lines for m in EMAIL_ADDR_RE.findall(line)}

    header_smuggling = len(from_lines) > 1 or len(from_domains) > 1
    if header_smuggling:
        flags.append("Çoklu gönderici (From) başlığı veya başlık içi alan adı sahteciliği (header smuggling)")

    reply_to_mismatch = False
    if from_domains and reply_domains and from_domains.isdisjoint(reply_domains):
        reply_to_mismatch = True
        flags.append(
            f"Gönderici (From) ve Yanıtla (Reply-To) alan adları farklı: "
            f"{', '.join(sorted(from_domains))} -> {', '.join(sorted(reply_domains))}"
        )

    auth_header_fail = bool(AUTH_FAIL_RE.search(text))
    if auth_header_fail:
        flags.append("E-posta kimlik doğrulama başlığı başarısız (SPF/DKIM/DMARC fail)")

    return {
        "from_domains": sorted(from_domains),
        "reply_domains": sorted(reply_domains),
        "header_smuggling": header_smuggling,
        "reply_to_mismatch": reply_to_mismatch,
        "auth_header_fail": auth_header_fail,
        "flags": flags,
    }
