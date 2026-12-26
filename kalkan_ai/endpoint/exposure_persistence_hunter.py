"""Strictly Read-Only Exposed AI Port, Infostealer & Persistence Hunter (PAKET 8B).

Security & Architecture Invariants:
- 100% read-only (`Tespit != Engelleme`): NEVER kills processes, NEVER modifies registry keys,
  NEVER disables/deletes scheduled tasks, NEVER reads browser credential/cookie/wallet files,
  NEVER opens network sockets, and NEVER requests UAC elevation.
- Uses ONLY immutable allowlisted read-only PowerShell commands (`active_tcp_connections`,
  `process_command_lines`, `scheduled_tasks_readonly`) via `run_allowlisted_powershell(..., shell=False)`
  and read-only `winreg.OpenKey(..., winreg.KEY_READ)` for Run/RunOnce inspection.
- All command-line / task / registry evidence previews are NFKC/BiDi-cleaned, secret-redacted,
  and length-bounded before returning to UI or logs.
- Zero SQLite writes — 100% Demo Mode safe.
"""
from __future__ import annotations

import ipaddress
import re
import sys
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

from kalkan_ai.core.sanitization import strip_bidi_controls
from kalkan_ai.endpoint.network_process_hunter import (
    normalize_tcp_state,
    parse_ps_json_items,
    strip_ipv6_zone,
)
from kalkan_ai.endpoint.system_inventory import (
    CollectionStatus,
    CommandResult,
    DEFAULT_COMMAND_TIMEOUT,
    run_allowlisted_powershell,
)

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # Non-Windows
    winreg = None  # type: ignore[assignment]

MAX_FINDINGS = 200
MAX_SCAN_ITEMS = 250
MAX_PREVIEW_LEN = 220

_IPV4_WILDCARD = "0.0.0.0"  # nosec B104  # noqa: S104 (detection constant, not socket bind)
_WILDCARD_BIND_ADDRS: frozenset[str] = frozenset({_IPV4_WILDCARD, "::", "::0", "*"})

_AI_DEFAULT_PORTS: dict[int, str] = {
    11434: "Ollama",
    1234: "LM Studio",
    8080: "llama-server / Local AI",
    8081: "llama-server / Local AI",
    8000: "vLLM / Local AI",
    8001: "vLLM / Local AI",
    5000: "Local AI API",
    5001: "KoboldCpp / Local AI",
}

_PRIMARY_AI_PORTS: frozenset[int] = frozenset({11434, 1234})

_AI_PROCESS_TOKENS: tuple[str, ...] = (
    "ollama",
    "llama-server",
    "llama_server",
    "llamafile",
    "lm studio",
    "lmstudio",
    "koboldcpp",
    "vllm",
    "localai",
    "text-generation",
    "oobabooga",
    "gpt4all",
    "jan-server",
)

_AI_CMDLINE_HINTS: tuple[str, ...] = (
    ".gguf",
    "--model",
    "llama-server",
    "ollama serve",
    "vllm.entrypoints",
    "text_generation_server",
    "lmstudio",
    "koboldcpp",
)

_KNOWN_BROWSER_PROCESSES: frozenset[str] = frozenset({
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "opera_gx.exe",
    "vivaldi.exe",
    "waterfox.exe",
    "chromium.exe",
    "safari.exe",
})

_KNOWN_WALLET_CHAT_OWNERS: frozenset[str] = frozenset({
    "telegram.exe",
    "discord.exe",
    "exodus.exe",
    "electrum.exe",
    "atomic.exe",
})

_BROWSER_CRED_PATH_RE = re.compile(
    r"(?i)(?:"
    r"[\\/]user data[\\/](?:default|profile \d+)[\\/](?:login data|web data|cookies|network[\\/]cookies)"
    r"|[\\/]user data[\\/]local state"
    r"|[\\/]mozilla[\\/]firefox[\\/]profiles[\\/][^\\/\s]+[\\/](?:logins\.json|key4\.db|cookies\.sqlite)"
    r"|[\\/]brave-browser[\\/]user data"
    r"|[\\/]opera software[\\/]opera"
    r"|login data|local state|key4\.db|logins\.json"
    r")"
)

_WALLET_TOKEN_PATH_RE = re.compile(
    r"(?i)(?:"
    r"[\\/]exodus[\\/]exodus\.wallet"
    r"|[\\/]electrum[\\/]wallets"
    r"|[\\/]atomic[\\/]local storage"
    r"|[\\/]telegram desktop[\\/]tdata"
    r"|[\\/]discord[\\/]local storage[\\/]leveldb"
    r"|metamask[\\/].*leveldb"
    r")"
)

_INFOSTEALER_SIGNATURE_RE = re.compile(
    r"(?i)(?:"
    r"\blummac2\b|\blummastealer\b|\bredline\s*stealer\b|\bvidar\s*stealer\b|\braccoon\s*stealer\b|\bstealc\b"
    r"|cryptunprotectdata.*(?:login data|local state|cookies|dpapi)"
    r"|(?:telegram\.org/bot|discord(?:app)?\.com/api/webhooks).*?(?:login data|cookies|wallet|tdata|zip|compress-archive)"
    r")"
)

_SUSPICIOUS_STAGING_PATH_RE = re.compile(
    r"(?i)(?:[\\/]appdata[\\/]local[\\/]temp[\\/]|[\\/]users[\\/]public[\\/]|[\\/]programdata[\\/][^\\/\s]+\.(?:exe|bat|cmd|ps1|vbs|js|hta))"
)

_LOLBIN_EXEC_RE = re.compile(
    r"(?i)(?:^|[\\/])(?:powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec)(?:\.exe)?$"
)

_SUSPICIOUS_TASK_ARGS_RE = re.compile(
    r"(?i)(?:"
    r"(?:-enc(?:odedcommand)?\s+[a-z0-9+/=]{16,})"
    r"|(?:frombase64string)"
    r"|(?:(?:-w|-windowstyle)\s+hidden)"
    r"|(?:(?:downloadstring|downloadfile|invoke-webrequest|iwr|curl|irm)\s*[\(\s'\"]*https?://)"
    r"|(?:\biex\b\s*[\(\s])"
    r"|(?:mshta(?:\.exe)?\s+https?://)"
    r"|(?:msiexec(?:\.exe)?\s+[^\n]*https?://)"
    r"|(?:certutil(?:\.exe)?\s+[^\n]*-urlcache)"
    r"|(?:bitsadmin(?:\.exe)?\s+[^\n]*/transfer)"
    r"|(?:eth_call|bsc-dataseed|cloudflare-eth)"
    r")"
)

_SECRET_REDACT_RE = re.compile(
    r"(?i)(?:"
    r"(bearer\s+)[a-z0-9._\-]{8,}"
    r"|((?:api[_-]?key|token|password|passwd|pwd|secret)\s*[=:]\s*)[^\s\"'&;]{4,}"
    r"|(bot\d{6,}:)[a-z0-9_\-]{10,}"
    r"|(webhooks/\d+/)[^\s/\"']{10,}"
    r")"
)

_SEV_RANK: dict[str, int] = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _safe_int(raw: Any, default: int = 0) -> int:
    if isinstance(raw, bool) or raw is None:
        return default
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return default


def _normalize_for_match(raw: Any) -> str:
    text = strip_bidi_controls(str(raw or ""))
    if not text:
        return ""
    return unicodedata.normalize("NFKC", text)


def redact_evidence_preview(raw: Any, max_len: int = MAX_PREVIEW_LEN) -> str:
    """Strip BiDi/control chars, redact secrets/tokens/webhooks, and bound length."""
    cleaned = strip_bidi_controls(str(raw or ""))
    cleaned = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", cleaned)
    cleaned = " ".join(cleaned.split())
    if not cleaned:
        return ""

    def _mask(match: re.Match[str]) -> str:
        for grp in match.groups():
            if grp:
                return f"{grp}[REDACTED]"
        return "[REDACTED]"

    redacted = _SECRET_REDACT_RE.sub(_mask, cleaned)
    if len(redacted) > max_len:
        return redacted[: max_len - 3].rstrip() + "..."
    return redacted


def classify_listen_bind_address(raw_addr: str) -> str:
    """Classify a TCP Listen local address as 'loopback' | 'wildcard' | 'non_loopback' | 'unknown'."""
    cleaned = strip_ipv6_zone(strip_bidi_controls(str(raw_addr or ""))).strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]") and len(cleaned) > 2:
        cleaned = strip_ipv6_zone(cleaned[1:-1]).strip().lower()
    if not cleaned:
        return "unknown"
    if cleaned in _WILDCARD_BIND_ADDRS:
        return "wildcard"
    if cleaned in {"localhost", "127.0.0.1", "::1"}:
        return "loopback"
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return "unknown"
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if ip_obj.is_unspecified:
        return "wildcard"
    if ip_obj.is_loopback:
        return "loopback"
    return "non_loopback"


@dataclass(frozen=True)
class HuntFinding:
    """Single read-only security finding with full bilingual TR/EN text and MITRE tag."""

    category: str  # "exposed_ai_port" | "infostealer" | "persistence_task" | "persistence_registry"
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    title_tr: str
    title_en: str
    detail_tr: str
    detail_en: str
    recommendation_tr: str
    recommendation_en: str
    target: str
    evidence_preview: str
    mitre_technique: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "severity": self.severity,
            "title_tr": self.title_tr,
            "title_en": self.title_en,
            "detail_tr": self.detail_tr,
            "detail_en": self.detail_en,
            "recommendation_tr": self.recommendation_tr,
            "recommendation_en": self.recommendation_en,
            "target": self.target,
            "evidence_preview": self.evidence_preview,
            "mitre_technique": self.mitre_technique,
        }


@dataclass(frozen=True)
class ExposurePersistenceReport:
    """Complete read-only snapshot of exposed AI ports, infostealer signals, and persistence findings."""

    status: CollectionStatus
    ai_ports_checked: int
    exposed_ai_count: int
    loopback_ai_count: int
    infostealer_count: int
    persistence_count: int
    findings: tuple[HuntFinding, ...]
    collected_at: str
    warnings: tuple[str, ...] = ()
    read_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "ai_ports_checked": self.ai_ports_checked,
            "exposed_ai_count": self.exposed_ai_count,
            "loopback_ai_count": self.loopback_ai_count,
            "infostealer_count": self.infostealer_count,
            "persistence_count": self.persistence_count,
            "findings": [f.to_dict() for f in self.findings],
            "collected_at": self.collected_at,
            "warnings": list(self.warnings),
            "read_only": True,
        }


def detect_exposed_ai_ports(
    connections: Iterable[dict[str, Any]],
    processes_by_pid: dict[int, dict[str, Any]],
) -> tuple[list[HuntFinding], int, int]:
    """Inspect TCP Listen rows read-only for AI servers bound to 0.0.0.0 / :: / non-loopback interfaces.

    Returns `(findings, ai_ports_checked, loopback_ai_count)`.
    """
    findings: list[HuntFinding] = []
    ai_ports_checked = 0
    loopback_ai_count = 0
    seen_keys: set[tuple[str, int, int]] = set()

    for idx, conn in enumerate(connections):
        if idx >= MAX_SCAN_ITEMS or len(findings) >= MAX_FINDINGS:
            break
        if not isinstance(conn, dict):
            continue
        state = normalize_tcp_state(conn.get("State"))
        if state != "Listen":
            continue
        local_addr = strip_bidi_controls(str(conn.get("LocalAddress") or "")).strip()
        local_port = _safe_int(conn.get("LocalPort"), 0)
        pid = _safe_int(conn.get("OwningProcess"), 0)
        if local_port <= 0:
            continue

        proc = processes_by_pid.get(pid, {})
        proc_name = strip_bidi_controls(str(proc.get("Name") or "")).strip()
        proc_cmd = _normalize_for_match(proc.get("CommandLine") or "")
        proc_low = proc_name.lower()
        cmd_low = proc_cmd.lower()

        is_ai_proc = any(tok in proc_low for tok in _AI_PROCESS_TOKENS) or any(
            hint in cmd_low for hint in _AI_CMDLINE_HINTS
        )
        is_primary_port = local_port in _PRIMARY_AI_PORTS
        is_known_ai_port = local_port in _AI_DEFAULT_PORTS

        if not (is_primary_port or is_ai_proc):
            continue

        ai_ports_checked += 1
        bind_scope = classify_listen_bind_address(local_addr)
        if bind_scope == "loopback":
            loopback_ai_count += 1
            continue
        if bind_scope not in {"wildcard", "non_loopback"}:
            continue

        dedup_key = (local_addr.lower(), local_port, pid)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        service_label = _AI_DEFAULT_PORTS.get(local_port) or (proc_name or "Local AI Server")
        if is_ai_proc and proc_name:
            service_label = f"{service_label} ({proc_name})" if proc_name.lower() not in service_label.lower() else proc_name

        is_wildcard = bind_scope == "wildcard"
        severity = "CRITICAL" if (is_wildcard and (is_primary_port or is_ai_proc)) else "HIGH"
        target = f"{local_addr}:{local_port} (PID {pid})"
        preview = redact_evidence_preview(
            f"State=Listen | Bind={local_addr}:{local_port} | Process={proc_name or 'unknown'} | {proc_cmd}"
        )

        findings.append(
            HuntFinding(
                category="exposed_ai_port",
                severity=severity,
                title_tr=f"Açık Yerel AI Portu Tespit Edildi: {service_label}",
                title_en=f"Exposed Local AI Port Detected: {service_label}",
                detail_tr=(
                    f"{service_label} servisi {local_addr}:{local_port} üzerinde tüm ağ arayüzlerinden "
                    f"({('wildcard' if is_wildcard else 'yerel olmayan IP')}) erişilebilir şekilde dinliyor."
                ),
                detail_en=(
                    f"{service_label} is listening on {local_addr}:{local_port} via a "
                    f"{('wildcard' if is_wildcard else 'non-loopback')} interface, exposing the local AI API to the network."
                ),
                recommendation_tr=(
                    "Servisi yalnızca 127.0.0.1 (localhost) arayüzüne bağlayın "
                    "(ör. OLLAMA_HOST=127.0.0.1:11434, llama-server --host 127.0.0.1) ve güvenlik duvarı kurallarını doğrulayın."
                ),
                recommendation_en=(
                    "Bind the service strictly to 127.0.0.1 (localhost) "
                    "(e.g., OLLAMA_HOST=127.0.0.1:11434, llama-server --host 127.0.0.1) and verify firewall rules."
                ),
                target=target,
                evidence_preview=preview,
                mitre_technique="T1190",
            )
        )

    return findings, ai_ports_checked, loopback_ai_count


def detect_infostealer_indicators(processes: Iterable[dict[str, Any]]) -> list[HuntFinding]:
    """Inspect running process metadata/command lines read-only for infostealer indicators."""
    findings: list[HuntFinding] = []
    seen_pids: set[int] = set()

    for idx, proc in enumerate(processes):
        if idx >= MAX_SCAN_ITEMS or len(findings) >= MAX_FINDINGS:
            break
        if not isinstance(proc, dict):
            continue
        pid = _safe_int(proc.get("ProcessId"), 0)
        if pid in seen_pids and pid > 0:
            continue
        name = strip_bidi_controls(str(proc.get("Name") or "")).strip()
        exe_path = _normalize_for_match(proc.get("ExecutablePath") or "")
        cmdline = _normalize_for_match(proc.get("CommandLine") or "")
        if not name and not cmdline:
            continue
        name_low = name.lower()
        combined = f"{exe_path} {cmdline}"

        matched_kind = ""
        severity = "HIGH"
        mitre = "T1555.003"

        if _INFOSTEALER_SIGNATURE_RE.search(combined):
            matched_kind = "signature"
            severity = "CRITICAL"
            mitre = "T1555.003"
        elif name_low not in _KNOWN_BROWSER_PROCESSES and _BROWSER_CRED_PATH_RE.search(cmdline):
            matched_kind = "browser_creds"
            severity = "CRITICAL"
            mitre = "T1555.003"
        elif name_low not in _KNOWN_WALLET_CHAT_OWNERS and _WALLET_TOKEN_PATH_RE.search(cmdline):
            matched_kind = "wallet_token"
            severity = "HIGH"
            mitre = "T1552.001"
        elif _SUSPICIOUS_STAGING_PATH_RE.search(exe_path) and _SUSPICIOUS_TASK_ARGS_RE.search(cmdline):
            matched_kind = "temp_staged_exec"
            severity = "HIGH"
            mitre = "T1059.001"

        if not matched_kind:
            continue
        if pid > 0:
            seen_pids.add(pid)

        target = f"{name or 'unknown'} (PID {pid})"
        preview = redact_evidence_preview(cmdline or exe_path)

        if matched_kind == "browser_creds":
            t_tr = "Tarayıcı Kimlik / Çerez Verisine Erişen Süreç Şüphesi"
            t_en = "Suspected Browser Credential / Cookie Access by Non-Browser Process"
            d_tr = f"{name} süreci tarayıcı profil/kimlik dosyalarına (Login Data/Cookies/Local State) referans veriyor."
            d_en = f"Process {name} references browser credential/cookie profile paths (Login Data/Cookies/Local State)."
        elif matched_kind == "wallet_token":
            t_tr = "Cüzdan veya Mesajlaşma Oturum Hedefleme Şüphesi"
            t_en = "Suspected Crypto Wallet or Messaging Token Harvesting"
            d_tr = f"{name} süreci kripto cüzdan veya Telegram/Discord oturum dizinlerine erişim kalıbı içeriyor."
            d_en = f"Process {name} references crypto wallet or Telegram/Discord session token directories."
        elif matched_kind == "signature":
            t_tr = "Infostealer İmza veya Veri Sızdırma Kalıbı"
            t_en = "Infostealer Signature or Data Exfiltration Pattern"
            d_tr = f"{name} komut satırında bilinen infostealer/DPAPI veri sızdırma imzası tespit edildi."
            d_en = f"Known infostealer/DPAPI credential harvesting pattern detected in {name} command line."
        else:
            t_tr = "Geçici Dizinden Gizlenmiş / Şüpheli Yürütme"
            t_en = "Obfuscated Execution from Temporary Staging Directory"
            d_tr = f"{name} geçici/herkese açık dizinden gizlenmiş komut bayraklarıyla çalışıyor."
            d_en = f"Process {name} is running from a temp/public directory with obfuscated command flags."

        findings.append(
            HuntFinding(
                category="infostealer",
                severity=severity,
                title_tr=t_tr,
                title_en=t_en,
                detail_tr=d_tr,
                detail_en=d_en,
                recommendation_tr=(
                    "Sürecin dijital imzasını ve üst sürecini (Parent PID) doğrulayın; yetkisizse ağı izole edip "
                    "tarayıcı/oturum parolalarını güvenli başka bir cihazdan yenileyin."
                ),
                recommendation_en=(
                    "Verify the binary signature and parent process; if unauthorized, isolate the host and "
                    "rotate browser/session credentials from a clean device."
                ),
                target=target,
                evidence_preview=preview,
                mitre_technique=mitre,
            )
        )

    return findings


def detect_persistence_findings(
    scheduled_tasks: Iterable[dict[str, Any]],
    registry_run_entries: Iterable[dict[str, Any]],
) -> list[HuntFinding]:
    """Inspect scheduled tasks and Run/RunOnce registry entries read-only for suspicious persistence."""
    findings: list[HuntFinding] = []
    seen_targets: set[str] = set()

    # 1. Scheduled Tasks
    for idx, task in enumerate(scheduled_tasks):
        if idx >= MAX_SCAN_ITEMS or len(findings) >= MAX_FINDINGS:
            break
        if not isinstance(task, dict):
            continue
        state = str(task.get("State") or "").strip().lower()
        if state == "disabled":
            continue
        task_name = strip_bidi_controls(str(task.get("TaskName") or "")).strip()
        task_path = strip_bidi_controls(str(task.get("TaskPath") or "")).strip()
        execute = _normalize_for_match(task.get("Execute") or "").strip()
        arguments = _normalize_for_match(task.get("Arguments") or "").strip()
        combined = f"{execute} {arguments}".strip()
        if not combined:
            continue

        is_lolbin = bool(_LOLBIN_EXEC_RE.search(execute.split(";")[0].strip().strip('"')))
        has_susp_args = bool(_SUSPICIOUS_TASK_ARGS_RE.search(combined))
        has_staging = bool(_SUSPICIOUS_STAGING_PATH_RE.search(combined))

        if not (has_susp_args or (is_lolbin and has_staging)):
            continue

        target = f"{task_path}{task_name}" if task_path else (task_name or f"Task#{idx}")
        if target in seen_targets:
            continue
        seen_targets.add(target)

        severity = "CRITICAL" if (is_lolbin and has_susp_args) else "HIGH"
        findings.append(
            HuntFinding(
                category="persistence_task",
                severity=severity,
                title_tr=f"Şüpheli Zamanlanmış Görev Kalıcılığı: {task_name or 'Bilinmiyor'}",
                title_en=f"Suspicious Scheduled Task Persistence: {task_name or 'Unknown'}",
                detail_tr="Zamanlanmış görev gizlenmiş komut, uzak indirme veya geçici dizin yürütme kalıbı içeriyor.",
                detail_en="Scheduled task executes an obfuscated command, remote download, or temp-directory payload.",
                recommendation_tr=(
                    "Görev Zamanlayıcı (Task Scheduler) üzerinden görevin yazarını, tetikleyicisini ve hedef dosyasını "
                    "inceleyin; yetkisizse analist onayıyla devre dışı bırakın."
                ),
                recommendation_en=(
                    "Inspect the task author, trigger, and target binary in Task Scheduler; disable with analyst "
                    "approval if unauthorized."
                ),
                target=target,
                evidence_preview=redact_evidence_preview(combined),
                mitre_technique="T1053.005",
            )
        )

    # 2. Registry Run / RunOnce Entries
    for idx, entry in enumerate(registry_run_entries):
        if idx >= MAX_SCAN_ITEMS or len(findings) >= MAX_FINDINGS:
            break
        if not isinstance(entry, dict):
            continue
        hive_key = strip_bidi_controls(str(entry.get("key") or "Registry Run")).strip()
        val_name = strip_bidi_controls(str(entry.get("name") or "")).strip()
        val_data = _normalize_for_match(entry.get("value") or "").strip()
        if not val_data:
            continue

        if val_data.startswith('"') and '"' in val_data[1:]:
            first_tok = val_data[1 : val_data.index('"', 1)].strip()
        else:
            first_tok = val_data.split()[0].strip('"') if val_data.split() else ""
        is_lolbin = bool(_LOLBIN_EXEC_RE.search(first_tok))
        has_susp_args = bool(_SUSPICIOUS_TASK_ARGS_RE.search(val_data))
        has_staging = bool(_SUSPICIOUS_STAGING_PATH_RE.search(val_data))

        if not (has_susp_args or has_staging or (is_lolbin and ("http://" in val_data.lower() or "https://" in val_data.lower()))):
            continue

        target = f"{hive_key}\\{val_name}" if val_name else hive_key
        if target in seen_targets:
            continue
        seen_targets.add(target)

        severity = "CRITICAL" if (is_lolbin and has_susp_args) else "HIGH"
        findings.append(
            HuntFinding(
                category="persistence_registry",
                severity=severity,
                title_tr=f"Şüpheli Başlangıç (Run/RunOnce) Kaydı: {val_name or 'Bilinmiyor'}",
                title_en=f"Suspicious Registry Run/RunOnce Persistence: {val_name or 'Unknown'}",
                detail_tr="Windows başlangıç kayıt defteri girdisi geçici dizin veya gizlenmiş/uzak komut işaret ediyor.",
                detail_en="Windows Run/RunOnce registry entry points to a temp staging path or obfuscated/remote command.",
                recommendation_tr=(
                    "Hedef yürütülebilir dosyanın SHA-256 özetini ve dijital imzasını doğrulayın; "
                    "bilinmeyen girdileri yalnızca analist incelemesi sonrası temizleyin."
                ),
                recommendation_en=(
                    "Verify the target executable's SHA-256 hash and digital signature; remove unknown entries "
                    "only after analyst verification."
                ),
                target=target,
                evidence_preview=redact_evidence_preview(val_data),
                mitre_technique="T1547.001",
            )
        )

    return findings


def read_windows_run_keys_readonly(platform_name: str | None = None) -> list[dict[str, str]]:
    """Strictly read-only enumeration of HKCU/HKLM Run and RunOnce registry keys (zero writes)."""
    plat = platform_name if platform_name is not None else sys.platform
    if plat != "win32" or winreg is None:
        return []

    targets = (
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\...\\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\...\\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\...\\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\...\\RunOnce"),
    )
    entries: list[dict[str, str]] = []
    for hive, subkey, label in targets:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as handle:
                idx = 0
                while len(entries) < MAX_SCAN_ITEMS:
                    try:
                        name, value, _vtype = winreg.EnumValue(handle, idx)
                        idx += 1
                        entries.append({"key": label, "name": str(name), "value": str(value)})
                    except OSError:
                        break
        except (PermissionError, FileNotFoundError, OSError):
            continue
    return entries


class ExposurePersistenceHunter:
    """Orchestrates strictly read-only exposed AI port, infostealer, and persistence hunting."""

    def __init__(
        self,
        *,
        platform_name: str | None = None,
        ps_runner: Callable[[str], CommandResult] | None = None,
        registry_reader: Callable[[], list[dict[str, str]]] | None = None,
        command_timeout: float = DEFAULT_COMMAND_TIMEOUT,
    ):
        self.platform_name = platform_name if platform_name is not None else sys.platform
        self._ps_runner = ps_runner
        self._registry_reader = registry_reader
        self.command_timeout = command_timeout

    def _run_ps(self, command_id: str) -> CommandResult:
        if self._ps_runner is not None:
            return self._ps_runner(command_id)
        return run_allowlisted_powershell(
            command_id,
            timeout=self.command_timeout,
            platform_name=self.platform_name,
        )

    def hunt(self) -> ExposurePersistenceReport:
        """Execute all three strictly read-only hunts and return a bounded, sorted report."""
        collected_at = _now_iso()
        if self.platform_name != "win32":
            return ExposurePersistenceReport(
                status=CollectionStatus.NOT_SUPPORTED,
                ai_ports_checked=0,
                exposed_ai_count=0,
                loopback_ai_count=0,
                infostealer_count=0,
                persistence_count=0,
                findings=(),
                collected_at=collected_at,
                warnings=("Açık AI portu, infostealer ve kalıcılık avcısı yalnızca Windows ortamında desteklenir.",),
                read_only=True,
            )

        warnings: list[str] = []

        # 1. Active TCP connections (for Listen AI ports)
        conn_res = self._run_ps("active_tcp_connections")
        raw_conns: list[dict[str, Any]] = []
        if conn_res.status == CollectionStatus.COLLECTED:
            raw_conns, ok = parse_ps_json_items(conn_res.stdout)
            if not ok:
                warnings.append("TCP bağlantı çıktısı ayrıştırılamadı.")
        elif conn_res.error:
            warnings.append(f"TCP bağlantıları okunamadı: {conn_res.error}")

        # 2. Processes + command lines
        proc_res = self._run_ps("process_command_lines")
        raw_procs: list[dict[str, Any]] = []
        if proc_res.status == CollectionStatus.COLLECTED:
            raw_procs, ok = parse_ps_json_items(proc_res.stdout)
            if not ok:
                warnings.append("Süreç komut satırı çıktısı ayrıştırılamadı.")
        elif proc_res.error:
            warnings.append(f"Süreç komut satırları okunamadı: {proc_res.error}")

        processes_by_pid: dict[int, dict[str, Any]] = {}
        for p in raw_procs:
            pid = _safe_int(p.get("ProcessId"), 0)
            if pid > 0:
                processes_by_pid[pid] = p

        # 3. Scheduled tasks
        task_res = self._run_ps("scheduled_tasks_readonly")
        raw_tasks: list[dict[str, Any]] = []
        if task_res.status == CollectionStatus.COLLECTED:
            raw_tasks, ok = parse_ps_json_items(task_res.stdout)
            if not ok:
                warnings.append("Zamanlanmış görev çıktısı ayrıştırılamadı.")
        elif task_res.error:
            warnings.append(f"Zamanlanmış görevler okunamadı: {task_res.error}")

        # 4. Registry Run / RunOnce (read-only)
        reg_entries = (
            self._registry_reader()
            if self._registry_reader is not None
            else read_windows_run_keys_readonly(self.platform_name)
        )

        ai_findings, ai_checked, loopback_ai = detect_exposed_ai_ports(raw_conns, processes_by_pid)
        stealer_findings = detect_infostealer_indicators(raw_procs)
        persist_findings = detect_persistence_findings(raw_tasks, reg_entries)

        all_findings = sorted(
            [*ai_findings, *stealer_findings, *persist_findings],
            key=lambda f: (-_SEV_RANK.get(f.severity, 0), f.category, f.target),
        )[:MAX_FINDINGS]

        overall_status = (
            CollectionStatus.COLLECTED
            if any(
                r.status == CollectionStatus.COLLECTED
                for r in (conn_res, proc_res, task_res)
            )
            or bool(reg_entries)
            else CollectionStatus.ERROR
        )

        return ExposurePersistenceReport(
            status=overall_status,
            ai_ports_checked=ai_checked,
            exposed_ai_count=len(ai_findings),
            loopback_ai_count=loopback_ai,
            infostealer_count=len(stealer_findings),
            persistence_count=len(persist_findings),
            findings=tuple(all_findings),
            collected_at=collected_at,
            warnings=tuple(warnings),
            read_only=True,
        )


__all__ = [
    "ExposurePersistenceHunter",
    "ExposurePersistenceReport",
    "HuntFinding",
    "MAX_FINDINGS",
    "MAX_SCAN_ITEMS",
    "classify_listen_bind_address",
    "detect_exposed_ai_ports",
    "detect_infostealer_indicators",
    "detect_persistence_findings",
    "read_windows_run_keys_readonly",
    "redact_evidence_preview",
]
