"""Strictly read-only Windows Event Log 'Last 24 Hours' summarizer with safe standard-user degradation (PAKET 3F).

Security & Reliability Invariants:
- 100% read-only (`Tespit != Engelleme`): NEVER clears event logs, NEVER requests UAC elevation,
  NEVER stops services or locks accounts.
- Uses ONLY fixed allowlisted PowerShell `Get-WinEvent` commands (`shell=False`, 10s timeout, 256 KB cap).
- Safely degrades when Security log returns `PERMISSION_DENIED` on standard user accounts while still
  summarizing System and PowerShell Operational channels.
- Handles `Get-WinEvent` "No events were found" (EN & TR) as clean `COLLECTED` + 0 events (not ERROR),
  and parses both ISO-8601 and PowerShell 5.1 `/Date(<ms>)/` timestamps.
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from kalkan_ai.ai.prompt_manager import build_event_log_summary_prompt
from kalkan_ai.ai.response_validator import SocAssistantResponse
from kalkan_ai.core.exceptions import LLMConnectionError, LLMSchemaError, LocalLLMOfflineError
from kalkan_ai.endpoint.network_process_hunter import parse_ps_json_items
from kalkan_ai.endpoint.powershell_deobfuscator import (
    HIGH_RISK_INDICATORS,
    deobfuscate_powershell,
)
from kalkan_ai.rules.custom_rule_engine import CustomRuleEngine
from kalkan_ai.endpoint.system_inventory import (
    CollectionStatus,
    CommandResult,
    run_allowlisted_powershell,
)

EVENT_LOG_COMMAND_TIMEOUT = 10.0
BRUTE_FORCE_4625_THRESHOLD = 5

_PS_DATE_RE = re.compile(r"^/Date\((-?\d+)(?:[+-]\d{4})?\)/$")
_ZERO_WIDTH_BIDI_RE = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

_NO_EVENTS_MARKERS: tuple[str, ...] = (
    "no events were found",
    "no matching events",
    "eşleşen olay bulunamadı",
    "eslesen olay bulunamadi",
    "olay bulunamadı",
    "olay bulunamadi",
    "belirtilen seçim ölçütleriyle eşleşen",
)

_MISSING_CHANNEL_MARKERS: tuple[str, ...] = (
    "no log was found",
    "there is not an event log",
    "could not be found",
    "channel could not be opened",
    "günlük bulunamadı",
    "gunluk bulunamadi",
    "olay günlüğü yok",
    "olay gunlugu yok",
    "the specified channel could not be found",
)

_PERMISSION_DENIED_MARKERS: tuple[str, ...] = (
    "access is denied",
    "accessdenied",
    "unauthorizedaccess",
    "unauthorized operation",
    "permissionerror",
    "erişim engellendi",
    "erisim engellendi",
    "yetkisiz işlem",
    "yetkisiz islem",
    "0x80070005",
    "elevation required",
)

_SUSPICIOUS_PS_4104_RE = re.compile(
    r"(?i)(?:(?:^|[\s\"'])-(?:enc|encodedcommand|ec)(?:\s|$)"
    r"|\bInvoke-Expression\b"
    r"|\bIEX\s*(?:\(|[\s\"'$])"
    r"|\bDownloadString\b"
    r"|\bFromBase64String\b"
    r"|\bNet\.WebClient\b)"
)

_SUSPICIOUS_SERVICE_7045_RE = re.compile(
    r"(?i)(?:\\temp\\|\\appdata\\|\\users\\public\\|\bpowershell\b|\bcmd\.exe\b|\bmshta\b|\brundll32\b|\bregsvr32\b|-(?:enc|encodedcommand)\b|frombase64string)"
)

_SECURITY_SERVICE_DISABLED_RE = re.compile(
    r"(?i)(?:windefend|mpssvc|eventlog|sense|wscsvc).*(?:disabled|devre dışı|devre disi)"
)

_SEV_RANK: dict[str, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _clean_event_text(raw: Any, *, max_len: int = 240) -> str:
    text = str(raw or "")
    if not text:
        return ""
    text = _ZERO_WIDTH_BIDI_RE.sub("", text)
    text = _CTRL_CHARS_RE.sub(" ", text)
    text = " ".join(text.split())
    if max_len > 0 and len(text) > max_len:
        return text[: max_len - 1].rstrip() + "…"
    return text


def parse_event_timestamp(raw: Any) -> str:
    """Normalize ISO-8601 strings and Windows PowerShell 5.1 '/Date(<ms>)/' timestamps to UTC ISO-8601."""
    text = str(raw or "").strip()
    if not text:
        return ""
    m = _PS_DATE_RE.fullmatch(text)
    if m is not None:
        try:
            ms = int(m.group(1))
            dt = datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)
            return dt.isoformat(timespec="seconds")
        except (ValueError, OverflowError, OSError):
            return ""
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.isoformat(timespec="seconds")
    except ValueError:
        return text[:32]


def _has_marker(text: str, markers: tuple[str, ...]) -> bool:
    low = (text or "").lower()
    return any(m in low for m in markers)


def is_no_events_found_message(text: str) -> bool:
    return _has_marker(text, _NO_EVENTS_MARKERS)


def is_missing_channel_message(text: str) -> bool:
    return _has_marker(text, _MISSING_CHANNEL_MARKERS)


def is_permission_denied_message(text: str) -> bool:
    return _has_marker(text, _PERMISSION_DENIED_MARKERS)


def _safe_event_id(raw: Any) -> int:
    if isinstance(raw, bool) or raw is None:
        return 0
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return 0


@dataclass(frozen=True)
class WindowsEventRecord:
    """Single sanitized read-only Windows Event Log entry from the last 24 hours."""

    timestamp: str
    channel: str  # "System" | "PowerShell" | "Security" | "Sysmon"
    event_id: int
    level: str
    provider: str
    message_preview: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    high_risk: bool
    risk_reason: str = ""
    decoded_preview: str = ""
    obfuscation_techniques: tuple[str, ...] = ()
    obfuscation_indicators: tuple[str, ...] = ()
    matched_rules: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "channel": self.channel,
            "event_id": self.event_id,
            "level": self.level,
            "provider": self.provider,
            "message_preview": self.message_preview,
            "severity": self.severity,
            "high_risk": self.high_risk,
            "risk_reason": self.risk_reason,
            "decoded_preview": self.decoded_preview,
            "obfuscation_techniques": list(self.obfuscation_techniques),
            "obfuscation_indicators": list(self.obfuscation_indicators),
            "matched_rules": [dict(m) for m in self.matched_rules],
        }


@dataclass(frozen=True)
class EventLogSummaryReport:
    """Aggregated last-24h Windows Event Log telemetry and deterministic SOC summary."""

    system_status: CollectionStatus
    powershell_status: CollectionStatus
    security_status: CollectionStatus
    security_permission_denied: bool
    total_events: int
    high_risk_count: int
    counts_by_channel: dict[str, int]
    counts_by_id: dict[int, int]
    deterministic_summary_tr: tuple[str, ...]
    deterministic_summary_en: tuple[str, ...]
    warnings: tuple[str, ...]
    events: tuple[WindowsEventRecord, ...]
    collected_at: str
    sysmon_status: CollectionStatus = CollectionStatus.NOT_SUPPORTED
    sysmon_available: bool = False
    obfuscated_ps_count: int = 0
    custom_rule_matches_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "system_status": self.system_status.value,
            "powershell_status": self.powershell_status.value,
            "security_status": self.security_status.value,
            "sysmon_status": self.sysmon_status.value,
            "sysmon_available": self.sysmon_available,
            "security_permission_denied": self.security_permission_denied,
            "total_events": self.total_events,
            "high_risk_count": self.high_risk_count,
            "obfuscated_ps_count": self.obfuscated_ps_count,
            "custom_rule_matches_count": self.custom_rule_matches_count,
            "counts_by_channel": dict(self.counts_by_channel),
            "counts_by_id": {str(k): v for k, v in self.counts_by_id.items()},
            "deterministic_summary_tr": list(self.deterministic_summary_tr),
            "deterministic_summary_en": list(self.deterministic_summary_en),
            "warnings": list(self.warnings),
            "events": [e.to_dict() for e in self.events],
            "collected_at": self.collected_at,
        }


@dataclass(frozen=True)
class EventLogLlmSummary:
    """Optional local-only LM Studio summary with guaranteed deterministic fallback on failure."""

    ok: bool
    summary_text: str = ""
    risk_assessment: str = "BILGI"
    recommended_steps: tuple[str, ...] = ()
    uncertainty_note: str = ""
    offline_fallback: bool = False
    error_message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "summary_text": self.summary_text,
            "risk_assessment": self.risk_assessment,
            "recommended_steps": list(self.recommended_steps),
            "uncertainty_note": self.uncertainty_note,
            "offline_fallback": self.offline_fallback,
            "error_message": self.error_message,
        }


class WindowsEventLogSummarizer:
    """Collects and deterministically summarizes critical last-24h Windows Event Logs read-only."""

    def __init__(
        self,
        *,
        platform_name: str | None = None,
        ps_runner: Callable[[str], CommandResult] | None = None,
        command_timeout: float = EVENT_LOG_COMMAND_TIMEOUT,
        rule_engine: CustomRuleEngine | None = None,
    ):
        self.platform_name = platform_name if platform_name is not None else sys.platform
        self._ps_runner = ps_runner
        self.command_timeout = min(15.0, max(1.0, float(command_timeout)))
        self._rule_engine = rule_engine

    def _get_rule_engine(self) -> CustomRuleEngine:
        if self._rule_engine is not None:
            return self._rule_engine
        return CustomRuleEngine.load_default(demo_mode=False)

    def _run_ps(self, command_id: str) -> CommandResult:
        if self._ps_runner is not None:
            return self._ps_runner(command_id)
        return run_allowlisted_powershell(
            command_id,
            timeout=self.command_timeout,
            platform_name=self.platform_name,
        )

    def _collect_channel(self, command_id: str, channel_label: str) -> tuple[CollectionStatus, list[dict[str, Any]], str]:
        res = self._run_ps(command_id)
        combined_err = f"{res.stderr} {res.message_tr}".strip()

        if res.status == CollectionStatus.PERMISSION_DENIED or is_permission_denied_message(combined_err):
            return CollectionStatus.PERMISSION_DENIED, [], res.message_tr or f"{channel_label} günlüğü için yetki gerekli."

        if is_no_events_found_message(combined_err):
            return CollectionStatus.COLLECTED, [], ""

        if is_missing_channel_message(combined_err):
            return (
                CollectionStatus.NOT_SUPPORTED,
                [],
                f"{channel_label} olay günlüğü kanalı bu sistemde kapalı veya mevcut değil.",
            )

        if res.status == CollectionStatus.UNAVAILABLE and not res.stderr:
            return CollectionStatus.COLLECTED, [], ""

        if res.status != CollectionStatus.COLLECTED:
            return res.status, [], res.message_tr or f"{channel_label} günlüğü okunamadı."

        items, ok = parse_ps_json_items(res.stdout)
        if not ok:
            return CollectionStatus.ERROR, [], f"{channel_label} olay günlüğü JSON çıktısı ayrıştırılamadı."
        return CollectionStatus.COLLECTED, items, ""

    @staticmethod
    def _classify_event(
        *,
        channel: str,
        event_id: int,
        message_clean: str,
        failed_logon_count: int,
    ) -> tuple[str, bool, str]:
        if event_id in {104, 1102}:
            return "CRITICAL", True, f"Olay günlüğü temizlendi (Event ID {event_id})"
        if event_id == 4720:
            return "HIGH", True, "Yeni yerel kullanıcı hesabı oluşturuldu (4720)"
        if event_id == 7045:
            if _SUSPICIOUS_SERVICE_7045_RE.search(message_clean):
                return "HIGH", True, "Şüpheli komut/yol içeren yeni servis kuruldu (7045)"
            return "HIGH", True, "Yeni Windows servisi kuruldu (7045)"
        if event_id == 4104:
            if _SUSPICIOUS_PS_4104_RE.search(message_clean):
                return "HIGH", True, "Şüpheli PowerShell script bloğu deseni tespit edildi (4104)"
            return "LOW", False, ""
        if event_id == 4625:
            if failed_logon_count >= BRUTE_FORCE_4625_THRESHOLD:
                return "HIGH", True, f"Yüksek sayıda başarısız oturum denemesi ({failed_logon_count}x · 4625)"
            return "LOW", False, ""
        if event_id == 7040:
            if _SECURITY_SERVICE_DISABLED_RE.search(message_clean):
                return "HIGH", True, "Güvenlik servisi başlangıç türü devre dışı bırakıldı (7040)"
            return "LOW", False, ""
        if channel == "Sysmon":
            if event_id == 1:
                if _SUSPICIOUS_PS_4104_RE.search(message_clean) or _SUSPICIOUS_SERVICE_7045_RE.search(message_clean):
                    return "HIGH", True, "Sysmon: Şüpheli süreç oluşturma / komut satırı (Event ID 1)"
                return "LOW", False, ""
            if event_id in {3, 22}:
                return "LOW", False, ""
        return "LOW", False, ""

    def collect_and_summarize(self) -> EventLogSummaryReport:
        """Collect System, PowerShell, and Security last-24h events read-only and build deterministic summary."""
        collected_at = _now_iso()
        if self.platform_name != "win32":
            return EventLogSummaryReport(
                system_status=CollectionStatus.NOT_SUPPORTED,
                powershell_status=CollectionStatus.NOT_SUPPORTED,
                security_status=CollectionStatus.NOT_SUPPORTED,
                security_permission_denied=False,
                total_events=0,
                high_risk_count=0,
                counts_by_channel={"System": 0, "PowerShell": 0, "Security": 0},
                counts_by_id={},
                deterministic_summary_tr=("Windows Event Log özetleyici yalnızca Windows sistemlerde desteklenir.",),
                deterministic_summary_en=("Windows Event Log summarizer is only supported on Windows.",),
                warnings=("Windows dışı platform: olay günlüğü sorgulanmadı.",),
                events=(),
                collected_at=collected_at,
            )

        warnings: list[str] = []
        sys_status, sys_items, sys_warn = self._collect_channel("eventlog_system_24h", "System")
        ps_status, ps_items, ps_warn = self._collect_channel("eventlog_powershell_24h", "PowerShell")
        sec_status, sec_items, sec_warn = self._collect_channel("eventlog_security_24h", "Security")

        # Optional Sysmon channel (silent skip if not installed / inaccessible)
        sysmon_status = CollectionStatus.NOT_SUPPORTED
        sysmon_items: list[dict[str, Any]] = []
        sysmon_available = False
        try:
            sm_status, sm_items, _sm_warn = self._collect_channel("eventlog_sysmon_24h", "Sysmon")
            sysmon_status = sm_status
            if sm_status == CollectionStatus.COLLECTED:
                sysmon_available = True
                sysmon_items = sm_items
        except Exception:
            sysmon_status = CollectionStatus.NOT_SUPPORTED
            sysmon_available = False
            sysmon_items = []

        security_perm_denied = sec_status == CollectionStatus.PERMISSION_DENIED
        for w in (sys_warn, ps_warn):
            if w:
                warnings.append(w)
        if security_perm_denied:
            warnings.append(
                "Security günlüğü için yönetici yetkisi gerekir; System ve PowerShell günlükleri özetlendi."
            )
        elif sec_warn:
            warnings.append(sec_warn)

        # Count 4625 failed logons up front to evaluate brute-force threshold consistently
        failed_4625_count = sum(1 for item in sec_items if _safe_event_id(item.get("Id")) == 4625)

        counts_by_channel: dict[str, int] = {"System": 0, "PowerShell": 0, "Security": 0}
        if sysmon_available:
            counts_by_channel["Sysmon"] = 0
        counts_by_id: dict[int, int] = {}
        records: list[WindowsEventRecord] = []
        obfuscated_ps_count = 0
        custom_rule_matches_count = 0
        rule_engine = self._get_rule_engine()

        channel_batches: list[tuple[str, list[dict[str, Any]]]] = [
            ("System", sys_items),
            ("PowerShell", ps_items),
            ("Security", sec_items),
        ]
        if sysmon_available:
            channel_batches.append(("Sysmon", sysmon_items))

        for channel_name, raw_items in channel_batches:
            for item in raw_items:
                eid = _safe_event_id(item.get("Id"))
                if eid <= 0:
                    continue
                ts = parse_event_timestamp(item.get("TimeCreated"))
                level = _clean_event_text(item.get("LevelDisplayName") or "Information", max_len=32)
                provider = _clean_event_text(item.get("ProviderName") or channel_name, max_len=80)
                raw_msg = str(item.get("Message") or "")
                msg_clean = _clean_event_text(raw_msg, max_len=280)

                sev, high_risk, reason = self._classify_event(
                    channel=channel_name,
                    event_id=eid,
                    message_clean=msg_clean,
                    failed_logon_count=failed_4625_count,
                )

                decoded_preview = ""
                obf_techniques: tuple[str, ...] = ()
                obf_indicators: tuple[str, ...] = ()

                if (channel_name == "PowerShell" and eid == 4104) or (channel_name == "Sysmon" and eid == 1):
                    deobf = deobfuscate_powershell(raw_msg)
                    if deobf.is_obfuscated:
                        obfuscated_ps_count += 1
                        decoded_preview = _clean_event_text(deobf.decoded_text, max_len=280)
                        obf_techniques = deobf.techniques
                        obf_indicators = deobf.indicators
                        high_ind_hits = [ind for ind in deobf.indicators if ind in HIGH_RISK_INDICATORS]
                        if len(high_ind_hits) >= 2:
                            sev = "CRITICAL"
                        elif high_ind_hits or _SEV_RANK.get(sev, 0) < _SEV_RANK["HIGH"]:
                            sev = "HIGH"
                        high_risk = True
                        if deobf.risk_boost_reason:
                            reason = deobf.risk_boost_reason

                # PAKET 4B: Evaluate active custom/built-in Sigma-Lite event_log rules (upward-only risk boost)
                eval_text = f"{raw_msg}\n{decoded_preview}" if decoded_preview else raw_msg
                rule_hits = rule_engine.evaluate(eval_text, target="event_log")
                matched_rules: tuple[dict[str, Any], ...] = ()
                if rule_hits:
                    matched_rules = tuple(
                        {
                            "rule_id": m.rule_id,
                            "title": m.title,
                            "severity": m.severity,
                            "mitre_technique": m.mitre_technique,
                        }
                        for m in rule_hits
                    )
                    custom_rule_matches_count += len(rule_hits)
                    for m in rule_hits:
                        if _SEV_RANK.get(m.severity, 0) > _SEV_RANK.get(sev, 0):
                            sev = m.severity
                        if m.severity in {"HIGH", "CRITICAL"}:
                            high_risk = True
                    top_hit = rule_hits[0]
                    mitre_tag = f" ({top_hit.mitre_technique})" if top_hit.mitre_technique else ""
                    rule_note = f"Kural [{top_hit.rule_id}]: {top_hit.title}{mitre_tag}"
                    reason = f"{reason} · {rule_note}" if reason else rule_note

                counts_by_channel[channel_name] = counts_by_channel.get(channel_name, 0) + 1
                counts_by_id[eid] = counts_by_id.get(eid, 0) + 1
                records.append(
                    WindowsEventRecord(
                        timestamp=ts,
                        channel=channel_name,
                        event_id=eid,
                        level=level,
                        provider=provider,
                        message_preview=msg_clean,
                        severity=sev,
                        high_risk=high_risk,
                        risk_reason=reason,
                        decoded_preview=decoded_preview,
                        obfuscation_techniques=obf_techniques,
                        obfuscation_indicators=obf_indicators,
                        matched_rules=matched_rules,
                    )
                )

        # Sort newest first; break ties by severity desc
        records.sort(key=lambda r: (r.timestamp, _SEV_RANK.get(r.severity, 0), r.event_id), reverse=True)
        high_risk_count = sum(1 for r in records if r.high_risk)

        # Build structured deterministic summaries (TR & EN) — works 100% when LM Studio is offline
        summary_tr: list[str] = []
        summary_en: list[str] = []
        if not records:
            summary_tr.append("Son 24 saatte izlenen kritik olay kimliklerinde (7045/7040/104/4104/4625/4720/1102) kayıt bulunmadı.")
            summary_en.append("No matching critical events (7045/7040/104/4104/4625/4720/1102) were found in the last 24 hours.")
        else:
            sysmon_part_tr = f", Sysmon: {counts_by_channel.get('Sysmon', 0)}" if sysmon_available else ""
            sysmon_part_en = f", Sysmon: {counts_by_channel.get('Sysmon', 0)}" if sysmon_available else ""
            summary_tr.append(
                f"Son 24 saatte toplam {len(records)} olay incelendi (System: {counts_by_channel['System']}, "
                f"PowerShell: {counts_by_channel['PowerShell']}, Security: {counts_by_channel['Security']}{sysmon_part_tr}); "
                f"{high_risk_count} yüksek riskli bulgu işaretlendi."
            )
            summary_en.append(
                f"Analyzed {len(records)} events in the last 24h (System: {counts_by_channel['System']}, "
                f"PowerShell: {counts_by_channel['PowerShell']}, Security: {counts_by_channel['Security']}{sysmon_part_en}); "
                f"{high_risk_count} high-risk findings flagged."
            )

        if obfuscated_ps_count:
            summary_tr.append(
                f"Gizlenmiş PowerShell komutu çözüldü: {obfuscated_ps_count} olayda deobfuscation bulgusu saptandı."
            )
            summary_en.append(
                f"Obfuscated PowerShell commands decoded: {obfuscated_ps_count} events flagged by deobfuscation."
            )
        if custom_rule_matches_count:
            summary_tr.append(
                f"Sigma-Lite kural eşleşmesi: {custom_rule_matches_count} kural bulgusu saptandı."
            )
            summary_en.append(
                f"Sigma-Lite rule matches: {custom_rule_matches_count} rule detections flagged."
            )

        cleared_cnt = counts_by_id.get(104, 0) + counts_by_id.get(1102, 0)
        if cleared_cnt:
            summary_tr.append(f"KRİTİK: {cleared_cnt} adet olay/denetim günlüğü temizleme olayı (104/1102) saptandı.")
            summary_en.append(f"CRITICAL: {cleared_cnt} event/audit log clearing events (104/1102) detected.")
        if counts_by_id.get(7045, 0):
            summary_tr.append(f"Yeni servis kurulumu tespit edildi: {counts_by_id[7045]} adet Event ID 7045.")
            summary_en.append(f"New service installations detected: {counts_by_id[7045]}x Event ID 7045.")
        if counts_by_id.get(4720, 0):
            summary_tr.append(f"Yeni kullanıcı hesabı oluşturuldu: {counts_by_id[4720]} adet Event ID 4720.")
            summary_en.append(f"New user accounts created: {counts_by_id[4720]}x Event ID 4720.")
        if failed_4625_count >= BRUTE_FORCE_4625_THRESHOLD:
            summary_tr.append(
                f"Kaba kuvvet şüphesi: son 24 saatte {failed_4625_count} başarısız oturum denemesi (4625)."
            )
            summary_en.append(
                f"Brute-force suspicion: {failed_4625_count} failed logon attempts (4625) in the last 24 hours."
            )
        susp_ps_count = sum(1 for r in records if r.event_id == 4104 and r.high_risk)
        if susp_ps_count:
            summary_tr.append(f"Şüpheli PowerShell script bloğu tespit edildi: {susp_ps_count} adet Event ID 4104.")
            summary_en.append(f"Suspicious PowerShell script blocks detected: {susp_ps_count}x Event ID 4104.")
        if security_perm_denied:
            summary_tr.append("Not: Security günlüğü standart kullanıcı yetkisi nedeniyle okunamadı (System ve PowerShell özetlendi).")
            summary_en.append("Note: Security log requires elevation (System and PowerShell channels were summarized).")

        return EventLogSummaryReport(
            system_status=sys_status,
            powershell_status=ps_status,
            security_status=sec_status,
            security_permission_denied=security_perm_denied,
            total_events=len(records),
            high_risk_count=high_risk_count,
            counts_by_channel=counts_by_channel,
            counts_by_id=counts_by_id,
            deterministic_summary_tr=tuple(summary_tr),
            deterministic_summary_en=tuple(summary_en),
            warnings=tuple(warnings),
            events=tuple(records),
            collected_at=collected_at,
            sysmon_status=sysmon_status,
            sysmon_available=sysmon_available,
            obfuscated_ps_count=obfuscated_ps_count,
            custom_rule_matches_count=custom_rule_matches_count,
        )


def summarize_event_log_with_llm(
    report: EventLogSummaryReport,
    llm_client: Any,
    *,
    lang: str = "tr",
) -> EventLogLlmSummary:
    """Request an optional local-only LM Studio SOC summary with strict prompt isolation and offline fallback."""
    if llm_client is None:
        return EventLogLlmSummary(
            ok=False,
            offline_fallback=True,
            error_message="Yerel LM Studio istemcisi yapılandırılmamış; deterministik özet gösteriliyor.",
        )

    prompt = build_event_log_summary_prompt(report, lang=lang)
    try:
        parsed = llm_client.chat_json(prompt, SocAssistantResponse)
        return EventLogLlmSummary(
            ok=True,
            summary_text=str(parsed.get("yanit") or "").strip(),
            risk_assessment=str(parsed.get("risk_degerlendirmesi") or "BILGI").strip(),
            recommended_steps=tuple(str(s).strip() for s in (parsed.get("onerilen_adimlar") or []) if str(s).strip()),
            uncertainty_note=str(parsed.get("belirsizlik_notu") or "").strip(),
            offline_fallback=False,
        )
    except (LocalLLMOfflineError, LLMConnectionError, LLMSchemaError, Exception) as exc:
        return EventLogLlmSummary(
            ok=False,
            offline_fallback=True,
            error_message=str(exc),
        )


__all__ = [
    "BRUTE_FORCE_4625_THRESHOLD",
    "EVENT_LOG_COMMAND_TIMEOUT",
    "EventLogLlmSummary",
    "EventLogSummaryReport",
    "WindowsEventLogSummarizer",
    "WindowsEventRecord",
    "is_missing_channel_message",
    "is_no_events_found_message",
    "is_permission_denied_message",
    "parse_event_timestamp",
    "summarize_event_log_with_llm",
]
