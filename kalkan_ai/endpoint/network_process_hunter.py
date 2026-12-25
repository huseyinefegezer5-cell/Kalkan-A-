"""Strictly read-only Windows Live Network Connection & Process Hunter with local IOC cross-check (PAKET 3E).

Security & Architecture Invariants:
- 100% read-only (`Tespit != Engelleme`): NEVER kills processes, NEVER modifies firewall rules,
  NEVER quarantines files, and NEVER requests UAC elevation.
- Zero external network calls and zero `psutil` dependency; uses only fixed allowlisted read-only
  PowerShell commands (`active_tcp_connections`, `process_paths`) with `shell=False`.
- Never fabricates missing `ExecutablePath` values for elevated/system processes; flags them
  honestly via `path_restricted=True`.
- Cross-checks ONLY external public remote IPs against local SQLite (`IocRepository` + `ThreatIntelRepository`).
"""
from __future__ import annotations

import ipaddress
import json
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from kalkan_ai.core.schemas import IocType
from kalkan_ai.database.repositories.ioc_repo import IocRepository
from kalkan_ai.database.repositories.threat_intel_repo import ThreatIntelRepository
from kalkan_ai.endpoint.system_inventory import (
    CollectionStatus,
    CommandResult,
    DEFAULT_COMMAND_TIMEOUT,
    run_allowlisted_powershell,
)
from kalkan_ai.engines.url_analyzer import classify_ip_host
from kalkan_ai.rules.custom_rule_engine import CustomRuleEngine

_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_RFC5737_TEST_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
_IPV6_ULA_NETWORK = ipaddress.IPv6Network("fc00::/7")

_TCP_STATE_INT_MAP: dict[int, str] = {
    1: "Closed",
    2: "Listen",
    3: "SynSent",
    4: "SynReceived",
    5: "Established",
    6: "FinWait1",
    7: "FinWait2",
    8: "CloseWait",
    9: "Closing",
    10: "LastAck",
    11: "TimeWait",
    12: "DeleteTcb",
    100: "Bound",
}

_THREAT_RANK: dict[str, int] = {
    "NONE": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_tcp_state(raw: Any) -> str:
    """Normalize PowerShell TCP state string or integer enum (e.g. 5 -> 'Established', 2 -> 'Listen')."""
    if isinstance(raw, bool) or raw is None:
        return "Unknown"
    if isinstance(raw, int):
        return _TCP_STATE_INT_MAP.get(raw, str(raw))
    text = str(raw).strip()
    if not text:
        return "Unknown"
    if text.isdigit():
        return _TCP_STATE_INT_MAP.get(int(text), text)
    low = text.lower()
    if low == "established":
        return "Established"
    if low == "listen":
        return "Listen"
    return text


def strip_ipv6_zone(raw_ip: str) -> str:
    """Strip IPv6 zone index (`%12`, `%eth0`) and brackets safely before IP classification."""
    cleaned = str(raw_ip or "").strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1].strip()
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0].strip()
    return cleaned


def is_external_public_ip(raw_ip: str) -> tuple[bool, str]:
    """Return `(is_external_public, canonical_ip)` rejecting loopback, private, link-local, CGNAT, and mapped-local."""
    cleaned = strip_ipv6_zone(raw_ip)
    if not cleaned:
        return False, ""

    ip_cls = classify_ip_host(cleaned)
    if not ip_cls.is_valid_standard_ip or not ip_cls.canonical_ip:
        return False, cleaned

    try:
        ip_obj = ipaddress.ip_address(ip_cls.canonical_ip)
    except ValueError:
        return False, cleaned

    # Unwrap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1, ::ffff:192.168.1.5, ::ffff:100.64.0.1)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        mapped_ok, mapped_canonical = is_external_public_ip(str(ip_obj.ipv4_mapped))
        return mapped_ok, mapped_canonical

    if (
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    ):
        return False, str(ip_obj)

    if isinstance(ip_obj, ipaddress.IPv4Address):
        if any(ip_obj in net for net in _RFC1918_NETWORKS) or ip_obj in _CGNAT_NETWORK:
            return False, str(ip_obj)
        # Allow RFC 5737 TEST-NET addresses (e.g. Demo Mode / unit-test IOCs) for read-only local SQLite lookups.
        if any(ip_obj in net for net in _RFC5737_TEST_NETWORKS):
            return True, str(ip_obj)
        if ip_obj.is_private or ip_cls.scope != "public" or not ip_obj.is_global:
            return False, str(ip_obj)
    else:
        if ip_obj in _IPV6_ULA_NETWORK or ip_obj.is_private or ip_cls.scope != "public" or not ip_obj.is_global:
            return False, str(ip_obj)

    return True, str(ip_obj)


def parse_ps_json_items(raw_stdout: str) -> tuple[list[dict[str, Any]], bool]:
    """Normalize PowerShell ConvertTo-Json output: ''/'null' -> [], dict -> [dict], list -> list."""
    text = str(raw_stdout or "").strip()
    if not text or text.lower() == "null":
        return [], True
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError, ValueError):
        return [], False
    if parsed is None:
        return [], True
    if isinstance(parsed, dict):
        return [parsed], True
    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)], True
    return [], False


def _safe_port_or_pid(raw: Any, default: int = 0) -> int:
    if isinstance(raw, bool) or raw is None:
        return default
    try:
        val = int(raw)
        return max(0, val)
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class NetworkConnectionRow:
    """Single read-only live TCP connection joined with process metadata and local IOC intel."""

    pid: int
    process_name: str
    executable_path: str
    path_restricted: bool
    parent_pid: int | None
    state: str
    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    is_external_public: bool
    matched_ioc_count: int = 0
    threat_level: str = "NONE"
    match_sources: tuple[str, ...] = ()
    match_summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "process_name": self.process_name,
            "executable_path": self.executable_path,
            "path_restricted": self.path_restricted,
            "parent_pid": self.parent_pid,
            "state": self.state,
            "local_address": self.local_address,
            "local_port": self.local_port,
            "remote_address": self.remote_address,
            "remote_port": self.remote_port,
            "is_external_public": self.is_external_public,
            "matched_ioc_count": self.matched_ioc_count,
            "threat_level": self.threat_level,
            "match_sources": list(self.match_sources),
            "match_summary": self.match_summary,
        }


@dataclass(frozen=True)
class NetworkHuntReport:
    """Complete read-only snapshot of live TCP connections, owning processes, and local IOC matches."""

    connections_status: CollectionStatus
    processes_status: CollectionStatus
    total_connections: int
    external_connections: int
    matched_connections: int
    rows: tuple[NetworkConnectionRow, ...]
    collected_at: str
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "connections_status": self.connections_status.value,
            "processes_status": self.processes_status.value,
            "total_connections": self.total_connections,
            "external_connections": self.external_connections,
            "matched_connections": self.matched_connections,
            "rows": [r.to_dict() for r in self.rows],
            "collected_at": self.collected_at,
            "warnings": list(self.warnings),
        }


class NetworkProcessHunter:
    """Collects active Windows TCP connections + processes read-only and cross-checks public IPs against local SQLite."""

    def __init__(
        self,
        *,
        ioc_repo: IocRepository | None = None,
        threat_intel_repo: ThreatIntelRepository | None = None,
        platform_name: str | None = None,
        ps_runner: Callable[[str], CommandResult] | None = None,
        command_timeout: float = DEFAULT_COMMAND_TIMEOUT,
        rule_engine: CustomRuleEngine | None = None,
    ):
        self.ioc_repo = ioc_repo
        self.threat_intel_repo = threat_intel_repo
        self.platform_name = platform_name if platform_name is not None else sys.platform
        self._ps_runner = ps_runner
        self.command_timeout = command_timeout
        self._rule_engine = rule_engine

    def _run_ps(self, command_id: str) -> CommandResult:
        if self._ps_runner is not None:
            return self._ps_runner(command_id)
        return run_allowlisted_powershell(
            command_id,
            timeout=self.command_timeout,
            platform_name=self.platform_name,
        )

    def _cross_check_external_ips(self, public_ips: list[str]) -> dict[str, dict[str, Any]]:
        """Read-only lookup of unique external public IPs in local SQLite indicators, feeds, and cache."""
        if not public_ips or self.ioc_repo is None:
            return {}

        unique_ips = list(dict.fromkeys(public_ips))
        matched_records = self.ioc_repo.lookup_indicators([(IocType.IP, ip) for ip in unique_ips])
        intel_map: dict[str, dict[str, Any]] = {}

        for rec in matched_records:
            ind_id = int(rec.id or 0)
            feed_entries = (
                self.threat_intel_repo.list_feed_entries_for_indicator(ind_id, limit=20)
                if (self.threat_intel_repo is not None and ind_id > 0)
                else []
            )
            enrichments = (
                self.threat_intel_repo.list_enrichments_for_indicator(ind_id, limit=10)
                if (self.threat_intel_repo is not None and ind_id > 0)
                else []
            )

            sources: list[str] = ["local_db"]
            summary_parts: list[str] = [f"DB({int(rec.seen_count)}x · {rec.max_risk_level.value})"]
            threat = rec.max_risk_level.value if rec.max_risk_level.value in _THREAT_RANK else "LOW"
            if threat == "NONE":
                threat = "LOW"

            if feed_entries:
                sources.append("offline_feed")
                feed_verdicts = list(dict.fromkeys(str(e.get("verdict") or "UNKNOWN") for e in feed_entries))
                summary_parts.append(f"Feed({len(feed_entries)}): {'/'.join(feed_verdicts)}")
                if "MALICIOUS" in feed_verdicts:
                    threat = "CRITICAL"
                elif "SUSPICIOUS" in feed_verdicts and _THREAT_RANK.get(threat, 0) < _THREAT_RANK["HIGH"]:
                    threat = "HIGH"

            if enrichments:
                sources.append("external_cache")
                enr_verdicts = list(dict.fromkeys(str(e.get("verdict") or "UNKNOWN") for e in enrichments))
                summary_parts.append(f"Cache({len(enrichments)}): {'/'.join(enr_verdicts)}")
                if "MALICIOUS" in enr_verdicts:
                    threat = "CRITICAL"
                elif "SUSPICIOUS" in enr_verdicts and _THREAT_RANK.get(threat, 0) < _THREAT_RANK["HIGH"]:
                    threat = "HIGH"

            match_count = 1 + len(feed_entries) + len(enrichments)
            intel_map[rec.value_norm] = {
                "matched_ioc_count": match_count,
                "threat_level": threat,
                "match_sources": tuple(sources),
                "match_summary": " · ".join(summary_parts),
            }
        return intel_map

    def hunt(self) -> NetworkHuntReport:
        """Collect active TCP connections and owning processes read-only and correlate external public IPs."""
        collected_at = _now_iso()
        if self.platform_name != "win32":
            return NetworkHuntReport(
                connections_status=CollectionStatus.NOT_SUPPORTED,
                processes_status=CollectionStatus.NOT_SUPPORTED,
                total_connections=0,
                external_connections=0,
                matched_connections=0,
                rows=(),
                collected_at=collected_at,
                warnings=("Canlı bağlantı ve süreç avcısı yalnızca Windows ortamında desteklenir.",),
            )

        warnings: list[str] = []

        # 1. Collect active TCP connections
        conn_res = self._run_ps("active_tcp_connections")
        conn_status = conn_res.status
        raw_conns: list[dict[str, Any]] = []
        if conn_status == CollectionStatus.COLLECTED:
            raw_conns, ok = parse_ps_json_items(conn_res.stdout)
            if not ok:
                conn_status = CollectionStatus.ERROR
                warnings.append("Aktif TCP bağlantı çıktısı ayrıştırılamadı (geçersiz JSON).")
        elif conn_status == CollectionStatus.UNAVAILABLE and not conn_res.stderr:
            # Empty result set (0 Established/Listen connections) is a clean empty collection.
            conn_status = CollectionStatus.COLLECTED
            raw_conns = []
        elif conn_res.message_tr:
            warnings.append(conn_res.message_tr)

        # 2. Collect process table (ProcessId -> Name, ExecutablePath, ParentProcessId)
        proc_res = self._run_ps("process_paths")
        proc_status = proc_res.status
        raw_procs: list[dict[str, Any]] = []
        if proc_status == CollectionStatus.COLLECTED:
            raw_procs, ok = parse_ps_json_items(proc_res.stdout)
            if not ok:
                proc_status = CollectionStatus.ERROR
                warnings.append("Süreç listesi çıktısı ayrıştırılamadı (geçersiz JSON).")
        elif proc_res.message_tr:
            warnings.append(proc_res.message_tr)

        proc_by_pid: dict[int, dict[str, Any]] = {}
        for p in raw_procs:
            pid_val = _safe_port_or_pid(p.get("ProcessId"), -1)
            if pid_val >= 0:
                proc_by_pid[pid_val] = p

        # 3. Pre-scan unique external public remote IPs for a single batched local SQLite lookup
        prelim: list[tuple[dict[str, Any], bool, str]] = []
        public_ips: list[str] = []
        for c in raw_conns:
            remote_raw = str(c.get("RemoteAddress") or "").strip()
            is_ext, canonical_remote = is_external_public_ip(remote_raw)
            prelim.append((c, is_ext, canonical_remote or strip_ipv6_zone(remote_raw)))
            if is_ext and canonical_remote:
                public_ips.append(canonical_remote)

        intel_map = self._cross_check_external_ips(public_ips)

        # 4. Join connections with process metadata and local IOC cross-check results
        rows: list[NetworkConnectionRow] = []
        external_count = 0
        matched_count = 0

        for c, is_ext, remote_clean in prelim:
            pid = _safe_port_or_pid(c.get("OwningProcess"), 0)
            proc = proc_by_pid.get(pid)
            if proc is not None:
                proc_name = str(proc.get("Name") or "").strip() or (f"PID {pid}" if pid else "System")
                exec_path = str(proc.get("ExecutablePath") or "").strip()
                path_restricted = not bool(exec_path)
                raw_ppid = proc.get("ParentProcessId")
                parent_pid = _safe_port_or_pid(raw_ppid, 0) if raw_ppid is not None else None
            else:
                proc_name = "System" if pid in {0, 4} else f"PID {pid}"
                exec_path = ""
                path_restricted = True
                parent_pid = None

            state = normalize_tcp_state(c.get("State"))
            local_addr = strip_ipv6_zone(str(c.get("LocalAddress") or "").strip()) or "—"
            local_port = _safe_port_or_pid(c.get("LocalPort"), 0)
            remote_port = _safe_port_or_pid(c.get("RemotePort"), 0)

            if is_ext:
                external_count += 1

            intel = intel_map.get(remote_clean) if is_ext else None
            if intel is not None:
                m_count = int(intel["matched_ioc_count"])
                t_level = str(intel["threat_level"])
                m_sources = list(intel["match_sources"])
                m_summary = str(intel["match_summary"])
            else:
                m_count = 0
                t_level = "NONE"
                m_sources = []
                m_summary = ""

            # PAKET 4B: Evaluate Sigma-Lite `process` rules read-only (upward-only boost)
            if self._rule_engine is not None and (proc_name or exec_path):
                proc_hits = self._rule_engine.evaluate(f"{proc_name} {exec_path}", target="process")
                if proc_hits:
                    m_count += len(proc_hits)
                    if "sigma_lite" not in m_sources:
                        m_sources.append("sigma_lite")
                    for h in proc_hits:
                        if _THREAT_RANK.get(h.severity, 0) > _THREAT_RANK.get(t_level, 0):
                            t_level = h.severity
                    rule_note = ", ".join(h.rule_id for h in proc_hits[:2])
                    m_summary = f"{m_summary} · Sigma-Lite({rule_note})" if m_summary else f"Sigma-Lite({rule_note})"

            if m_count > 0:
                matched_count += 1

            rows.append(
                NetworkConnectionRow(
                    pid=pid,
                    process_name=proc_name,
                    executable_path=exec_path,
                    path_restricted=path_restricted,
                    parent_pid=parent_pid,
                    state=state,
                    local_address=local_addr,
                    local_port=local_port,
                    remote_address=remote_clean or "—",
                    remote_port=remote_port,
                    is_external_public=is_ext,
                    matched_ioc_count=m_count,
                    threat_level=t_level,
                    match_sources=tuple(m_sources),
                    match_summary=m_summary,
                )
            )

        # Sort matched IOC connections to the very top, followed by external public connections
        rows.sort(
            key=lambda r: (
                0 if r.matched_ioc_count > 0 else 1,
                -_THREAT_RANK.get(r.threat_level, 0),
                -r.matched_ioc_count,
                0 if r.is_external_public else 1,
                0 if r.state == "Established" else 1,
                r.pid,
                r.remote_port,
            )
        )

        return NetworkHuntReport(
            connections_status=conn_status,
            processes_status=proc_status,
            total_connections=len(rows),
            external_connections=external_count,
            matched_connections=matched_count,
            rows=tuple(rows),
            collected_at=collected_at,
            warnings=tuple(warnings),
        )


__all__ = [
    "NetworkConnectionRow",
    "NetworkHuntReport",
    "NetworkProcessHunter",
    "is_external_public_ip",
    "normalize_tcp_state",
    "parse_ps_json_items",
    "strip_ipv6_zone",
]
