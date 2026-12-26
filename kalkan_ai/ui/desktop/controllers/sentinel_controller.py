"""Active Sentinel Qt coordinator: opt-in Downloads folder watcher & periodic IMAP checker (PAKET 3G).

Security & Lifecycle Invariants:
- Opt-in by default (`downloads_enabled=False`, `imap_enabled=False`).
- Strictly read-only (`Tespit != Engelleme`): never deletes, moves, renames, or executes watched files.
- Never writes IMAP credentials/passwords to `SettingsRepository` or disk; silent skip if unconfigured.
- Pauses cleanly during Demo Mode and restores on exit; `shutdown()` stops all QTimers and watchers.
"""
from __future__ import annotations

import warnings
from collections import deque
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import QFileSystemWatcher, QObject, QTimer, Signal
from PySide6.QtWidgets import QSystemTrayIcon

from kalkan_ai.core.logging import get_logger
from kalkan_ai.database.repositories.ioc_repo import IocRepository
from kalkan_ai.database.repositories.settings_repo import SettingsRepository
from kalkan_ai.database.repositories.threat_intel_repo import ThreatIntelRepository
from kalkan_ai.endpoint.active_sentinel import (
    DEFAULT_NOTIFICATION_COOLDOWN_SECONDS,
    SENTINEL_SETTINGS_KEY,
    FileFingerprint,
    NotificationRateLimiter,
    SeenFingerprintCache,
    SentinelConfig,
    compute_file_fingerprint,
    format_sentinel_alert_text,
    is_ignored_temp_file,
    is_suspicious_file_report,
)
from kalkan_ai.engines.file_static_analyzer import FileStaticAnalysisReport, FileStaticAnalyzer
from kalkan_ai.engines.local_rule_engine import LocalRuleEngine
from kalkan_ai.ui.desktop.helpers import sanitize_ui_text

_logger = get_logger("kalkan_ai.ui.desktop.controllers.sentinel_controller")

DEFAULT_WATCH_DEBOUNCE_MS = 1500


def _qt_is_valid(obj: Any) -> bool:
    if obj is None:
        return False
    try:
        from shiboken6 import isValid

        return bool(isValid(obj))
    except Exception:
        return True


class ActiveSentinelController(QObject):
    """Coordinates opt-in background Downloads static scanning and periodic IMAP checking."""

    config_changed = Signal(object)  # SentinelConfig
    status_changed = Signal(str)  # "off" | "watching" | "paused_demo"
    file_analyzed = Signal(object)  # FileStaticAnalysisReport
    alert_raised = Signal(str, str)  # title, body
    imap_tick_skipped = Signal(str)  # reason

    def __init__(
        self,
        window: Any,
        *,
        debounce_ms: int = DEFAULT_WATCH_DEBOUNCE_MS,
        cooldown_seconds: float = DEFAULT_NOTIFICATION_COOLDOWN_SECONDS,
        clock: Callable[[], float] | None = None,
        analyzer_factory: Callable[..., FileStaticAnalyzer] | None = None,
        parent: QObject | None = None,
    ):
        super().__init__(parent)
        self._window = window
        self._settings_repo: SettingsRepository | None = getattr(window, "settings_repo", None)
        self._ioc_repo: IocRepository | None = getattr(window, "ioc_repo", None)
        self._threat_intel_repo: ThreatIntelRepository | None = getattr(window, "threat_intel_repo", None)
        self._rule_engine: LocalRuleEngine = LocalRuleEngine()
        self._analyzer_factory = analyzer_factory

        self._debounce_ms = max(25, int(debounce_ms))
        self._seen_cache = SeenFingerprintCache()
        self._rate_limiter = NotificationRateLimiter(cooldown_seconds=cooldown_seconds, clock=clock)
        self._pending_files: deque[tuple[Path, FileFingerprint]] = deque()
        self._watched_dir: str = ""
        self._demo_paused: bool = False
        self._shutting_down: bool = False
        self._file_generation: int = 0
        self._last_status_code: str = "off"
        self._last_imap_skip_reason: str = ""

        self._watcher = QFileSystemWatcher(self)
        self._watcher.directoryChanged.connect(self._on_directory_changed)

        self._debounce_timer = QTimer(self)
        self._debounce_timer.setSingleShot(True)
        self._debounce_timer.timeout.connect(self._process_pending_directory_scan)

        self._imap_timer = QTimer(self)
        self._imap_timer.timeout.connect(self.trigger_periodic_imap_check)

        # Load persisted non-sensitive preferences (defaults to opt-in OFF)
        self._config: SentinelConfig = self._load_persisted_config()
        self._apply_runtime_state(emit_status=False)

    @property
    def config(self) -> SentinelConfig:
        return self._config

    @property
    def status_code(self) -> str:
        return self._compute_status_code()

    @property
    def is_demo_paused(self) -> bool:
        return self._demo_paused

    @property
    def watched_directories(self) -> list[str]:
        return list(self._watcher.directories())

    @property
    def imap_timer_active(self) -> bool:
        return bool(self._imap_timer.isActive())

    @property
    def last_imap_skip_reason(self) -> str:
        return self._last_imap_skip_reason

    def _load_persisted_config(self) -> SentinelConfig:
        if self._settings_repo is None:
            return SentinelConfig()
        try:
            raw = self._settings_repo.get(SENTINEL_SETTINGS_KEY, None)
            return SentinelConfig.from_dict(raw)
        except Exception as exc:
            _logger.warning("Aktif Nöbetçi ayarları okunamadı, varsayılan kapalı başlatılıyor: %s", exc)
            return SentinelConfig()

    def _persist_config(self, cfg: SentinelConfig) -> None:
        if self._settings_repo is None or self._demo_paused:
            return
        try:
            self._settings_repo.set(SENTINEL_SETTINGS_KEY, cfg.to_dict())
        except Exception as exc:
            _logger.warning("Aktif Nöbetçi ayarları kaydedilemedi: %s", exc)

    def _lang(self) -> str:
        ctrl = getattr(self._window, "i18n_controller", None)
        return str(getattr(ctrl, "language", "tr") or "tr")

    def _compute_status_code(self) -> str:
        any_enabled = self._config.downloads_enabled or self._config.imap_enabled
        if self._shutting_down or not any_enabled:
            return "off"
        if self._demo_paused:
            return "paused_demo"
        return "watching"

    def rebind_services(
        self,
        *,
        ioc_repo: IocRepository | None,
        threat_intel_repo: ThreatIntelRepository | None,
    ) -> None:
        """Rebind read-only local threat intelligence repositories (e.g., Demo Mode enter/exit)."""
        self._ioc_repo = ioc_repo
        self._threat_intel_repo = threat_intel_repo

    def update_config(self, new_config: SentinelConfig, *, persist: bool = True) -> SentinelConfig:
        """Apply new non-sensitive Active Sentinel preferences and update watcher/timer state."""
        normalized = SentinelConfig.from_dict(new_config.to_dict())
        self._config = normalized
        if persist:
            self._persist_config(normalized)
        self._apply_runtime_state(emit_status=True)
        if _qt_is_valid(self):
            self.config_changed.emit(normalized)
        return normalized

    def set_demo_mode(self, active: bool) -> None:
        """Pause Active Sentinel automatically during Demo Mode and resume cleanly on exit."""
        want_pause = bool(active)
        if self._demo_paused == want_pause:
            return
        self._demo_paused = want_pause
        self._apply_runtime_state(emit_status=True)

    def _clear_watcher_paths(self) -> None:
        dirs = self._watcher.directories()
        if dirs:
            self._watcher.removePaths(dirs)
        files = self._watcher.files()
        if files:
            self._watcher.removePaths(files)
        self._watched_dir = ""

    def _apply_runtime_state(self, *, emit_status: bool = True) -> None:
        if self._shutting_down or self._demo_paused:
            self._debounce_timer.stop()
            self._imap_timer.stop()
            self._pending_files.clear()
            self._clear_watcher_paths()
        else:
            # 1. Downloads directory watcher
            if self._config.downloads_enabled:
                target_dir = self._config.resolved_downloads_dir()
                if target_dir.exists() and target_dir.is_dir():
                    resolved_str = str(target_dir.resolve())
                    if self._watched_dir != resolved_str or resolved_str not in self._watcher.directories():
                        self._clear_watcher_paths()
                        self._seen_cache.clear()
                        self._seen_cache.seed_directory(target_dir)
                        self._watcher.addPath(resolved_str)
                        self._watched_dir = resolved_str
                else:
                    self._clear_watcher_paths()
            else:
                self._debounce_timer.stop()
                self._pending_files.clear()
                self._clear_watcher_paths()

            # 2. Periodic IMAP timer
            if self._config.imap_enabled:
                interval_ms = int(self._config.imap_interval_minutes) * 60_000
                self._imap_timer.setInterval(interval_ms)
                if not self._imap_timer.isActive():
                    self._imap_timer.start()
            else:
                self._imap_timer.stop()

        code = self._compute_status_code()
        changed = code != self._last_status_code
        self._last_status_code = code
        if emit_status and changed and _qt_is_valid(self):
            self.status_changed.emit(code)

    def _on_directory_changed(self, _path: str) -> None:
        if self._shutting_down or self._demo_paused or not self._config.downloads_enabled:
            return
        self._debounce_timer.start(self._debounce_ms)

    def scan_directory_changes_now(self) -> int:
        """Scan watched directory for newly added/changed unseen files and enqueue them for async analysis."""
        if self._shutting_down or self._demo_paused or not self._config.downloads_enabled:
            return 0
        if not self._watched_dir:
            return 0
        root = Path(self._watched_dir)
        if not root.exists() or not root.is_dir():
            return 0

        queued = 0
        try:
            entries = sorted(root.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            return 0

        for entry in entries:
            if is_ignored_temp_file(entry):
                continue
            fp, status = compute_file_fingerprint(entry)
            if status != "ok" or fp is None:
                continue
            if self._seen_cache.contains(fp):
                continue
            # Mark seen immediately so rapid duplicate FS events don't re-queue the same file version
            self._seen_cache.add(fp)
            self._pending_files.append((entry, fp))
            queued += 1

        if self._pending_files:
            self._drain_next_file()
        return queued

    def _process_pending_directory_scan(self) -> None:
        self.scan_directory_changes_now()

    def _drain_next_file(self) -> bool:
        if self._shutting_down or self._demo_paused or not self._pending_files:
            return False
        busy_reg = getattr(self._window, "busy_registry", None)
        if busy_reg is not None and busy_reg.is_busy("sentinel_file"):
            return False

        file_path, _fp = self._pending_files.popleft()
        self._file_generation += 1
        req_gen = self._file_generation
        if busy_reg is not None:
            busy_reg.set_busy("sentinel_file", True, "")

        ioc_repo = self._ioc_repo
        threat_intel_repo = self._threat_intel_repo
        rule_engine = self._rule_engine
        factory = self._analyzer_factory

        def worker_task() -> FileStaticAnalysisReport:
            if factory is not None:
                analyzer = factory(
                    rule_engine=rule_engine,
                    ioc_repo=ioc_repo,
                    threat_intel_repo=threat_intel_repo,
                )
            else:
                analyzer = FileStaticAnalyzer(
                    rule_engine=rule_engine,
                    ioc_repo=ioc_repo,
                    threat_intel_repo=threat_intel_repo,
                )
            return analyzer.analyze(str(file_path))

        def done(report: FileStaticAnalysisReport) -> None:
            if not _qt_is_valid(self) or self._shutting_down:
                if busy_reg is not None:
                    busy_reg.set_busy("sentinel_file", False)
                return
            if busy_reg is not None:
                busy_reg.set_busy("sentinel_file", False)
            if req_gen != self._file_generation or self._demo_paused:
                return
            self.file_analyzed.emit(report)
            if is_suspicious_file_report(report):
                self._dispatch_alert(report)
            if self._pending_files:
                self._drain_next_file()

        def failed(err: str) -> None:
            if busy_reg is not None:
                busy_reg.set_busy("sentinel_file", False)
            if not _qt_is_valid(self) or self._shutting_down:
                return
            _logger.warning("Aktif Nöbetçi statik dosya taraması başarısız: %s", err)
            if self._pending_files and not self._demo_paused:
                self._drain_next_file()

        runner = getattr(self._window, "async_runner", None)
        if runner is None or runner.run(worker_task, done, failed) is None:
            if busy_reg is not None:
                busy_reg.set_busy("sentinel_file", False)
            return False
        return True

    def _dispatch_alert(self, report: FileStaticAnalysisReport) -> bool:
        """Rate-limit and emit a sanitized single-line notification for a suspicious file."""
        allowed, suppressed = self._rate_limiter.allow_now()
        if not allowed:
            return False

        raw_title, raw_body = format_sentinel_alert_text(
            report,
            lang=self._lang(),
            suppressed_extra=suppressed,
        )
        safe_title = sanitize_ui_text(raw_title, max_len=80)
        safe_body = sanitize_ui_text(raw_body, max_len=180)

        if _qt_is_valid(self):
            self.alert_raised.emit(safe_title, safe_body)

        if self._config.tray_notifications:
            tray_mgr = getattr(self._window, "tray_manager", None)
            if tray_mgr is not None and hasattr(tray_mgr, "notify"):
                sev = str(getattr(report, "risk_level", "high") or "high").strip().lower()
                if sev not in {"high", "critical"}:
                    sev = "high"
                tray_mgr.notify(
                    safe_title,
                    safe_body,
                    severity=sev,
                    event_key=f"sentinel:{getattr(report, 'sha256', safe_title)}",
                )
            else:
                tray = getattr(self._window, "tray_icon", None)
                if tray is not None and tray.isVisible():
                    tray.showMessage(
                        safe_title,
                        safe_body,
                        QSystemTrayIcon.MessageIcon.Warning,
                        5000,
                    )
            if hasattr(self._window, "show_toast"):
                self._window.show_toast(f"{safe_title}: {safe_body}", level="warning")
        return True

    def _has_session_imap_credentials(self) -> bool:
        """Check whether IMAP session credentials are populated without triggering modal dialogs."""
        ep = getattr(self._window, "email_page", None)
        if ep is None:
            return False
        host = str(ep.imap_host.text() if hasattr(ep, "imap_host") else "").strip()
        user = str(ep.imap_user.text() if hasattr(ep, "imap_user") else "").strip()
        pwd = str(ep.imap_password.text() if hasattr(ep, "imap_password") else "")
        return bool(host and user and pwd)

    def trigger_periodic_imap_check(self) -> bool:
        """Trigger read-only IMAP scan if enabled, not in Demo Mode, not busy, and credentials exist."""
        if self._shutting_down or not self._config.imap_enabled:
            self._last_imap_skip_reason = "disabled"
            self.imap_tick_skipped.emit("disabled")
            return False
        if self._demo_paused:
            self._last_imap_skip_reason = "demo_mode"
            self.imap_tick_skipped.emit("demo_mode")
            return False
        busy_reg = getattr(self._window, "busy_registry", None)
        if busy_reg is not None and (busy_reg.is_busy("imap_scan") or busy_reg.is_busy("imap_test")):
            self._last_imap_skip_reason = "busy"
            self.imap_tick_skipped.emit("busy")
            return False
        if not self._has_session_imap_credentials():
            self._last_imap_skip_reason = "no_credentials"
            self.imap_tick_skipped.emit("no_credentials")
            return False

        self._last_imap_skip_reason = ""
        if hasattr(self._window, "scan_imap_inbox"):
            self._window.scan_imap_inbox()
            return True
        return False

    def shutdown(self) -> None:
        """Stop all QTimers, remove QFileSystemWatcher paths, invalidate inflight scans, and disconnect signals."""
        self._shutting_down = True
        self._file_generation += 1
        self._pending_files.clear()
        self._debounce_timer.stop()
        self._imap_timer.stop()
        self._clear_watcher_paths()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            for sig in (
                self.config_changed,
                self.status_changed,
                self.file_analyzed,
                self.alert_raised,
                self.imap_tick_skipped,
            ):
                try:
                    sig.disconnect()
                except (RuntimeError, TypeError):
                    pass


__all__ = ["ActiveSentinelController", "DEFAULT_WATCH_DEBOUNCE_MS"]
