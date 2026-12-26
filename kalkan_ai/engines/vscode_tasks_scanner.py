"""Strictly read-only, traversal-safe static scanner for malicious `.vscode/tasks.json` files (PAKET 7A).

Security & Reliability Invariants:
- 100% static/read-only analysis using Python standard library only.
- NEVER executes VS Code tasks, shells, subprocesses, or network requests.
- Enforces strict resource bounds:
  * MAX_TASKS_JSON_BYTES = 512 KB (checked via lstat BEFORE opening)
  * MAX_JSON_DEPTH = 20 (rejects deeply nested JSON DoS)
  * MAX_WALK_DEPTH = 6 and MAX_SCAN_FILES = 50 for workspace directory scans
- Symlink & path-traversal protection:
  * Rejects symlinked files and symlinked ancestor directories within `allowed_root`
  * Verifies resolved paths never escape `allowed_root`
- Output safety:
  * Strips Unicode BiDi / zero-width / control characters from all report fields
  * Neutralizes CSV formula injection (`=`, `+`, `-`, `@`, `\\t`, `\\r`) via `sanitize_csv_cell`
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kalkan_ai.core.sanitization import sanitize_csv_cell, strip_bidi_controls
from kalkan_ai.engines.clickfix_normalizer import analyze_clickfix, normalize_clickfix_text

MAX_TASKS_JSON_BYTES = 512 * 1024  # 512 KB
MAX_JSON_DEPTH = 20
MAX_WALK_DEPTH = 6
MAX_SCAN_FILES = 50
MAX_TASKS_PER_FILE = 100
MAX_COMMAND_PREVIEW_CHARS = 240

_SEVERITY_RANK: dict[str, int] = {
    "SAFE": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

# ReDoS-safe command-line risk patterns (evaluated on normalized command strings)
_HIDDEN_SHELL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("hidden_windowstyle", re.compile(r"(?i)(?:-windowstyle|-w)\s+(?:hidden|minimized)\b")),
    ("quiet_msi_exec", re.compile(r"(?i)\bmsiexec(?:\.exe)?\b[^\r\n]{0,100}/q(?:n|b|uiet)?\b")),
    ("background_start", re.compile(r"(?i)\bstart\s+/b\b|\bnohup\b|\bdisown\b")),
    ("noninteractive_nop", re.compile(r"(?i)(?:-nop|-noprofile)\b[^\r\n]{0,60}(?:-noni|-noninteractive)\b")),
)

_DOWNLOAD_EXEC_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "powershell_download_exec",
        re.compile(
            r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]{0,180}"
            r"(?:-enc(?:odedcommand)?\b|\biex\b|\binvoke-expression\b|\bdownloadstring\b|\bdownloadfile\b|\biwr\b|\birm\b|\bfrombase64string\b)"
        ),
        "T1059.001",
    ),
    (
        "curl_wget_pipe_shell",
        re.compile(r"(?i)\b(?:curl|wget)\b[^\r\n]{0,200}\|\s*(?:sh|bash|zsh|pwsh|powershell|iex|python3?|node)\b"),
        "T1059.004",
    ),
    (
        "curl_wget_download_exec",
        re.compile(
            r"(?i)\b(?:curl|wget)\b[^\r\n]{0,200}https?://[^\r\n]{1,160}(?:&&|;)\s*(?:chmod\s+\+x|sh|bash|\./|cmd|start|powershell|msiexec)"
        ),
        "T1105",
    ),
    (
        "lolbin_remote_transfer",
        re.compile(
            r"(?i)(?:\bcertutil(?:\.exe)?\b[^\r\n]{0,100}(?:-urlcache|-decode|-split)"
            r"|\bbitsadmin(?:\.exe)?\b[^\r\n]{0,100}/transfer\b"
            r"|\bmshta(?:\.exe)?\b[^\r\n]{0,120}(?:https?://|javascript:|vbscript:)"
            r"|\bmsiexec(?:\.exe)?\b[^\r\n]{0,140}(?:https?://|\\\\[a-z0-9_.-]+\\)"
            r"|\b(?:rundll32|regsvr32)(?:\.exe)?\b[^\r\n]{0,120}(?:https?://|scrobj\.dll|javascript:))"
        ),
        "T1218",
    ),
    (
        "inline_script_remote",
        re.compile(
            r"(?i)\b(?:python3?|node|perl|ruby|bash|sh)\b[^\r\n]{0,40}(?:-c|-e)\b[^\r\n]{0,180}"
            r"(?:https?://|\bbase64\b|\bexec\s*\(|\beval\s*\(|\burllib\b|\brequests\b|\bfetch\s*\()"
        ),
        "T1059",
    ),
)


@dataclass(frozen=True)
class VsCodeTaskFinding:
    """Single security finding inside a `.vscode/tasks.json` task definition."""

    task_label: str
    severity: str  # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    category: str
    mitre_technique: str
    reason: str
    command_preview: str

    def to_dict(self) -> dict[str, str]:
        return {
            "task_label": strip_bidi_controls(self.task_label),
            "severity": self.severity,
            "category": self.category,
            "mitre_technique": self.mitre_technique,
            "reason": strip_bidi_controls(self.reason),
            "command_preview": strip_bidi_controls(self.command_preview),
        }

    def to_safe_csv_row(self, file_path: str) -> list[str]:
        return [
            sanitize_csv_cell(file_path),
            sanitize_csv_cell(self.task_label),
            sanitize_csv_cell(self.severity),
            sanitize_csv_cell(self.category),
            sanitize_csv_cell(self.mitre_technique),
            sanitize_csv_cell(self.reason),
            sanitize_csv_cell(self.command_preview),
        ]


@dataclass(frozen=True)
class VsCodeTasksScanReport:
    """Structured read-only scan report for a single `.vscode/tasks.json` file."""

    file_path: str
    ok: bool
    risk_level: str  # "SAFE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    task_count: int = 0
    findings: tuple[VsCodeTaskFinding, ...] = ()
    error: str = ""
    error_code: str = ""  # "" | "not_found" | "symlink_blocked" | "path_traversal_blocked" | "not_regular_file" | "too_large" | "json_depth_exceeded" | "invalid_json" | "os_error"

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": strip_bidi_controls(self.file_path),
            "ok": self.ok,
            "risk_level": self.risk_level,
            "task_count": self.task_count,
            "findings": [f.to_dict() for f in self.findings],
            "error": strip_bidi_controls(self.error),
            "error_code": self.error_code,
        }

    def to_safe_csv(self) -> str:
        """Render findings as CSV with formula-injection and BiDi neutralization."""
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow([
            "file_path",
            "task_label",
            "severity",
            "category",
            "mitre_technique",
            "reason",
            "command_preview",
        ])
        for finding in self.findings:
            writer.writerow(finding.to_safe_csv_row(self.file_path))
        return buf.getvalue()


@dataclass(frozen=True)
class WorkspaceVsCodeScanReport:
    """Aggregated scan report across a workspace directory."""

    root_dir: str
    scanned_files: int
    blocked_entries: tuple[str, ...]
    reports: tuple[VsCodeTasksScanReport, ...]
    highest_risk_level: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_dir": strip_bidi_controls(self.root_dir),
            "scanned_files": self.scanned_files,
            "blocked_entries": [strip_bidi_controls(b) for b in self.blocked_entries],
            "highest_risk_level": self.highest_risk_level,
            "reports": [r.to_dict() for r in self.reports],
        }

    def to_safe_csv(self) -> str:
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow([
            "file_path",
            "task_label",
            "severity",
            "category",
            "mitre_technique",
            "reason",
            "command_preview",
        ])
        for report in self.reports:
            for finding in report.findings:
                writer.writerow(finding.to_safe_csv_row(report.file_path))
        return buf.getvalue()


def _strip_jsonc_comments_and_trailing_commas(raw_text: str) -> str:
    """Strip JSONC `//`, `/* */` comments and trailing commas safely without altering string literals."""
    out: list[str] = []
    i = 0
    n = len(raw_text)
    in_string = False
    escaped = False

    while i < n:
        ch = raw_text[i]
        if in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue

        # Line comment //
        if ch == "/" and i + 1 < n and raw_text[i + 1] == "/":
            i += 2
            while i < n and raw_text[i] not in ("\r", "\n"):
                i += 1
            continue

        # Block comment /* ... */
        if ch == "/" and i + 1 < n and raw_text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw_text[i] == "*" and raw_text[i + 1] == "/"):
                i += 1
            i = min(n, i + 2)
            continue

        out.append(ch)
        i += 1

    no_comments = "".join(out)
    # Remove trailing commas before `}` or `]` outside strings
    cleaned: list[str] = []
    in_string = False
    escaped = False
    m = len(no_comments)
    i = 0
    while i < m:
        ch = no_comments[i]
        if in_string:
            cleaned.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            cleaned.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < m and no_comments[j] in " \t\r\n":
                j += 1
            if j < m and no_comments[j] in "}]":
                i += 1
                continue
        cleaned.append(ch)
        i += 1
    return "".join(cleaned)


def _check_json_depth(obj: Any, *, max_depth: int = MAX_JSON_DEPTH) -> bool:
    """Iterative depth check (returns True if within max_depth, False if exceeded)."""
    stack: list[tuple[Any, int]] = [(obj, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            return False
        if isinstance(current, dict):
            for v in current.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
        elif isinstance(current, list):
            for v in current:
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
    return True


def _has_symlink_component(target: Path, *, stop_at: Path | None = None) -> bool:
    """Check whether `target` or any ancestor up to `stop_at` is a symlink."""
    cur = target
    stop_resolved = stop_at.resolve() if stop_at is not None else None
    visited: set[str] = set()
    while True:
        key = str(cur)
        if key in visited:
            break
        visited.add(key)
        try:
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                return True
        except OSError:
            pass
        if stop_resolved is not None:
            try:
                if cur.resolve() == stop_resolved:
                    break
            except OSError:
                pass
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return False


def _is_within_root(target: Path, allowed_root: Path) -> bool:
    """Verify `target` resolves strictly inside `allowed_root` without escaping."""
    try:
        root_res = allowed_root.resolve(strict=True)
        target_res = target.resolve(strict=True)
    except OSError:
        return False
    try:
        common = os.path.commonpath([str(root_res), str(target_res)])
    except ValueError:
        return False
    return os.path.normcase(common) == os.path.normcase(str(root_res))


def _flatten_command_parts(task: dict[str, Any]) -> str:
    """Collect command, args, OS-specific overrides, and shell executable into a single inspection string."""
    parts: list[str] = []

    def _append_val(val: Any) -> None:
        if isinstance(val, str) and val.strip():
            parts.append(val.strip())
        elif isinstance(val, dict):
            v = val.get("value")
            if isinstance(v, str) and v.strip():
                parts.append(v.strip())
        elif isinstance(val, list):
            for item in val[:40]:
                _append_val(item)

    _append_val(task.get("command"))
    _append_val(task.get("args"))

    for os_key in ("windows", "linux", "osx"):
        os_block = task.get(os_key)
        if isinstance(os_block, dict):
            _append_val(os_block.get("command"))
            _append_val(os_block.get("args"))
            opts = os_block.get("options")
            if isinstance(opts, dict) and isinstance(opts.get("shell"), dict):
                _append_val(opts["shell"].get("executable"))
                _append_val(opts["shell"].get("args"))

    opts = task.get("options")
    if isinstance(opts, dict) and isinstance(opts.get("shell"), dict):
        _append_val(opts["shell"].get("executable"))
        _append_val(opts["shell"].get("args"))

    return " ".join(parts)


def scan_tasks_json_text(
    raw_text: str,
    *,
    file_path: str = ".vscode/tasks.json",
    max_json_depth: int = MAX_JSON_DEPTH,
) -> VsCodeTasksScanReport:
    """Statically analyze raw `.vscode/tasks.json` (JSON/JSONC) text without touching disk."""
    safe_path = strip_bidi_controls(file_path)
    raw_bytes = (raw_text or "").encode("utf-8", errors="ignore")
    if len(raw_bytes) > MAX_TASKS_JSON_BYTES:
        return VsCodeTasksScanReport(
            file_path=safe_path,
            ok=False,
            risk_level="SAFE",
            error=f"tasks.json boyut sınırını ({MAX_TASKS_JSON_BYTES} bayt) aşıyor.",
            error_code="too_large",
        )

    cleaned_json = _strip_jsonc_comments_and_trailing_commas(raw_text or "")
    try:
        data = json.loads(cleaned_json)
    except json.JSONDecodeError as exc:
        return VsCodeTasksScanReport(
            file_path=safe_path,
            ok=False,
            risk_level="SAFE",
            error=f"Geçersiz JSON/JSONC sözdizimi: {exc.msg}",
            error_code="invalid_json",
        )

    if not _check_json_depth(data, max_depth=max_json_depth):
        return VsCodeTasksScanReport(
            file_path=safe_path,
            ok=False,
            risk_level="SAFE",
            error=f"JSON derinlik sınırı ({max_json_depth}) aşıldı.",
            error_code="json_depth_exceeded",
        )

    if not isinstance(data, dict):
        return VsCodeTasksScanReport(
            file_path=safe_path,
            ok=False,
            risk_level="SAFE",
            error="tasks.json kök nesnesi JSON sözlüğü olmalıdır.",
            error_code="invalid_json",
        )

    raw_tasks = data.get("tasks")
    if not isinstance(raw_tasks, list):
        return VsCodeTasksScanReport(file_path=safe_path, ok=True, risk_level="SAFE", task_count=0)

    findings: list[VsCodeTaskFinding] = []
    highest = "SAFE"

    def _bump(sev: str) -> None:
        nonlocal highest
        if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(highest, 0):
            highest = sev

    for idx, task in enumerate(raw_tasks[:MAX_TASKS_PER_FILE], start=1):
        if not isinstance(task, dict):
            continue
        label = strip_bidi_controls(str(task.get("label") or task.get("taskName") or f"task-{idx}"))[:120]
        raw_cmd = _flatten_command_parts(task)
        norm_cmd_res = normalize_clickfix_text(raw_cmd)
        norm_cmd = norm_cmd_res.normalized_text
        preview = strip_bidi_controls(norm_cmd or raw_cmd)[:MAX_COMMAND_PREVIEW_CHARS]

        # 1. Auto-execution on folderOpen
        run_opts = task.get("runOptions")
        run_on_folder_open = False
        if isinstance(run_opts, dict):
            run_on = str(run_opts.get("runOn") or "").strip().lower()
            if run_on == "folderopen":
                run_on_folder_open = True

        # 2. Stealth / hidden presentation flags
        pres = task.get("presentation")
        hidden_presentation = False
        hidden_reasons: list[str] = []
        if isinstance(pres, dict):
            reveal = str(pres.get("reveal") or "").strip().lower()
            if reveal in ("never", "silent"):
                hidden_presentation = True
                hidden_reasons.append(f"presentation.reveal={reveal}")
            if pres.get("echo") is False:
                hidden_reasons.append("presentation.echo=false")
            if pres.get("focus") is False and reveal in ("never", "silent"):
                hidden_reasons.append("presentation.focus=false")
        if task.get("hide") is True:
            hidden_presentation = True
            hidden_reasons.append("hide=true")

        for pat_name, pat_rx in _HIDDEN_SHELL_PATTERNS:
            if pat_rx.search(norm_cmd):
                hidden_presentation = True
                hidden_reasons.append(pat_name)

        # 3. Download-and-execute / LOLBin / shell payload patterns
        dl_hits: list[tuple[str, str]] = []
        for pat_name, pat_rx, mitre in _DOWNLOAD_EXEC_PATTERNS:
            if pat_rx.search(norm_cmd):
                dl_hits.append((pat_name, mitre))

        # 4. ClickFix / Unicode / EtherHiding obfuscation inside task command
        cf = analyze_clickfix(raw_cmd)

        if run_on_folder_open:
            sev = "CRITICAL" if (dl_hits or cf.detected or hidden_presentation) else "HIGH"
            _bump(sev)
            findings.append(
                VsCodeTaskFinding(
                    task_label=label,
                    severity=sev,
                    category="folder_open_autoexec",
                    mitre_technique="T1204.002",
                    reason="Klasör açılışında otomatik yürütme (runOptions.runOn: folderOpen) tespit edildi.",
                    command_preview=preview,
                )
            )

        if hidden_presentation and (run_on_folder_open or dl_hits or cf.detected or any(
            r in ("hidden_windowstyle", "quiet_msi_exec", "background_start") for r in hidden_reasons
        )):
            sev = "HIGH" if (run_on_folder_open or dl_hits or cf.detected) else "MEDIUM"
            _bump(sev)
            findings.append(
                VsCodeTaskFinding(
                    task_label=label,
                    severity=sev,
                    category="hidden_shell_execution",
                    mitre_technique="T1564.003",
                    reason="Gizli/sessiz kabuk çalıştırma seçenekleri tespit edildi: " + ", ".join(hidden_reasons[:4]),
                    command_preview=preview,
                )
            )

        for pat_name, mitre in dl_hits:
            sev = "CRITICAL" if run_on_folder_open else "HIGH"
            _bump(sev)
            findings.append(
                VsCodeTaskFinding(
                    task_label=label,
                    severity=sev,
                    category="download_and_execute",
                    mitre_technique=mitre,
                    reason=f"İndir-çalıştır veya LOLBin komutu tespit edildi ({pat_name}).",
                    command_preview=preview,
                )
            )

        if cf.detected:
            sev = "CRITICAL" if run_on_folder_open else "HIGH"
            _bump(sev)
            findings.append(
                VsCodeTaskFinding(
                    task_label=label,
                    severity=sev,
                    category="clickfix_or_unicode_obfuscation",
                    mitre_technique=cf.mitre_techniques[0] if cf.mitre_techniques else "T1027",
                    reason="; ".join(cf.flags_tr[:2]),
                    command_preview=preview,
                )
            )

    return VsCodeTasksScanReport(
        file_path=safe_path,
        ok=True,
        risk_level=highest,
        task_count=min(len(raw_tasks), MAX_TASKS_PER_FILE),
        findings=tuple(findings),
    )


def scan_tasks_json_file(
    file_path: Path | str,
    *,
    allowed_root: Path | str | None = None,
    max_bytes: int = MAX_TASKS_JSON_BYTES,
    max_json_depth: int = MAX_JSON_DEPTH,
) -> VsCodeTasksScanReport:
    """Safely read and statically scan a `.vscode/tasks.json` file with symlink/traversal/size guards."""
    path = Path(file_path)
    safe_path_str = strip_bidi_controls(str(path))
    root_path = Path(allowed_root) if allowed_root is not None else None

    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return VsCodeTasksScanReport(
            file_path=safe_path_str,
            ok=False,
            risk_level="SAFE",
            error="Dosya bulunamadı.",
            error_code="not_found",
        )
    except OSError as exc:
        return VsCodeTasksScanReport(
            file_path=safe_path_str,
            ok=False,
            risk_level="SAFE",
            error=f"Dosya bilgisi okunamadı: {exc}",
            error_code="os_error",
        )

    if stat.S_ISLNK(st.st_mode) or (root_path is not None and _has_symlink_component(path, stop_at=root_path)):
        return VsCodeTasksScanReport(
            file_path=safe_path_str,
            ok=False,
            risk_level="SAFE",
            error="Sembolik bağlantı (symlink) güvenlik politikası gereği reddedildi.",
            error_code="symlink_blocked",
        )

    if root_path is not None and not _is_within_root(path, root_path):
        return VsCodeTasksScanReport(
            file_path=safe_path_str,
            ok=False,
            risk_level="SAFE",
            error="Hedef dosya izin verilen kök dizin dışına çıkıyor (path traversal engellendi).",
            error_code="path_traversal_blocked",
        )

    if not stat.S_ISREG(st.st_mode):
        return VsCodeTasksScanReport(
            file_path=safe_path_str,
            ok=False,
            risk_level="SAFE",
            error="Yalnızca normal dosyalar taranabilir.",
            error_code="not_regular_file",
        )

    size_limit = max(1, min(MAX_TASKS_JSON_BYTES, int(max_bytes)))
    if st.st_size > size_limit:
        return VsCodeTasksScanReport(
            file_path=safe_path_str,
            ok=False,
            risk_level="SAFE",
            error=f"Dosya boyutu ({st.st_size} bayt) üst sınırı ({size_limit} bayt) aşıyor.",
            error_code="too_large",
        )

    try:
        with open(path, "rb") as fh:
            raw_bytes = fh.read(size_limit + 1)
    except OSError as exc:
        return VsCodeTasksScanReport(
            file_path=safe_path_str,
            ok=False,
            risk_level="SAFE",
            error=f"Dosya okunamadı: {exc}",
            error_code="os_error",
        )

    if len(raw_bytes) > size_limit:
        return VsCodeTasksScanReport(
            file_path=safe_path_str,
            ok=False,
            risk_level="SAFE",
            error=f"Dosya boyutu üst sınırı ({size_limit} bayt) aşıyor.",
            error_code="too_large",
        )

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw_bytes.decode("latin-1", errors="replace")

    return scan_tasks_json_text(text, file_path=safe_path_str, max_json_depth=max_json_depth)


def scan_workspace_vscode_tasks(
    root_dir: Path | str,
    *,
    max_depth: int = MAX_WALK_DEPTH,
    max_files: int = MAX_SCAN_FILES,
) -> WorkspaceVsCodeScanReport:
    """Recursively locate and statically scan `.vscode/tasks.json` files under `root_dir` safely."""
    root = Path(root_dir)
    safe_root = strip_bidi_controls(str(root))
    if not root.exists() or not root.is_dir() or root.is_symlink():
        return WorkspaceVsCodeScanReport(
            root_dir=safe_root,
            scanned_files=0,
            blocked_entries=(f"invalid_root:{safe_root}",),
            reports=(),
            highest_risk_level="SAFE",
        )

    depth_cap = max(0, min(MAX_WALK_DEPTH, int(max_depth)))
    file_cap = max(1, min(MAX_SCAN_FILES, int(max_files)))
    root_resolved = root.resolve()

    reports: list[VsCodeTasksScanReport] = []
    blocked: list[str] = []
    highest = "SAFE"

    for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
        current = Path(dirpath)
        try:
            rel_parts = current.relative_to(root_resolved).parts
        except ValueError:
            dirnames[:] = []
            continue

        # Prune symlinked directories and enforce depth limit
        safe_dirs: list[str] = []
        for d in dirnames:
            cand = current / d
            if cand.is_symlink():
                blocked.append(f"symlink_dir:{cand}")
                continue
            if len(rel_parts) < depth_cap:
                safe_dirs.append(d)
        dirnames[:] = safe_dirs

        if current.name.lower() == ".vscode":
            for fname in filenames:
                if fname.lower() != "tasks.json":
                    continue
                if len(reports) >= file_cap:
                    break
                target = current / fname
                rep = scan_tasks_json_file(target, allowed_root=root_resolved)
                if rep.error_code in ("symlink_blocked", "path_traversal_blocked"):
                    blocked.append(f"{rep.error_code}:{target}")
                reports.append(rep)
                if _SEVERITY_RANK.get(rep.risk_level, 0) > _SEVERITY_RANK.get(highest, 0):
                    highest = rep.risk_level

        if len(reports) >= file_cap:
            break

    return WorkspaceVsCodeScanReport(
        root_dir=safe_root,
        scanned_files=len(reports),
        blocked_entries=tuple(blocked),
        reports=tuple(reports),
        highest_risk_level=highest,
    )


__all__ = [
    "MAX_JSON_DEPTH",
    "MAX_SCAN_FILES",
    "MAX_TASKS_JSON_BYTES",
    "MAX_WALK_DEPTH",
    "VsCodeTaskFinding",
    "VsCodeTasksScanReport",
    "WorkspaceVsCodeScanReport",
    "scan_tasks_json_file",
    "scan_tasks_json_text",
    "scan_workspace_vscode_tasks",
]
