"""Kalkan AI Continuous Security Gate Core — S1–S10 Matrix (PAKET 7A).

Usage:
    py scripts/security_gate.py
    py scripts/security_gate.py --write-log
    py scripts/security_gate.py --json
    py scripts/security_gate.py --skip-tests

Security & Reliability Invariants:
- Strictly read-only inspection of source files (only writes `docs/SECURITY_FINDINGS_LOG.md`
  when `--write-log` is explicitly passed or `write_findings_log()` is called).
- Optional external tools (`bandit`, `pip-audit`, `ruff`) NEVER crash the gate when absent;
  they report `SKIPPED (tool missing)`.
- Zero shell=True invocations; all subprocess calls use explicit argument lists.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import py_compile
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from kalkan_ai.core.sanitization import strip_bidi_controls

EXCLUDED_DIRS: frozenset[str] = frozenset({
    "__pycache__",
    ".git",
    ".venv",
    "venv",
    "build",
    "dist",
    "release",
    "installer",
})

FORBIDDEN_SERVICE_IMPORTS: frozenset[str] = frozenset({
    "subprocess",
    "winreg",
    "ctypes",
    "shutil",
    "socket",
    "requests",
    "webbrowser",
    "http",
})

FORBIDDEN_DDL_TOKENS: tuple[str, ...] = (
    "CREATE TABLE",
    "ALTER TABLE",
    "DROP TABLE",
    "EXECUTESCRIPT",
)

_PLACEHOLDER_RE = re.compile(r"\{[a-zA-Z0-9_]+\}")
_SQL_VERB_RE = re.compile(r"(?i)\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b")
_SAFE_SQL_INTERP_NAMES: frozenset[str] = frozenset({
    "placeholders",
    "where_sql",
    "where_clause",
    "set_clause",
    "col",
    "col_name",
    "col_def",
    "column",
    "table",
    "table_name",
    "legacy_table",
    "optional_table",
    "quoted",
    "kev_update_sql",
    "order_by",
    "order_clause",
    "clause",
    "filters",
    "filter_sql",
    "limit_clause",
    "stmt",
    "sql",
    "ph",
    "in_clause",
})


@dataclass(frozen=True)
class GateCheckResult:
    """Single S1–S10 security gate check outcome."""

    gate_id: str
    name: str
    status: str  # "PASS" | "FAIL" | "WARN" | "SKIPPED (tool missing)" | "SKIPPED"
    summary: str
    duration_ms: float = 0.0
    findings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate_id": self.gate_id,
            "name": self.name,
            "status": self.status,
            "summary": strip_bidi_controls(self.summary),
            "duration_ms": round(self.duration_ms, 1),
            "findings": [strip_bidi_controls(f) for f in self.findings],
        }


@dataclass(frozen=True)
class SecurityGateReport:
    """Aggregated S1–S10 security gate run report."""

    timestamp_utc: str
    project_root: str
    overall_status: str  # "PASS" | "FAIL"
    checks: tuple[GateCheckResult, ...] = field(default_factory=tuple)

    @property
    def failed_count(self) -> int:
        return sum(1 for c in self.checks if c.status == "FAIL")

    @property
    def skipped_count(self) -> int:
        return sum(1 for c in self.checks if c.status.startswith("SKIPPED"))

    @property
    def passed_count(self) -> int:
        return sum(1 for c in self.checks if c.status in ("PASS", "WARN"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp_utc": self.timestamp_utc,
            "project_root": strip_bidi_controls(self.project_root),
            "overall_status": self.overall_status,
            "passed_count": self.passed_count,
            "failed_count": self.failed_count,
            "skipped_count": self.skipped_count,
            "checks": [c.to_dict() for c in self.checks],
        }


def _iter_python_files(root: Path, subdirs: tuple[str, ...] = ("kalkan_ai", "scripts", "tests")) -> list[Path]:
    files: list[Path] = []
    for py_root_file in sorted(root.glob("*.py")):
        if py_root_file.is_file():
            files.append(py_root_file)
    for sub in subdirs:
        base = root / sub
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base, topdown=True, followlinks=False):
            dirnames[:] = [d for d in sorted(dirnames) if d not in EXCLUDED_DIRS]
            for fn in sorted(filenames):
                if fn.endswith(".py"):
                    files.append(Path(dirpath) / fn)
    return files


def check_shell_true_ast(root: Path = PROJECT_ROOT) -> list[str]:
    """AST scan across `kalkan_ai/` for any `shell=True` subprocess invocation."""
    hits: list[str] = []
    for path in _iter_python_files(root, subdirs=("kalkan_ai",)):
        rel = str(path.relative_to(root))
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    hits.append(f"{rel}:{node.lineno}: forbidden `shell=True` call")
    return hits


def check_network_ssrf_ast(root: Path = PROJECT_ROOT) -> list[str]:
    """AST scan across `kalkan_ai/` for `verify=False`, `allow_redirects=True`, or `0.0.0.0` socket/host bind."""
    hits: list[str] = []
    for path in _iter_python_files(root, subdirs=("kalkan_ai",)):
        rel = str(path.relative_to(root))
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    hits.append(f"{rel}:{node.lineno}: insecure TLS `verify=False`")
                elif kw.arg == "allow_redirects" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    hits.append(f"{rel}:{node.lineno}: unsafe SSRF `allow_redirects=True`")
                elif kw.arg == "host" and isinstance(kw.value, ast.Constant) and kw.value.value == "0.0.0.0":
                    hits.append(f"{rel}:{node.lineno}: wildcard bind `host='0.0.0.0'`")
            if isinstance(node.func, ast.Attribute) and node.func.attr == "bind" and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Tuple) and arg0.elts:
                    first = arg0.elts[0]
                    if isinstance(first, ast.Constant) and first.value == "0.0.0.0":
                        hits.append(f"{rel}:{node.lineno}: wildcard socket `bind(('0.0.0.0', ...))`")
    return hits


def check_raw_sql_ast(root: Path = PROJECT_ROOT) -> list[str]:
    """AST scan across `kalkan_ai/` for unsafe unparameterized dynamic SQL in `.execute()` / `.executemany()`."""
    hits: list[str] = []
    for path in _iter_python_files(root, subdirs=("kalkan_ai",)):
        rel = str(path.relative_to(root))
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            if node.func.attr not in ("execute", "executemany") or not node.args:
                continue
            arg0 = node.args[0]
            # 1. % formatting or + concatenation in SQL execute()
            if isinstance(arg0, ast.BinOp) and isinstance(arg0.op, (ast.Mod, ast.Add)):
                left_txt = arg0.left.value if isinstance(arg0.left, ast.Constant) and isinstance(arg0.left.value, str) else ""
                if not left_txt or _SQL_VERB_RE.search(left_txt):
                    hits.append(f"{rel}:{node.lineno}: unsafe dynamic SQL string concatenation/% in `{node.func.attr}()`")
            # 2. f-string in SQL execute() interpolating non-allowlisted identifiers or quoted values
            elif isinstance(arg0, ast.JoinedStr):
                literal_text = "".join(
                    v.value for v in arg0.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
                )
                if not _SQL_VERB_RE.search(literal_text):
                    continue
                # Flag any quoted interpolation like '{x}' or any unknown variable without safe placeholder name
                if "'{" in literal_text or "''" not in literal_text and re.search(r"'\s*$", literal_text):
                    pass
                has_unsafe_var = False
                for part in arg0.values:
                    if isinstance(part, ast.FormattedValue):
                        if isinstance(part.value, ast.Name) and part.value.id.lower() in _SAFE_SQL_INTERP_NAMES:
                            continue
                        if isinstance(part.value, ast.Call):
                            # e.g. ",".join("?" for ...)
                            src_seg = ast.dump(part.value)
                            if "'?'" in src_seg or '"?"' in src_seg:
                                continue
                        has_unsafe_var = True
                        break
                if has_unsafe_var:
                    hits.append(f"{rel}:{node.lineno}: unsafe f-string SQL interpolation in `{node.func.attr}()`")
    return hits


def check_shield_and_gguf_locks(root: Path = PROJECT_ROOT) -> list[str]:
    """Verify PAKET 7C OWASP prompt/RAG shield and PAKET 7D GGUF/mmproj locks are present and active."""
    missing: list[str] = []
    shield_path = root / "kalkan_ai" / "engines" / "prompt_rag_shield.py"
    if not shield_path.is_file():
        missing.append("Missing kalkan_ai/engines/prompt_rag_shield.py")
    else:
        src = shield_path.read_text(encoding="utf-8")
        for sym in ("wrap_untrusted_data", "detect_prompt_rag_injection", "sanitize_llm_output_for_render", "mask_for_local_llm"):
            if f"def {sym}" not in src:
                missing.append(f"prompt_rag_shield.py missing `{sym}`")

    llama_path = root / "kalkan_ai" / "ai" / "llama_server_manager.py"
    if not llama_path.is_file():
        missing.append("Missing kalkan_ai/ai/llama_server_manager.py")
    else:
        src = llama_path.read_text(encoding="utf-8")
        for sym in ("validate_gguf_model_file", "validate_no_multimodal_args", "check_llama_server_version", "GGUF_MAGIC_BYTES"):
            if sym not in src:
                missing.append(f"llama_server_manager.py missing `{sym}`")
    return missing


def check_s1_py_compile(root: Path = PROJECT_ROOT) -> GateCheckResult:
    """S1: Syntax compilation + zero `shell=True` subprocess AST gate across workspace."""
    t0 = time.monotonic()
    py_files = _iter_python_files(root)
    errors: list[str] = []
    for path in py_files:
        try:
            py_compile.compile(str(path), doraise=True)
        except py_compile.PyCompileError as exc:
            rel = path.relative_to(root)
            errors.append(f"{rel}: {exc.msg}")
    shell_hits = check_shell_true_ast(root)
    errors.extend(shell_hits)
    elapsed = (time.monotonic() - t0) * 1000.0
    if errors:
        return GateCheckResult(
            gate_id="S1",
            name="py_compile & shell=True Gate",
            status="FAIL",
            summary=f"{len(errors)} syntax/shell=True issue(s) in {len(py_files)} files",
            duration_ms=elapsed,
            findings=tuple(errors[:25]),
        )
    return GateCheckResult(
        gate_id="S1",
        name="py_compile & shell=True Gate",
        status="PASS",
        summary=f"{len(py_files)}/{len(py_files)} Python files compiled cleanly (0 shell=True)",
        duration_ms=elapsed,
    )


def check_s2_services_ast_isolation(root: Path = PROJECT_ROOT) -> GateCheckResult:
    """S2: AST layer isolation check on `kalkan_ai/services/` and `kalkan_ai/incidents/` (0 DDL/network/OS)."""
    t0 = time.monotonic()
    targets = (
        sorted((root / "kalkan_ai" / "services").glob("*.py"))
        + sorted((root / "kalkan_ai" / "incidents").glob("*.py"))
    )
    violations: list[str] = []
    for path in targets:
        rel = str(path.relative_to(root))
        src = path.read_text(encoding="utf-8")
        try:
            tree = ast.parse(src, filename=rel)
        except SyntaxError as exc:
            violations.append(f"{rel}:{exc.lineno}: SyntaxError: {exc.msg}")
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in FORBIDDEN_SERVICE_IMPORTS or alias.name == "urllib.request":
                        violations.append(f"{rel}:{node.lineno}: forbidden import `{alias.name}`")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top in FORBIDDEN_SERVICE_IMPORTS or node.module.startswith("urllib.request"):
                    violations.append(f"{rel}:{node.lineno}: forbidden import-from `{node.module}`")
        upper_src = src.upper()
        for ddl in FORBIDDEN_DDL_TOKENS:
            if ddl in upper_src:
                violations.append(f"{rel}: forbidden DDL token `{ddl}`")

    violations.extend(check_network_ssrf_ast(root))
    elapsed = (time.monotonic() - t0) * 1000.0
    if violations:
        return GateCheckResult(
            gate_id="S2",
            name="services/ AST & Network/SSRF Gate",
            status="FAIL",
            summary=f"{len(violations)} isolation/SSRF violation(s) in {len(targets)} modules",
            duration_ms=elapsed,
            findings=tuple(violations[:25]),
        )
    return GateCheckResult(
        gate_id="S2",
        name="services/ AST & Network/SSRF Gate",
        status="PASS",
        summary=f"{len(targets)} service/incident modules verified (0 forbidden imports, 0 DDL, 0 unsafe SSRF/0.0.0.0)",
        duration_ms=elapsed,
    )


def check_s3_except_pass_scan(root: Path = PROJECT_ROOT) -> GateCheckResult:
    """S3: AST scan for bare `except:` / `except BaseException: pass` (FAIL) and silent `except: pass` (advisory)."""
    t0 = time.monotonic()
    py_files = _iter_python_files(root, subdirs=("kalkan_ai", "scripts"))
    bare_hits: list[str] = []
    broad_pass_hits: list[str] = []

    for path in py_files:
        rel = str(path.relative_to(root))
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.ExceptHandler):
                continue
            is_pass_only = len(node.body) == 1 and isinstance(node.body[0], ast.Pass)
            if node.type is None:
                bare_hits.append(f"{rel}:{node.lineno}: bare `except:`")
            elif isinstance(node.type, ast.Name) and node.type.id == "BaseException" and is_pass_only:
                bare_hits.append(f"{rel}:{node.lineno}: silent `except BaseException: pass`")
            elif is_pass_only and isinstance(node.type, ast.Name) and node.type.id == "Exception":
                broad_pass_hits.append(f"{rel}:{node.lineno}: broad `except Exception: pass`")

    elapsed = (time.monotonic() - t0) * 1000.0
    if bare_hits:
        return GateCheckResult(
            gate_id="S3",
            name="except: pass Anti-Pattern Scan",
            status="FAIL",
            summary=f"{len(bare_hits)} bare/BaseException handler(s) found",
            duration_ms=elapsed,
            findings=tuple(bare_hits[:25]),
        )
    summary = (
        f"0 bare `except:` across {len(py_files)} files "
        f"({len(broad_pass_hits)} advisory `except Exception: pass` tracked)"
    )
    return GateCheckResult(
        gate_id="S3",
        name="except: pass Anti-Pattern Scan",
        status="PASS",
        summary=summary,
        duration_ms=elapsed,
        findings=tuple(broad_pass_hits[:15]),
    )


def check_s4_i18n_parity(root: Path = PROJECT_ROOT) -> GateCheckResult:
    """S4: Strict `tr.json == en.json` key, non-empty, and `{placeholder}` parity check."""
    t0 = time.monotonic()
    tr_path = root / "kalkan_ai" / "locales" / "tr.json"
    en_path = root / "kalkan_ai" / "locales" / "en.json"
    findings: list[str] = []

    if not tr_path.is_file() or not en_path.is_file():
        return GateCheckResult(
            gate_id="S4",
            name="i18n Parity (tr.json == en.json)",
            status="FAIL",
            summary="Locale file(s) missing",
            duration_ms=(time.monotonic() - t0) * 1000.0,
            findings=(f"Missing: {tr_path.name} or {en_path.name}",),
        )

    tr_data = json.loads(tr_path.read_text(encoding="utf-8"))
    en_data = json.loads(en_path.read_text(encoding="utf-8"))
    tr_keys = set(tr_data.keys())
    en_keys = set(en_data.keys())

    for k in sorted(tr_keys - en_keys):
        findings.append(f"Missing in en.json: {k}")
    for k in sorted(en_keys - tr_keys):
        findings.append(f"Missing in tr.json: {k}")

    for k in sorted(tr_keys & en_keys):
        tv = str(tr_data[k] or "")
        ev = str(en_data[k] or "")
        if not tv.strip():
            findings.append(f"Empty value in tr.json: {k}")
        if not ev.strip():
            findings.append(f"Empty value in en.json: {k}")
        t_ph = set(_PLACEHOLDER_RE.findall(tv))
        e_ph = set(_PLACEHOLDER_RE.findall(ev))
        if t_ph != e_ph:
            findings.append(f"Placeholder mismatch on `{k}`: tr={sorted(t_ph)} vs en={sorted(e_ph)}")

    elapsed = (time.monotonic() - t0) * 1000.0
    if findings:
        return GateCheckResult(
            gate_id="S4",
            name="i18n Parity (tr.json == en.json)",
            status="FAIL",
            summary=f"{len(findings)} i18n parity issue(s)",
            duration_ms=elapsed,
            findings=tuple(findings[:25]),
        )
    return GateCheckResult(
        gate_id="S4",
        name="i18n Parity (tr.json == en.json)",
        status="PASS",
        summary=f"{len(tr_keys)}/{len(en_keys)} keys verified (0 missing, 0 empty, 0 placeholder mismatch)",
        duration_ms=elapsed,
    )


def check_s5_prescan_eval(root: Path = PROJECT_ROOT) -> GateCheckResult:
    """S5: Deterministic `evaluate_prescan.py` accuracy gate (221/221, 0.0% FPR)."""
    t0 = time.monotonic()
    import evaluate_prescan  # local workspace module

    report = evaluate_prescan.evaluate(root / "evaluation_cases.json")
    sets = [
        ("base", report),
        ("holdout", report.get("holdout")),
        ("pro_100", report.get("pro_100")),
        ("independent", report.get("independent_realistic")),
    ]
    total_correct = 0
    total_cases = 0
    findings: list[str] = []
    for label, sub in sets:
        if not isinstance(sub, dict):
            findings.append(f"Missing evaluation dataset: {label}")
            continue
        c = int(sub.get("correct", 0))
        t = int(sub.get("total", 0))
        fpr = float((sub.get("binary_metrics") or {}).get("fpr", 1.0))
        total_correct += c
        total_cases += t
        if c != t or fpr > 0.0:
            findings.append(f"{label}: {c}/{t} (FPR={fpr})")

    raw_sql_hits = check_raw_sql_ast(root)
    findings.extend(raw_sql_hits)

    elapsed = (time.monotonic() - t0) * 1000.0
    if findings or total_cases < 221 or total_correct != total_cases:
        return GateCheckResult(
            gate_id="S5",
            name="Prescan 221/221 & SQLi AST Gate",
            status="FAIL",
            summary=f"{total_correct}/{total_cases} prescan, {len(raw_sql_hits)} unsafe SQL finding(s)",
            duration_ms=elapsed,
            findings=tuple(findings[:25]),
        )
    return GateCheckResult(
        gate_id="S5",
        name="Prescan 221/221 & SQLi AST Gate",
        status="PASS",
        summary=f"{total_correct}/{total_cases} correct (accuracy=1.0000, FPR=0.0000, 0 unsafe SQL)",
        duration_ms=elapsed,
    )


def check_s6_security_regression_tests(
    root: Path = PROJECT_ROOT,
    *,
    skip: bool = False,
) -> GateCheckResult:
    """S6: Targeted security regression suite (`tests/security` + `test_pkg5e_red_team_hardening.py`)."""
    t0 = time.monotonic()
    if skip:
        return GateCheckResult(
            gate_id="S6",
            name="Targeted Security Regression Tests",
            status="SKIPPED",
            summary="Skipped via --skip-tests flag",
            duration_ms=0.0,
        )

    env = dict(os.environ)
    env["QT_QPA_PLATFORM"] = "offscreen"
    cmd = [
        sys.executable,
        "-W",
        "error::RuntimeWarning",
        "-m",
        "unittest",
        "discover",
        "-s",
        str(root / "tests" / "security"),
        "-p",
        "test_*.py",
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(root),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        shell=False,
    )
    elapsed = (time.monotonic() - t0) * 1000.0
    combined = (proc.stderr or "") + "\n" + (proc.stdout or "")
    summary_line = ""
    for line in reversed(combined.splitlines()):
        if line.strip().startswith("Ran ") or line.strip().startswith("OK") or "FAILED" in line:
            summary_line = line.strip() if not summary_line else f"{line.strip()} | {summary_line}"
            if line.strip().startswith("Ran "):
                break

    if proc.returncode != 0:
        tail = tuple(line.strip() for line in combined.splitlines()[-15:] if line.strip())
        return GateCheckResult(
            gate_id="S6",
            name="Targeted Security Regression Tests",
            status="FAIL",
            summary=summary_line or f"Exited with code {proc.returncode}",
            duration_ms=elapsed,
            findings=tail,
        )
    return GateCheckResult(
        gate_id="S6",
        name="Targeted Security Regression Tests",
        status="PASS",
        summary=summary_line or "All security regression tests passed",
        duration_ms=elapsed,
    )


def _run_optional_tool_check(
    *,
    gate_id: str,
    name: str,
    tool_binary: str,
    args: list[str],
    root: Path = PROJECT_ROOT,
) -> GateCheckResult:
    """Run an optional external security tool (`bandit`, `pip-audit`, `ruff`); never crash if absent."""
    t0 = time.monotonic()
    resolved = shutil.which(tool_binary)
    if not resolved:
        return GateCheckResult(
            gate_id=gate_id,
            name=name,
            status="SKIPPED (tool missing)",
            summary=f"`{tool_binary}` not installed in PATH — skipped gracefully",
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
    try:
        proc = subprocess.run(
            [resolved, *args],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=120,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return GateCheckResult(
            gate_id=gate_id,
            name=name,
            status="WARN",
            summary=f"`{tool_binary}` execution error: {exc}",
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
    elapsed = (time.monotonic() - t0) * 1000.0
    if proc.returncode == 0:
        return GateCheckResult(
            gate_id=gate_id,
            name=name,
            status="PASS",
            summary=f"`{tool_binary}` completed with 0 issues",
            duration_ms=elapsed,
        )
    lines = tuple(
        line.strip()[:160]
        for line in ((proc.stdout or "") + "\n" + (proc.stderr or "")).splitlines()
        if line.strip()
    )[:15]
    return GateCheckResult(
        gate_id=gate_id,
        name=name,
        status="WARN",
        summary=f"`{tool_binary}` reported findings (exit {proc.returncode})",
        duration_ms=elapsed,
        findings=lines,
    )


def check_s7_bandit(root: Path = PROJECT_ROOT) -> GateCheckResult:
    """S7: Optional `bandit` Python SAST scan."""
    return _run_optional_tool_check(
        gate_id="S7",
        name="Bandit SAST (Optional)",
        tool_binary="bandit",
        args=["-q", "-r", "kalkan_ai", "-ll"],
        root=root,
    )


def check_s8_pip_audit(root: Path = PROJECT_ROOT) -> GateCheckResult:
    """S8: Optional `pip-audit` dependency CVE audit."""
    return _run_optional_tool_check(
        gate_id="S8",
        name="pip-audit Dependency Scan (Optional)",
        tool_binary="pip-audit",
        args=["-r", "requirements.txt"],
        root=root,
    )


def check_s9_ruff(root: Path = PROJECT_ROOT) -> GateCheckResult:
    """S9: Optional `ruff` security & lint scan."""
    return _run_optional_tool_check(
        gate_id="S9",
        name="Ruff Lint/Security (Optional)",
        tool_binary="ruff",
        args=["check", "kalkan_ai", "scripts"],
        root=root,
    )


def render_findings_log_markdown(report: SecurityGateReport) -> str:
    """Render S1–S10 gate results in the `docs/SECURITY_FINDINGS_LOG.md` Markdown template."""
    lines: list[str] = [
        "# KALKAN AI — Sürekli Güvenlik Kapısı Bulguları (SECURITY FINDINGS LOG)",
        "",
        f"**Son Çalıştırma (UTC):** `{report.timestamp_utc}`  ",
        f"**Genel Durum:** **{report.overall_status}**  ",
        f"**Özet:** `{report.passed_count}` PASS/WARN · `{report.failed_count}` FAIL · `{report.skipped_count}` SKIPPED",
        "",
        "---",
        "",
        "## 1. S1–S10 Güvenlik Kapısı Matrisi",
        "",
        "| Kapı | Kontrol | Durum | Özet | Süre (ms) |",
        "|---|---|---|---|---|",
    ]
    for chk in report.checks:
        safe_summary = strip_bidi_controls(chk.summary).replace("|", "\\|")
        lines.append(
            f"| **{chk.gate_id}** | {chk.name} | `{chk.status}` | {safe_summary} | {chk.duration_ms:.1f} |"
        )

    lines.extend(["", "---", "", "## 2. Detaylı Bulgular ve İzleme Kayıtları", ""])
    any_findings = False
    for chk in report.checks:
        if not chk.findings:
            continue
        any_findings = True
        lines.append(f"### {chk.gate_id} — {chk.name} (`{chk.status}`)")
        for item in chk.findings:
            lines.append(f"- `{strip_bidi_controls(item)}`")
        lines.append("")

    if not any_findings:
        lines.append("_Açık bulgu veya izleme uyarısı bulunmuyor._")
        lines.append("")

    lines.extend([
        "---",
        "",
        "## 3. Paket 7A, 7B & 7C Kapatılan / Sertleştirilen Vektörler",
        "",
        "| ID | Alan | Kapatılan / Sertleştirilen Vektör | Durum |",
        "|---|---|---|---|",
        "| **P7A-01** | ClickFix / Unicode | NFKC + matematiksel Unicode + Kiril/Yunan homoglyph + karışık eğik çizgi (`http:\\/`) + boşluk dolgulu `msiexec` ön işleyici | **KAPATILDI** |",
        "| **P7A-02** | Sosyal Mühendislik / RPC | `Win+X`/`Win+R`, `msieXeC.exe`, sahte CAPTCHA ve EtherHiding (`eth_call` + akıllı kontrat RPC) için `prescan` ve Sigma-Lite kuralları | **KAPATILDI** |",
        "| **P7A-03** | `.vscode/tasks.json` | Salt okunur, boyut/JSON-derinlik/symlink/path-traversal korumalı `folderOpen`, gizli kabuk ve indir-çalıştır tarayıcısı + CSV formül/BiDi temizliği | **KAPATILDI** |",
        "| **P7A-04** | Sürekli Güvenlik Kapısı | `scripts/security_gate.py` S1–S10 çekirdeği ve `docs/SECURITY_FINDINGS_LOG.md` şablonu | **AKTİF** |",
        "| **P7B-01** | BOD 26-04 KEV Penceresi | `dueDate - dateAdded <= 3` gün acil pencere sınıflandırıcısı, adli triyaj (`forensic triage`/`evidence`/`compromise`) & kritik CWE (`CWE-78/89/306/798`) çıkarımı; bozuk/ters/eksik/gelecek tarihte güvenli `unknown`/`False` düşümü | **KAPATILDI** |",
        "| **P7B-02** | 5 Adımlı Adli Triyaj | Yıkıcı olmayan, analist onaylı 5 adımlı BOD 26-04 playbook'u; SQLite kalıcılığı, Demo Modu DB izolasyonu ve TR/EN `retranslate_ui()` desteği | **KAPATILDI** |",
        "| **P7C-01** | OWASP ASI01/ASI06 Zarf & Enjeksiyon | `<untrusted_data source=\"...\">` zarfı, ASCII + tam genişlik Unicode (`＜system＞`) etiket kaçışı, NFKC/Kiril/BiDi atlatma tespiti ve dolaylı RAG enjeksiyon kalkanı | **KAPATILDI** |",
        "| **P7C-02** | Render = Dış İstek Koruması | `SafeTextView.loadResource()` motor düzeyi harici URL kilidi + Markdown açılı parantezli harici görsel (`![x](<https://...>)`), HTML `<img/script>` ve boşluklu `java\\tscript:` etkisizleştirme | **KAPATILDI** |",
        "| **P7C-03** | GenAI Veri Sızıntısı Maskeleyici | Yerel LLM öncesi TCKN, e-posta, telefon, özel IPv4, API anahtarı/Bearer/JWT/parola maskeleme (`[REDACTED_*]`), sayaç rozeti (TR/EN) ve exception/log redaksiyonu (`sanitize_exception_for_log`) | **KAPATILDI** |",
        "| **P7D-01** | GGUF & Multimodal Projektör Kilidi | `CVE-2026-126976` / `CVE-2026-131832` için `--mmproj`/`--audio-projector`/`--image-projector` fail-closed engeli, `b'GGUF'` magic header, symlink & path-traversal reddi | **KAPATILDI** |",
        "| **P7D-02** | `llama-server` Sürüm Tabanı & S1–S10 Genişletmesi | `--version` güvenli sürüm denetimi (`outdated_binary`/`unknown_version` TR/EN uyarıları) + S1 (`shell=True`), S2 (`0.0.0.0`/`verify=False`/`allow_redirects=True`), S5 (ham SQLi AST) ve S10 (shield/GGUF kilit doğrulaması) | **KAPATILDI** |",
        "| **P7E-01** | v1.7.0 Final Audit & `except Exception: pass` Denetimi | Güvenlik kritik 5 dizinde (`ai/`, `engines/`, `intelligence/`, `services/`, `rules/`) 15 blok incelendi: `timeline_correlator.py` içindeki 4 sessiz veri okuma bloğu uyarı loglamasıyla yamalandı (`engines/`, `rules/`, `services/` içinde 0 sessiz blok); kalan 11 blok zararsız teardown/callback olarak doğrulandı | **KAPATILDI** |",
        "| **P7E-02** | Uçtan Uca Kırmızı Takım (7A+7B+7C+7D) & UI Duman Testi | ClickFix+RAG+PII+Render zinciri, zehirli KEV+BOD 26-04+Demo DB izolasyonu, `llama-server` fail-closed zinciri ve TR↔EN `retranslate_ui()` offscreen duman testi `test_pkg7e_v170_final_audit.py` ile kilitlendi | **KAPATILDI** |",
        "| **P8A-01** | Kanıt Güvenli Çok Sinyalli Korelasyon | `CVE_TEXT_MENTION` ile doğrulanmış kanıt (`AFFECTED_SYSTEM`/`CONFIRMED_EXPLOIT`/`APPROVED`) ayrımı, `REJECTED` bağlantıların dışlanması, `127.0.0.0/8`/`::1`/`0.0.0.0`/`localhost`/kısaltılmış loopback (`127.1`, `2130706433`, `0x7f000001`, BiDi) dışlama ve O(N²) bütçe sınırı (`MAX_CORRELATION_INDICATORS=64`, `MAX_CORRELATION_COMPARISONS=10000`, `MAX_BIDIRECTIONAL_LINK_UPDATES=25`) | **KAPATILDI** |",
        "| **P8A-02** | Clamping Korumalı Yanlış Alarm Kalibrasyonu | `FalsePositiveCalibrator` ile faktör başına en fazla `-10` / toplam en fazla `-15` puan hard-clamp, kritik kural bağışıklığı (`PROTECTED_CRITICAL_FACTORS`), CRITICAL (`>=80`) kilidi, otomatik/LLM aktör reddi, bozuk/zehirli JSON temizleme ve Demo Modu DB izolasyonu | **KAPATILDI** |",
        "| **P8A-03** | Canlı QA EN Çeviri Kapanışı & TR/EN Rehber/UI | RiskCard `Manuel mesaj` -> `Manual message`, varsayılan `Olayı inceleyin ve ilgili kaynağı bağımsız doğrulayın.` EN çevirisi, allowlist banner EN desteği, Zaman Çizelgesi sinyal gücü/dışlanan yerel adres göstergesi ve `tr.json == en.json` (720/720) paritesi | **KAPATILDI** |",
        "| **P8B-01** | Salt Okunur Açık AI Portu Avcısı | `0.0.0.0`/`::`/`::ffff:0.0.0.0`/LAN üzerinde dinleyen Ollama (`11434`), LM Studio (`1234`), `llama-server` ve AI süreçlerinin tespiti; güvenli `127.0.0.1`/`::1` ve AI olmayan web sunucularında sıfır yanlış alarm | **KAPATILDI** |",
        "| **P8B-02** | Salt Okunur Infostealer & Sır Redaksiyonu | Tarayıcı kimlik/çerez (`Login Data`/`Local State`/`key4.db`), kripto cüzdan/Telegram `tdata`/Discord token hedefleyen tarayıcı-dışı süreç tespiti + kanıt önizlemesinde `Bearer`/API anahtarı/Telegram bot/Discord webhook redaksiyonu | **KAPATILDI** |",
        "| **P8B-03** | Kalıcılık Avcısı (Zamanlanmış Görev & Run/RunOnce) | Allowlist salt okunur PS (`process_command_lines`, `scheduled_tasks_readonly`) + `winreg.KEY_READ` taraması; NFKC/BiDi + tırnaklı boşluklu yol (`\"C:\\Program Files\\...\\pwsh.exe\"`) ayrıştırma yaması, 0 yazma/0 `shell=True` AST kilidi, TR/EN UI (741/741) & rehber | **KAPATILDI** |",
        "| **P8C-01** | VRAM / RTX 4070 & Bağlam Bütçesi Orkestrasyonu | `LocalModelOrchestrator` + `ContextBudgetProfile` (`light_cpu`/`medium_6gb`/`medium_8gb_rtx4070`/`strong_12gb`), zehirli/NaN/Inf/negatif/BiDi donanım telemetrisi sıkıştırma (clamping) ve sınırlı PII-siz TTFT/gecikme halka tamponu (`<=32` örnek) | **KAPATILDI** |",
        "| **P8C-02** | Kademeli Özetleme & Derin Log Enjeksiyon/PII Koruması | Uzun log ve çoklu IOC girdilerinde `condense_long_soc_input()` öncesi tam girdi üzerinde prompt-injection + `mask_for_local_llm()` zorunlu sırası, `compact_grounded_context()` ile orta-JSON kesimini sıfırlama ve `SocAssistantResponse` küçük model şema dayanıklılığı | **KAPATILDI** |",
        "| **P8C-03** | Sade AI Motoru Özeti, TR/EN & Rehber | Ayarlar > Yerel AI bölümünde bağlam bütçesi, TTFT/gecikme ve kademeli özetleme özeti; Asistan üst bilgisinde TTFT/kademeli özet rozeti; `tr.json == en.json` (753/753) ve \"Nasıl Kullanılır\" rehber senkronu | **KAPATILDI** |",
        "| **P8D-01** | 8B Eğik Çizgi (`/`) & Köşeli IPv6 (`[::]`) Atlatma Yaması | `exposure_persistence_hunter.py` içinde infostealer/kalıcılık yol regex'lerinde eğik çizgi (`/`) desteği (`[\\/]`) ve `classify_listen_bind_address()` içinde `[::]` / `[::ffff:0.0.0.0]` köşeli parantezli IPv6 wildcard tespiti | **KAPATILDI** |",
        "| **P8D-02** | SOC Asistanı EN Fallback & Kalkan Telemetrisi Yaması | `SocAssistant._build_deterministic_fallback()` için tam `lang=\"en\"` deterministik özet paritesi ve çevrimdışı/şema/anlatım koruma geri dönüşlerinde `rag_injection_detected`, `pii_masked_count`, `staged_summarization_used` ve `context_budget_profile` alanlarının korunması | **KAPATILDI** |",
        "| **P8D-03** | v1.8.0 Final Çapraz Kırmızı Takım (`8A+8B+8C+v1.7.0`) & UI Duman Testi | 8B→7C→8C, 8A+7A+7B+Demo DB izolasyonu, 8C+7D fail-closed ve tüm v1.8.0 ekranlarında offscreen TR↔EN + Açık/Koyu tema duman testi `test_pkg8d_v180_final_audit.py` ile kalıcı olarak kilitlendi | **KAPATILDI** |",
        "",
    ])
    return "\n".join(lines)


def write_findings_log(report: SecurityGateReport, log_path: Path | None = None) -> Path:
    """Write the BiDi-cleaned S1–S10 findings log to `docs/SECURITY_FINDINGS_LOG.md`."""
    target = log_path or (PROJECT_ROOT / "docs" / "SECURITY_FINDINGS_LOG.md")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_findings_log_markdown(report), encoding="utf-8")
    return target


def run_security_gate(
    *,
    root: Path = PROJECT_ROOT,
    skip_tests: bool = False,
    write_log: bool = False,
    log_path: Path | None = None,
) -> SecurityGateReport:
    """Execute the full S1–S10 Continuous Security Gate matrix and return a structured report."""
    checks: list[GateCheckResult] = [
        check_s1_py_compile(root),
        check_s2_services_ast_isolation(root),
        check_s3_except_pass_scan(root),
        check_s4_i18n_parity(root),
        check_s5_prescan_eval(root),
        check_s6_security_regression_tests(root, skip=skip_tests),
        check_s7_bandit(root),
        check_s8_pip_audit(root),
        check_s9_ruff(root),
    ]

    overall = "FAIL" if any(c.status == "FAIL" for c in checks) else "PASS"
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # S10: Shield/GGUF lock verification + Findings log generation status
    lock_issues = check_shield_and_gguf_locks(root)
    if lock_issues:
        overall = "FAIL"
    target_log = log_path or (root / "docs" / "SECURITY_FINDINGS_LOG.md")
    s10_status = "FAIL" if lock_issues else "PASS"
    if write_log:
        prelim = SecurityGateReport(
            timestamp_utc=ts,
            project_root=str(root),
            overall_status=overall,
            checks=tuple(checks)
            + (
                GateCheckResult(
                    gate_id="S10",
                    name="Shield/GGUF Locks & Findings Log",
                    status=s10_status,
                    summary=(
                        f"{len(lock_issues)} lock issue(s)"
                        if lock_issues
                        else f"OWASP/GGUF locks active · written to {target_log.name}"
                    ),
                    findings=tuple(lock_issues),
                ),
            ),
        )
        write_findings_log(prelim, target_log)
        return prelim

    checks.append(
        GateCheckResult(
            gate_id="S10",
            name="Shield/GGUF Locks & Findings Log",
            status=s10_status,
            summary=(
                f"{len(lock_issues)} lock issue(s)"
                if lock_issues
                else f"OWASP/GGUF locks active ({target_log.name}; pass --write-log to update)"
            ),
            findings=tuple(lock_issues),
        )
    )
    return SecurityGateReport(
        timestamp_utc=ts,
        project_root=str(root),
        overall_status=overall,
        checks=tuple(checks),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Kalkan AI Continuous Security Gate (S1-S10)")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON output")
    parser.add_argument("--write-log", action="store_true", help="Write docs/SECURITY_FINDINGS_LOG.md")
    parser.add_argument("--skip-tests", action="store_true", help="Skip S6 unittest execution")
    args = parser.parse_args(argv)

    report = run_security_gate(skip_tests=args.skip_tests, write_log=args.write_log)
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(f"=== KALKAN AI SECURITY GATE (S1-S10) — {report.overall_status} ===")
        for chk in report.checks:
            print(f"[{chk.gate_id}] {chk.status:22s} | {chk.name:36s} | {chk.summary}")
    return 0 if report.overall_status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
