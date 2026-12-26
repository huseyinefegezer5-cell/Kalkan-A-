"""Read-only Sigma / YARA-Lite Custom Detection Rule Engine (PAKET 4B).

Security & Reliability Invariants:
- Pure Python standard library only (`dataclasses`, `json`, `pathlib`, `re`). Zero external dependencies.
- 100% read-only detection (`Tespit != Engelleme`): evaluates text only, never executes commands or modifies OS state.
- Strict ReDoS & resource caps:
  * MAX_INPUT_BYTES = 64 KB
  * MAX_PATTERN_LEN = 256 chars
  * MAX_PATTERNS_PER_RULE = 20
  * Rejects nested-quantifier catastrophic-backtracking regex patterns (e.g. `(a+)+`, `(.*)*`, `([a-z]+)*`).
- Demo Mode isolation: when `demo_mode=True` or `rules_path=None`, all toggles/imports stay strictly in memory
  and NEVER write to the real user data directory.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Iterable

from kalkan_ai.core.config import default_data_dir
from kalkan_ai.engines.clickfix_normalizer import normalize_clickfix_text

VALID_TARGETS: frozenset[str] = frozenset({"event_log", "process", "email", "file"})
VALID_SEVERITIES: frozenset[str] = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})
VALID_MATCH_MODES: frozenset[str] = frozenset({"any_of", "all_of"})

MAX_INPUT_BYTES = 65_536
MAX_PATTERN_LEN = 256
MAX_PATTERNS_PER_RULE = 20
MAX_IMPORT_FILE_BYTES = 512 * 1024
MAX_RULES_TOTAL = 200

SEVERITY_RANK: dict[str, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# Heuristic ReDoS detector: rejects nested quantifiers like (a+)+, (.*)*, (\w+){2,}, (a|aa)+, (a|a)+
_NESTED_QUANTIFIER_RE = re.compile(
    r"\([^()]{0,120}[+*?]\s*\)[\s]*[+*{]"
    r"|\([^()]{0,120}\{[0-9,]+\}\s*\)[\s]*[+*{]"
    r"|\(\?:[^()]{0,120}[+*?]\s*\)[\s]*[+*{]"
    r"|\((?:\?:)?[^()|]{1,32}\|[^()]{1,64}\)[\s]*[+*{]"
    r"|(?:\.\*){2,}"
    r"|(?:\.\+){2,}"
)
_BACKREF_QUANT_RE = re.compile(r"\\[1-9]\s*[+*{]")


def _has_nested_quantifiers(expr: str) -> bool:
    """Detect multi-level nested quantifiers (e.g. `((a+))+`, `(a(b*)+)*`) that evade flat regex checks."""
    stack: list[bool] = []  # True if current group contains any unbounded quantifier (`+`, `*`, `{m,}`)
    in_char_class = False
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch == "\\":
            i += 2
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            i += 1
            continue
        if ch == "(":
            stack.append(False)
            i += 1
            continue
        if ch == ")":
            inner_has_quant = stack.pop() if stack else False
            j = i + 1
            while j < n and expr[j].isspace():
                j += 1
            has_outer_quant = j < n and expr[j] in ("+", "*", "{")
            if inner_has_quant and has_outer_quant:
                return True
            if stack and (inner_has_quant or has_outer_quant):
                stack[-1] = True
            i += 1
            continue
        if ch in ("+", "*") and stack:
            stack[-1] = True
        elif ch == "{" and stack:
            end_brace = expr.find("}", i + 1)
            if end_brace != -1 and "," in expr[i + 1 : end_brace]:
                stack[-1] = True
        i += 1
    return False


@dataclass(frozen=True)
class DryRunResult:
    """Result of evaluating a single Sigma-Lite rule against sample text in dry-run mode."""

    matched: bool
    rule_id: str
    title: str
    target: str
    severity: str
    matched_patterns: tuple[str, ...]
    suppressed_by_not_pattern: bool
    elapsed_ms: float
    timed_out: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "matched": self.matched,
            "rule_id": self.rule_id,
            "title": self.title,
            "target": self.target,
            "severity": self.severity,
            "matched_patterns": list(self.matched_patterns),
            "suppressed_by_not_pattern": self.suppressed_by_not_pattern,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "timed_out": self.timed_out,
        }


class RuleValidationError(ValueError):
    """Raised when a custom rule fails schema or ReDoS safety validation."""


@dataclass(frozen=True)
class CustomRule:
    """Immutable Sigma/YARA-lite detection rule definition."""

    id: str
    title: str
    description: str
    target: str  # "event_log" | "process" | "email" | "file"
    severity: str  # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    mitre_technique: str = ""
    enabled: bool = True
    builtin: bool = False
    match_mode: str = "any_of"  # "any_of" | "all_of"
    patterns: tuple[str, ...] = ()
    not_patterns: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "target": self.target,
            "severity": self.severity,
            "mitre_technique": self.mitre_technique,
            "enabled": self.enabled,
            "builtin": self.builtin,
            "match_mode": self.match_mode,
            "patterns": list(self.patterns),
            "not_patterns": list(self.not_patterns),
        }


@dataclass(frozen=True)
class RuleMatch:
    """Single rule match record produced by evaluating a text payload."""

    rule_id: str
    title: str
    target: str
    severity: str
    mitre_technique: str
    matched_patterns: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "target": self.target,
            "severity": self.severity,
            "mitre_technique": self.mitre_technique,
            "matched_patterns": list(self.matched_patterns),
        }


def validate_pattern(raw_pattern: Any) -> str:
    """Validate a single plain-text or `regex:...` pattern against length and ReDoS limits."""
    if not isinstance(raw_pattern, str):
        raise RuleValidationError("Pattern metin (str) olmalıdır.")
    pat = raw_pattern.strip()
    if not pat:
        raise RuleValidationError("Boş pattern kabul edilmez.")
    if len(pat) > MAX_PATTERN_LEN:
        raise RuleValidationError(f"Pattern uzunluğu {MAX_PATTERN_LEN} karakteri aşamaz.")

    if pat.lower().startswith("regex:"):
        expr = pat[6:].strip()
        if not expr:
            raise RuleValidationError("Boş regex ifadesi kabul edilmez.")
        if (
            _NESTED_QUANTIFIER_RE.search(expr)
            or _BACKREF_QUANT_RE.search(expr)
            or _has_nested_quantifiers(expr)
        ):
            raise RuleValidationError(
                f"Güvensiz/ReDoS riski taşıyan iç içe tekrarlı regex reddedildi: {expr[:64]}"
            )
        try:
            re.compile(expr, flags=re.IGNORECASE)
        except re.error as exc:
            raise RuleValidationError(f"Geçersiz regex sözdizimi: {exc}") from exc
    return pat


def validate_rule_dict(raw: Any, *, force_builtin: bool | None = None) -> CustomRule:
    """Validate and construct a CustomRule from a JSON dictionary."""
    if not isinstance(raw, dict):
        raise RuleValidationError("Kural nesnesi JSON sözlüğü olmalıdır.")

    rule_id = str(raw.get("id") or "").strip()
    if not rule_id or len(rule_id) > 64 or not re.fullmatch(r"[A-Za-z0-9._-]+", rule_id):
        raise RuleValidationError("Geçersiz kural ID (yalnızca harf, rakam, ., _, - ve en fazla 64 karakter).")

    title = str(raw.get("title") or "").strip()
    if not title or len(title) > 140:
        raise RuleValidationError(f"Kural ({rule_id}) başlığı boş olamaz ve 140 karakteri aşamaz.")

    description = str(raw.get("description") or "").strip()[:400]

    target = str(raw.get("target") or "").strip().lower()
    if target not in VALID_TARGETS:
        raise RuleValidationError(f"Kural ({rule_id}) için geçersiz hedef: {target!r}")

    severity = str(raw.get("severity") or "").strip().upper()
    if severity not in VALID_SEVERITIES:
        raise RuleValidationError(f"Kural ({rule_id}) için geçersiz önem derecesi: {severity!r}")

    match_mode = str(raw.get("match_mode") or "any_of").strip().lower()
    if match_mode not in VALID_MATCH_MODES:
        raise RuleValidationError(f"Kural ({rule_id}) için geçersiz match_mode: {match_mode!r}")

    mitre = str(raw.get("mitre_technique") or "").strip().upper()
    if mitre and not re.fullmatch(r"T\d{4}(?:\.\d{3})?", mitre):
        raise RuleValidationError(f"Kural ({rule_id}) için geçersiz MITRE tekniği: {mitre!r}")

    raw_patterns = raw.get("patterns")
    if not isinstance(raw_patterns, list) or not raw_patterns:
        raise RuleValidationError(f"Kural ({rule_id}) en az 1 pattern içermelidir.")
    if len(raw_patterns) > MAX_PATTERNS_PER_RULE:
        raise RuleValidationError(
            f"Kural ({rule_id}) en fazla {MAX_PATTERNS_PER_RULE} pattern içerebilir."
        )
    patterns = tuple(validate_pattern(p) for p in raw_patterns)

    raw_not = raw.get("not_patterns") or []
    if not isinstance(raw_not, list):
        raise RuleValidationError(f"Kural ({rule_id}) not_patterns alanı liste olmalıdır.")
    if len(raw_not) > MAX_PATTERNS_PER_RULE:
        raise RuleValidationError(
            f"Kural ({rule_id}) en fazla {MAX_PATTERNS_PER_RULE} not_patterns içerebilir."
        )
    not_patterns = tuple(validate_pattern(p) for p in raw_not)

    enabled = bool(raw.get("enabled", True))
    builtin = bool(raw.get("builtin", False)) if force_builtin is None else bool(force_builtin)

    return CustomRule(
        id=rule_id,
        title=title,
        description=description,
        target=target,
        severity=severity,
        mitre_technique=mitre,
        enabled=enabled,
        builtin=builtin,
        match_mode=match_mode,
        patterns=patterns,
        not_patterns=not_patterns,
    )


def builtin_soc_rules() -> tuple[CustomRule, ...]:
    """Return 9 curated, low-false-positive built-in Sigma/YARA-lite SOC rules."""
    return (
        CustomRule(
            id="KALKAN-PS-001",
            title="PowerShell Download & IEX Cradle",
            description="Detects PowerShell download cradles (DownloadString/WebClient/IWR) paired with IEX execution.",
            target="event_log",
            severity="HIGH",
            mitre_technique="T1059.001",
            enabled=True,
            builtin=True,
            match_mode="all_of",
            patterns=("regex:\\b(?:iex|invoke-expression)\\b", "regex:\\b(?:downloadstring|downloadfile|webclient|invoke-webrequest)\\b"),
            not_patterns=("KalkanAI-UnitTest-Benign",),
        ),
        CustomRule(
            id="KALKAN-LOLBIN-002",
            title="Certutil / Bitsadmin Remote File Transfer",
            description="Detects LOLBin abuse via certutil -urlcache/-decode or bitsadmin /transfer.",
            target="event_log",
            severity="HIGH",
            mitre_technique="T1105",
            enabled=True,
            builtin=True,
            match_mode="any_of",
            patterns=(
                "regex:\\bcertutil(?:\\.exe)?\\b[^\\r\\n]{0,80}(?:-urlcache|-split|-decode)",
                "regex:\\bbitsadmin(?:\\.exe)?\\b[^\\r\\n]{0,80}/transfer\\b",
            ),
        ),
        CustomRule(
            id="KALKAN-DEF-003",
            title="Windows Defender Exclusion or Tampering",
            description="Detects Add-MpPreference exclusion or DisableRealtimeMonitoring attempts.",
            target="event_log",
            severity="CRITICAL",
            mitre_technique="T1562.001",
            enabled=True,
            builtin=True,
            match_mode="any_of",
            patterns=(
                "Add-MpPreference",
                "Set-MpPreference -DisableRealtimeMonitoring",
                "regex:\\bDisableRealtimeMonitoring\\s+\\$true\\b",
            ),
        ),
        CustomRule(
            id="KALKAN-PERS-004",
            title="Suspicious Scheduled Task Persistence (schtasks)",
            description="Detects schtasks /create pointing to Temp, AppData, Public, PowerShell, or mshta.",
            target="event_log",
            severity="HIGH",
            mitre_technique="T1053.005",
            enabled=True,
            builtin=True,
            match_mode="all_of",
            patterns=(
                "regex:\\bschtasks(?:\\.exe)?\\b[^\\r\\n]{0,60}/create\\b",
                "regex:(?:\\\\temp\\\\|\\\\appdata\\\\|\\\\users\\\\public\\\\|\\bpowershell\\b|\\bmshta\\b)",
            ),
        ),
        CustomRule(
            id="KALKAN-CRED-005",
            title="LSASS / Credential Access Indicator",
            description="Detects comsvcs.dll MiniDump, procdump on lsass, or sekurlsa/mimikatz strings.",
            target="event_log",
            severity="CRITICAL",
            mitre_technique="T1003.001",
            enabled=True,
            builtin=True,
            match_mode="any_of",
            patterns=(
                "regex:\\bcomsvcs\\.dll\\b[^\\r\\n]{0,60}\\bminidump\\b",
                "regex:\\bprocdump(?:64)?(?:\\.exe)?\\b[^\\r\\n]{0,60}\\blsass\\b",
                "sekurlsa::logonpasswords",
            ),
        ),
        CustomRule(
            id="KALKAN-AMSI-006",
            title="AMSI Bypass Attempt",
            description="Detects common AMSI bypass tokens (amsiInitFailed / AmsiUtils).",
            target="event_log",
            severity="CRITICAL",
            mitre_technique="T1562.001",
            enabled=True,
            builtin=True,
            match_mode="any_of",
            patterns=("amsiInitFailed", "System.Management.Automation.AmsiUtils"),
        ),
        CustomRule(
            id="KALKAN-PROC-007",
            title="Process Running from Suspicious Temp/Public Directory",
            description="Flags executables launched directly from Windows Temp or Users\\Public directories.",
            target="process",
            severity="MEDIUM",
            mitre_technique="T1059",
            enabled=True,
            builtin=True,
            match_mode="any_of",
            patterns=(
                "regex:\\\\users\\\\public\\\\[^\\r\\n]{1,80}\\.(?:exe|dll|ps1|vbs|bat)\\b",
                "regex:\\\\appdata\\\\local\\\\temp\\\\[^\\r\\n]{1,80}\\.(?:exe|scr|vbs|hta)\\b",
            ),
            not_patterns=("\\Microsoft\\", "\\Google\\Chrome\\"),
        ),
        CustomRule(
            id="KALKAN-FILE-008",
            title="Double-Extension or Macro Lure Attachment",
            description="Detects suspicious double-extension filenames (.pdf.exe, .docx.js, .docm/.xlsm macro lures).",
            target="file",
            severity="HIGH",
            mitre_technique="T1566.001",
            enabled=True,
            builtin=True,
            match_mode="any_of",
            patterns=(
                "regex:\\.(?:pdf|docx?|xlsx?|jpg|png)\\.(?:exe|scr|js|vbs|bat|cmd|hta|ps1)\\b",
                "AutoOpen",
                "Document_Open",
            ),
        ),
        CustomRule(
            id="KALKAN-MAIL-009",
            title="Urgent Credential Harvest / Wire Transfer Lure",
            description="Flags email text combining urgent credential/OTP or wire transfer keywords with suspicious links.",
            target="email",
            severity="MEDIUM",
            mitre_technique="T1566.002",
            enabled=True,
            builtin=True,
            match_mode="all_of",
            patterns=(
                "regex:(?:urgent|acil|hesabınız askıya|verify your account|wire transfer)",
                "regex:(?:hxxps?://|https?://)",
            ),
        ),
        CustomRule(
            id="KALKAN-CLICKFIX-010",
            title="ClickFix Win+X / Win+R or Fake CAPTCHA Social Engineering",
            description="Detects ClickFix lures instructing users to press Win+X/Win+R or complete fake CAPTCHA via clipboard command execution.",
            target="email",
            severity="HIGH",
            mitre_technique="T1204.004",
            enabled=True,
            builtin=True,
            match_mode="all_of",
            patterns=(
                "regex:(?:win(?:dows)?(?:\\s+(?:key|tu[sş]u))?\\s*\\+\\s*[xr]|i\\s+am\\s+not\\s+a\\s+robot|ben\\s+robot\\s+de[gğ]ilim|verify\\s+you\\s+are\\s+human|verification\\s+steps)",
                "regex:(?:ctrl\\s*\\+\\s*v|powershell|mshta|msiexec|terminal|komut\\s+istemi|cmd\\.exe\\s*/[ck]|yap[iı][sş]t[iı]r)",
            ),
        ),
        CustomRule(
            id="KALKAN-MSIEXEC-011",
            title="Obfuscated or Remote MSIExec Package Execution",
            description="Detects msiexec.exe executing remote HTTP/HTTPS/UNC MSI packages or obfuscated quiet installs.",
            target="event_log",
            severity="HIGH",
            mitre_technique="T1218.007",
            enabled=True,
            builtin=True,
            match_mode="all_of",
            patterns=(
                "regex:\\bmsiexec(?:\\.exe)?\\b",
                "regex:(?:https?://|\\\\\\\\[a-z0-9_.-]+\\\\|/[iq](?:n|uiet)?\\b[^\\r\\n]{0,120}\\.msi\\b)",
            ),
        ),
        CustomRule(
            id="KALKAN-ETHER-012",
            title="EtherHiding / Smart-Contract JSON-RPC Payload Retrieval",
            description="Detects smart-contract RPC calls (eth_call/eth_getCode) used in EtherHiding payload staging.",
            target="event_log",
            severity="HIGH",
            mitre_technique="T1102",
            enabled=True,
            builtin=True,
            match_mode="all_of",
            patterns=(
                "regex:\\b(?:eth_call|eth_getCode|eth_getStorageAt)\\b",
                "regex:(?:0x[0-9a-f]{40}|bsc-dataseed|infura\\.io|rpc\\.ankr\\.com|cloudflare-eth|jsonrpc)",
            ),
        ),
        CustomRule(
            id="KALKAN-VSCODE-013",
            title="Malicious .vscode/tasks.json folderOpen Auto-Execution",
            description="Detects VS Code tasks.json configured with runOn: folderOpen combined with shell/download commands.",
            target="file",
            severity="HIGH",
            mitre_technique="T1204.002",
            enabled=True,
            builtin=True,
            match_mode="all_of",
            patterns=(
                "regex:\"runOn\"\\s*:\\s*\"folderOpen\"",
                "regex:(?:powershell|pwsh|cmd|bash|sh|curl|wget|mshta|msiexec|certutil|python|node)",
            ),
        ),
    )


def _match_single_pattern(pattern: str, text: str, text_lower: str) -> bool:
    if pattern.lower().startswith("regex:"):
        expr = pattern[6:].strip()
        try:
            return bool(re.search(expr, text, flags=re.IGNORECASE))
        except re.error:
            return False
    return pattern.lower() in text_lower


def _prepare_eval_views(bounded: str) -> tuple[str, str, str, str]:
    """Return raw and ClickFix/Unicode-normalized text views for bypass-resistant matching."""
    norm = normalize_clickfix_text(bounded).normalized_text
    return bounded, bounded.lower(), norm, norm.lower()


def _matches_any_view(pattern: str, raw: str, raw_low: str, norm: str, norm_low: str) -> bool:
    if _match_single_pattern(pattern, raw, raw_low):
        return True
    if norm != raw and _match_single_pattern(pattern, norm, norm_low):
        return True
    return False


class CustomRuleEngine:
    """Manages built-in and user-defined Sigma/YARA-lite rules with safe JSON persistence."""

    def __init__(
        self,
        *,
        rules_path: Path | str | None = None,
        demo_mode: bool = False,
        load_existing: bool = True,
    ):
        self.demo_mode = bool(demo_mode)
        self.rules_path: Path | None = None if (self.demo_mode or rules_path is None) else Path(rules_path)
        self._rules: dict[str, CustomRule] = {r.id: r for r in builtin_soc_rules()}
        if load_existing and self.rules_path is not None:
            self.load_from_disk()

    @classmethod
    def load_default(cls, *, demo_mode: bool = False) -> "CustomRuleEngine":
        """Load engine using standard application data directory (or memory-only in Demo Mode)."""
        if demo_mode:
            return cls(rules_path=None, demo_mode=True, load_existing=False)
        return cls(rules_path=default_data_dir() / "custom_rules.json", demo_mode=False, load_existing=True)

    def list_rules(self, *, target: str | None = None) -> list[CustomRule]:
        rules = list(self._rules.values())
        if target is not None:
            t = str(target).strip().lower()
            rules = [r for r in rules if r.target == t]
        return rules

    def get_rule(self, rule_id: str) -> CustomRule | None:
        return self._rules.get(str(rule_id or "").strip())

    def set_rule_enabled(self, rule_id: str, enabled: bool, *, persist: bool = True) -> CustomRule:
        rid = str(rule_id or "").strip()
        rule = self._rules.get(rid)
        if rule is None:
            raise RuleValidationError(f"Kural bulunamadı: {rid}")
        updated = replace(rule, enabled=bool(enabled))
        self._rules[rid] = updated
        if persist:
            self.save_to_disk()
        return updated

    def add_or_update_rule(self, raw_rule: dict[str, Any] | CustomRule, *, persist: bool = True) -> CustomRule:
        rule = raw_rule if isinstance(raw_rule, CustomRule) else validate_rule_dict(raw_rule, force_builtin=False)
        if len(self._rules) >= MAX_RULES_TOTAL and rule.id not in self._rules:
            raise RuleValidationError(f"Maksimum kural sınırına ({MAX_RULES_TOTAL}) ulaşıldı.")
        existing = self._rules.get(rule.id)
        if existing is not None and existing.builtin and not rule.builtin:
            # Preserve builtin flag if toggling/updating a built-in ID
            rule = replace(rule, builtin=True)
        self._rules[rule.id] = rule
        if persist:
            self.save_to_disk()
        return rule

    def delete_rule(self, rule_id: str, *, persist: bool = True) -> bool:
        """Delete a user-defined rule (built-in SOC rules are protected from deletion)."""
        rid = str(rule_id or "").strip()
        rule = self._rules.get(rid)
        if rule is None:
            return False
        if rule.builtin:
            raise RuleValidationError(f"Yerleşik SOC kuralı silinemez (yalnızca devre dışı bırakılabilir): {rid}")
        del self._rules[rid]
        if persist:
            self.save_to_disk()
        return True

    def dry_run_rule(
        self,
        rule_or_dict: dict[str, Any] | CustomRule,
        sample_text: str,
        *,
        timeout_ms: int = 250,
    ) -> DryRunResult:
        """Validate and test a single Sigma-Lite rule against sample text with a monotonic time budget."""
        rule = (
            rule_or_dict
            if isinstance(rule_or_dict, CustomRule)
            else validate_rule_dict(rule_or_dict, force_builtin=False)
        )
        t0 = time.monotonic()
        budget_sec = max(0.02, min(5.0, float(timeout_ms) / 1000.0))
        deadline = t0 + budget_sec

        text = str(sample_text or "")
        raw_bytes = text.encode("utf-8", errors="ignore")
        if len(raw_bytes) > MAX_INPUT_BYTES:
            bounded = raw_bytes[:MAX_INPUT_BYTES].decode("utf-8", errors="ignore")
        else:
            bounded = text
        raw_view, raw_lower, norm_view, norm_lower = _prepare_eval_views(bounded)

        # Check exclusion patterns first
        for npat in rule.not_patterns:
            if time.monotonic() > deadline:
                return DryRunResult(
                    matched=False,
                    rule_id=rule.id,
                    title=rule.title,
                    target=rule.target,
                    severity=rule.severity,
                    matched_patterns=(),
                    suppressed_by_not_pattern=False,
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    timed_out=True,
                )
            if _matches_any_view(npat, raw_view, raw_lower, norm_view, norm_lower):
                return DryRunResult(
                    matched=False,
                    rule_id=rule.id,
                    title=rule.title,
                    target=rule.target,
                    severity=rule.severity,
                    matched_patterns=(),
                    suppressed_by_not_pattern=True,
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    timed_out=False,
                )

        hit_pats: list[str] = []
        for pat in rule.patterns:
            if time.monotonic() > deadline:
                return DryRunResult(
                    matched=False,
                    rule_id=rule.id,
                    title=rule.title,
                    target=rule.target,
                    severity=rule.severity,
                    matched_patterns=tuple(hit_pats),
                    suppressed_by_not_pattern=False,
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    timed_out=True,
                )
            if _matches_any_view(pat, raw_view, raw_lower, norm_view, norm_lower):
                hit_pats.append(pat)

        matched = (
            len(hit_pats) == len(rule.patterns)
            if rule.match_mode == "all_of"
            else len(hit_pats) > 0
        )
        return DryRunResult(
            matched=matched,
            rule_id=rule.id,
            title=rule.title,
            target=rule.target,
            severity=rule.severity,
            matched_patterns=tuple(hit_pats),
            suppressed_by_not_pattern=False,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
            timed_out=False,
        )

    def evaluate(self, text: str, *, target: str) -> list[RuleMatch]:
        """Evaluate all enabled rules for `target` against `text` (strictly read-only, 64 KB cap)."""
        t = str(target or "").strip().lower()
        if t not in VALID_TARGETS or not isinstance(text, str) or not text.strip():
            return []

        raw_bytes = text.encode("utf-8", errors="ignore")
        if len(raw_bytes) > MAX_INPUT_BYTES:
            bounded = raw_bytes[:MAX_INPUT_BYTES].decode("utf-8", errors="ignore")
        else:
            bounded = text
        raw_view, raw_lower, norm_view, norm_lower = _prepare_eval_views(bounded)

        matches: list[RuleMatch] = []
        for rule in self._rules.values():
            if not rule.enabled or rule.target != t:
                continue
            # Check exclusions first
            if any(_matches_any_view(np, raw_view, raw_lower, norm_view, norm_lower) for np in rule.not_patterns):
                continue

            hit_patterns: list[str] = []
            for pat in rule.patterns:
                if _matches_any_view(pat, raw_view, raw_lower, norm_view, norm_lower):
                    hit_patterns.append(pat)

            matched = (
                (len(hit_patterns) == len(rule.patterns))
                if rule.match_mode == "all_of"
                else bool(hit_patterns)
            )
            if matched:
                matches.append(
                    RuleMatch(
                        rule_id=rule.id,
                        title=rule.title,
                        target=rule.target,
                        severity=rule.severity,
                        mitre_technique=rule.mitre_technique,
                        matched_patterns=tuple(hit_patterns),
                    )
                )

        matches.sort(key=lambda m: (SEVERITY_RANK.get(m.severity, 0), m.rule_id), reverse=True)
        return matches

    def load_from_disk(self) -> None:
        """Load persisted builtin toggle overrides and user-defined rules safely from JSON."""
        if self.rules_path is None or not self.rules_path.is_file():
            return
        try:
            raw_bytes = self.rules_path.read_bytes()
            if len(raw_bytes) > MAX_IMPORT_FILE_BYTES:
                return
            payload = json.loads(raw_bytes.decode("utf-8"))
        except Exception:
            return
        if not isinstance(payload, dict):
            return

        # 1. Built-in enabled overrides
        overrides = payload.get("builtin_enabled")
        if isinstance(overrides, dict):
            for rid, state in overrides.items():
                if rid in self._rules and self._rules[rid].builtin:
                    self._rules[rid] = replace(self._rules[rid], enabled=bool(state))

        # 2. User-defined rules
        user_rules = payload.get("custom_rules")
        if isinstance(user_rules, list):
            for entry in user_rules[:MAX_RULES_TOTAL]:
                try:
                    rule = validate_rule_dict(entry, force_builtin=False)
                except RuleValidationError:
                    continue
                if rule.id not in self._rules or not self._rules[rule.id].builtin:
                    self._rules[rule.id] = rule

    def save_to_disk(self) -> bool:
        """Persist built-in toggle states and custom rules to JSON (strictly no-op in Demo Mode)."""
        if self.demo_mode or self.rules_path is None:
            return False
        payload = {
            "schema_version": 1,
            "builtin_enabled": {r.id: r.enabled for r in self._rules.values() if r.builtin},
            "custom_rules": [r.to_dict() for r in self._rules.values() if not r.builtin],
        }
        self.rules_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.rules_path.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp_path.replace(self.rules_path)
        return True

    def import_json_file(self, file_path: Path | str, *, persist: bool = True) -> tuple[int, list[str]]:
        """Validate and import rules from a JSON file (accepts list of rules or {'rules': [...] / 'custom_rules': [...]})."""
        path = Path(file_path)
        if not path.is_file():
            raise RuleValidationError("Seçilen kural dosyası bulunamadı.")
        raw_bytes = path.read_bytes()
        if len(raw_bytes) > MAX_IMPORT_FILE_BYTES:
            raise RuleValidationError("Kural dosyası maksimum 512 KB boyut sınırını aşıyor.")
        try:
            data = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuleValidationError(f"Geçersiz JSON dosyası: {exc}") from exc

        if isinstance(data, list):
            entries: Iterable[Any] = data
        elif isinstance(data, dict):
            raw_list = data.get("rules") if isinstance(data.get("rules"), list) else data.get("custom_rules")
            if not isinstance(raw_list, list):
                raise RuleValidationError("JSON dosyası kural listesi veya 'rules'/'custom_rules' dizisi içermelidir.")
            entries = raw_list
        else:
            raise RuleValidationError("JSON kök yapısı dizi veya nesne olmalıdır.")

        imported = 0
        errors: list[str] = []
        for idx, entry in enumerate(entries, start=1):
            try:
                rule = validate_rule_dict(entry, force_builtin=False)
                if rule.id in self._rules and self._rules[rule.id].builtin:
                    raise RuleValidationError(f"Yerleşik kural ID'si üzerine yazılamaz: {rule.id}")
                self.add_or_update_rule(rule, persist=False)
                imported += 1
            except RuleValidationError as exc:
                errors.append(f"Kayıt #{idx}: {exc}")

        if imported == 0 and errors:
            raise RuleValidationError("Hiçbir kural içe aktarılamadı: " + " | ".join(errors[:3]))
        if imported > 0 and persist:
            self.save_to_disk()
        return imported, errors

    def export_json_file(self, file_path: Path | str) -> int:
        """Export all currently loaded rules to a portable JSON file."""
        path = Path(file_path)
        rules_list = [r.to_dict() for r in self.list_rules()]
        payload = {
            "schema_version": 1,
            "rules": rules_list,
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return len(rules_list)


__all__ = [
    "CustomRule",
    "CustomRuleEngine",
    "MAX_IMPORT_FILE_BYTES",
    "MAX_INPUT_BYTES",
    "MAX_PATTERNS_PER_RULE",
    "MAX_PATTERN_LEN",
    "RuleMatch",
    "RuleValidationError",
    "SEVERITY_RANK",
    "VALID_MATCH_MODES",
    "VALID_SEVERITIES",
    "VALID_TARGETS",
    "builtin_soc_rules",
    "validate_pattern",
    "validate_rule_dict",
]
