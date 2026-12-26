"""Sigma-Lite Rule Studio service for CRUD, validation, and safe dry-run testing (PAKET 5B).

Security invariants:
- Strictly declarative rule schema (`CustomRuleEngine`); zero `eval`, `exec`, `compile`, or unsafe `yaml.load`.
- Zero OS/network/DDL imports inside `kalkan_ai/services/`.
- Demo Mode isolation inherited directly from `CustomRuleEngine` (`demo_mode=True` stays memory-only).
"""
from __future__ import annotations

from typing import Any

from kalkan_ai.rules.custom_rule_engine import (
    CustomRule,
    CustomRuleEngine,
    DryRunResult,
    RuleValidationError,
    validate_rule_dict,
)


class RuleStudioService:
    """High-level service layer for creating, editing, deleting, toggling, and dry-running Sigma-Lite rules."""

    def __init__(self, rule_engine: CustomRuleEngine):
        self.rule_engine = rule_engine

    def list_rules(self, *, target: str | None = None) -> list[CustomRule]:
        return self.rule_engine.list_rules(target=target)

    def get_rule(self, rule_id: str) -> CustomRule | None:
        return self.rule_engine.get_rule(rule_id)

    def validate_rule(self, raw_rule: dict[str, Any]) -> CustomRule:
        return validate_rule_dict(raw_rule, force_builtin=False)

    def save_rule(self, raw_rule: dict[str, Any] | CustomRule, *, persist: bool = True) -> CustomRule:
        return self.rule_engine.add_or_update_rule(raw_rule, persist=persist)

    def delete_rule(self, rule_id: str, *, persist: bool = True) -> bool:
        return self.rule_engine.delete_rule(rule_id, persist=persist)

    def set_enabled(self, rule_id: str, enabled: bool, *, persist: bool = True) -> CustomRule:
        return self.rule_engine.set_rule_enabled(rule_id, enabled, persist=persist)

    def dry_run(
        self,
        rule_or_id: str | dict[str, Any] | CustomRule,
        sample_text: str,
        *,
        timeout_ms: int = 250,
    ) -> DryRunResult:
        if isinstance(rule_or_id, str):
            existing = self.rule_engine.get_rule(rule_or_id)
            if existing is None:
                raise RuleValidationError(f"Dry-run için kural bulunamadı: {rule_or_id}")
            target_rule: dict[str, Any] | CustomRule = existing
        else:
            target_rule = rule_or_id
        return self.rule_engine.dry_run_rule(target_rule, sample_text, timeout_ms=timeout_ms)


__all__ = [
    "CustomRule",
    "DryRunResult",
    "RuleStudioService",
    "RuleValidationError",
]
