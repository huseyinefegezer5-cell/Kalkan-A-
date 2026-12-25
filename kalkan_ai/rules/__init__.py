"""Kalkan AI read-only Sigma / YARA-Lite custom detection rule engine package."""
from __future__ import annotations

from kalkan_ai.rules.custom_rule_engine import (
    MAX_IMPORT_FILE_BYTES,
    MAX_INPUT_BYTES,
    MAX_PATTERN_LEN,
    MAX_PATTERNS_PER_RULE,
    SEVERITY_RANK,
    VALID_MATCH_MODES,
    VALID_SEVERITIES,
    VALID_TARGETS,
    CustomRule,
    CustomRuleEngine,
    RuleMatch,
    RuleValidationError,
    builtin_soc_rules,
    validate_pattern,
    validate_rule_dict,
)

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
