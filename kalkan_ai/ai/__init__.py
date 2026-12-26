"""Local-only LM Studio AI engine, prompt templates, and schema validators."""
from __future__ import annotations

from kalkan_ai.ai.local_llm import InferenceMetrics, LocalLMStudioClient
from kalkan_ai.ai.model_orchestrator import (
    ContextBudgetProfile,
    InferenceTelemetrySample,
    LocalModelOrchestrator,
    resolve_context_budget_profile,
)
from kalkan_ai.ai.prompt_manager import (
    SOC_ASSISTANT_SCHEMA_HINT,
    SOC_SYSTEM_PROMPT,
    build_cve_prompt,
    build_event_log_summary_prompt,
    build_json_repair_prompt,
    build_phishing_prompt,
    build_soc_assistant_prompt,
)
from kalkan_ai.ai.response_validator import (
    PhishingResult,
    SocAssistantResponse,
    VulnerabilitySummary,
    clean_json,
    validate_chat_content,
)
from kalkan_ai.ai.soc_assistant import (
    SocAssistant,
    SocAssistantAnswer,
    SocReadOnlyToolbox,
)
from kalkan_ai.ai.staged_summarizer import (
    StagedInputDigest,
    compact_grounded_context,
    condense_long_soc_input,
)

__all__ = [
    "InferenceMetrics",
    "LocalLMStudioClient",
    "ContextBudgetProfile",
    "InferenceTelemetrySample",
    "LocalModelOrchestrator",
    "resolve_context_budget_profile",
    "StagedInputDigest",
    "compact_grounded_context",
    "condense_long_soc_input",
    "SOC_SYSTEM_PROMPT",
    "SOC_ASSISTANT_SCHEMA_HINT",
    "build_phishing_prompt",
    "build_cve_prompt",
    "build_event_log_summary_prompt",
    "build_soc_assistant_prompt",
    "build_event_log_summary_prompt",
    "build_json_repair_prompt",
    "PhishingResult",
    "VulnerabilitySummary",
    "SocAssistantResponse",
    "clean_json",
    "validate_chat_content",
    "SocReadOnlyToolbox",
    "SocAssistantAnswer",
    "SocAssistant",
]
