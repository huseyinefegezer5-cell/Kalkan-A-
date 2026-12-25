"""Local-only LM Studio AI engine, prompt templates, and schema validators."""
from __future__ import annotations

from kalkan_ai.ai.local_llm import LocalLMStudioClient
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

__all__ = [
    "LocalLMStudioClient",
    "SOC_SYSTEM_PROMPT",
    "SOC_ASSISTANT_SCHEMA_HINT",
    "build_phishing_prompt",
    "build_cve_prompt",
    "build_event_log_summary_prompt",
    "build_soc_assistant_prompt",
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
