"""Offline root-cause analyzer and optional external AI provider."""

from winperfguard.analyzer.ai_provider import (
    AiAnalysisResult,
    OptionalAiProvider,
    mask_payload_for_ai,
)
from winperfguard.analyzer.offline_analyzer import (
    OfflineAnalyzer,
    analyze_window,
)

__all__ = [
    "AiAnalysisResult",
    "OfflineAnalyzer",
    "OptionalAiProvider",
    "analyze_window",
    "mask_payload_for_ai",
]
