"""Report exporters (HTML, DOCX, PDF, Markdown, AI bundle).

Heavy exporters (``docx``, ``fpdf2``) are intentionally NOT imported at package
import time so importing ``winperfguard.exporter.base`` remains ultra-light.
"""

from winperfguard.exporter.base import (
    RULE_LABELS,
    AnalysisWindow,
    ExecutiveKpis,
    HostProfile,
    IncidentSummary,
    ProcessSummaryItem,
    ReportPayload,
    TimelinePoint,
)

__all__ = [
    "RULE_LABELS",
    "AnalysisWindow",
    "ExecutiveKpis",
    "HostProfile",
    "IncidentSummary",
    "ProcessSummaryItem",
    "ReportPayload",
    "TimelinePoint",
]
