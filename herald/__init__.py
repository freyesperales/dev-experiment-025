"""herald — offline, LLM-free, dependency-free trust & safety auditor for the
A2A (Agent2Agent) AgentCard.

Public API:
    from herald import analyze, load_card, load_context, build_report
"""

from __future__ import annotations

__version__ = "0.1.0"

from .analyzer import analyze
from .loader import HeraldInputError, load_card, load_context
from .model import AgentCard, Finding, Severity, TransportContext
from .report import build_report, render_text, to_json

__all__ = [
    "__version__",
    "analyze",
    "load_card",
    "load_context",
    "build_report",
    "render_text",
    "to_json",
    "AgentCard",
    "Finding",
    "Severity",
    "TransportContext",
    "HeraldInputError",
]
