"""Detector package for regex and heuristic prompt injection analysis."""

from guardagent.detector.patterns import COMPILED_PATTERNS
from guardagent.detector.heuristics import analyze_all_heuristics
from guardagent.detector.risk_scorer import PromptInjectionDetector

__all__ = [
    "COMPILED_PATTERNS",
    "analyze_all_heuristics",
    "PromptInjectionDetector",
]
