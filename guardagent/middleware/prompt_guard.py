"""Prompt injection and jailbreak interception middleware."""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple
from guardagent.core.config import GuardAgentConfig
from guardagent.core.types import SecurityAssessment, Verdict
from guardagent.detector.risk_scorer import PromptInjectionDetector
from guardagent.middleware.base import BaseMiddleware


class PromptGuard(BaseMiddleware):
    """Middleware that intercepts prompts and applies regex & heuristic security scanning."""

    def __init__(
        self,
        config: Optional[GuardAgentConfig] = None,
        detector: Optional[PromptInjectionDetector] = None,
    ):
        self.config = config or GuardAgentConfig()
        self.detector = detector or PromptInjectionDetector(self.config)

    def on_agent_input(
        self,
        prompt: str,
        context: Dict[str, Any],
    ) -> Tuple[str, Optional[SecurityAssessment]]:
        """Intercept inbound prompt and compute security risk assessment."""
        if not self.config.enable_prompt_guard:
            return prompt, None

        assessment = self.detector.scan(prompt)
        context["prompt_assessment"] = assessment
        return prompt, assessment
