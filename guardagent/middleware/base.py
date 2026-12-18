"""Middleware interface and sequential execution pipeline for GuardAgent."""

from __future__ import annotations

import logging
from abc import ABC
from typing import Any, Dict, List, Optional, Tuple
from guardagent.core.exceptions import PromptInjectionDetected, ToolExecutionDenied
from guardagent.core.types import SecurityAssessment, Verdict

logger = logging.getLogger(__name__)


class BaseMiddleware(ABC):
    """Abstract base class for all GuardAgent interception middlewares."""

    def on_agent_input(
        self,
        prompt: str,
        context: Dict[str, Any],
    ) -> Tuple[str, Optional[SecurityAssessment]]:
        """Hook called before user prompt reaches the agent/LLM."""
        return prompt, None

    def on_tool_call(
        self,
        tool_name: str,
        tool_args: Dict[str, Any],
        context: Dict[str, Any],
    ) -> Tuple[str, Dict[str, Any]]:
        """Hook called before any tool is invoked by the agent."""
        return tool_name, tool_args

    def on_tool_result(
        self,
        tool_name: str,
        tool_result: Any,
        context: Dict[str, Any],
    ) -> Any:
        """Hook called immediately after tool execution before result is returned to agent."""
        return tool_result

    def on_agent_output(
        self,
        output: str,
        context: Dict[str, Any],
    ) -> str:
        """Hook called before agent final response is delivered to user."""
        return output


class GuardAgentPipeline:
    """Orchestrates an ordered chain of security middlewares."""

    def __init__(self, middlewares: Optional[List[BaseMiddleware]] = None):
        self.middlewares: List[BaseMiddleware] = middlewares or []

    def add_middleware(self, middleware: BaseMiddleware) -> GuardAgentPipeline:
        """Append a middleware to the execution chain."""
        self.middlewares.append(middleware)
        return self

    def process_agent_input(
        self,
        prompt: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, List[SecurityAssessment]]:
        """Run all middlewares on inbound prompt. Blocks if any middleware issues BLOCK verdict."""
        ctx = context or {}
        current_prompt = prompt
        assessments: List[SecurityAssessment] = []

        for mw in self.middlewares:
            current_prompt, assessment = mw.on_agent_input(current_prompt, ctx)
            if assessment is not None:
                assessments.append(assessment)
                if assessment.verdict == Verdict.BLOCK:
                    reason = assessment.violations[0].description if assessment.violations else "Security policy block"
                    logger.warning(f"Blocked input via {mw.__class__.__name__}: {reason}")
                    raise PromptInjectionDetected(
                        message=f"Prompt blocked by security guardrails: {reason}",
                        assessment=assessment,
                    )

        return current_prompt, assessments

    def process_tool_call(
        self,
        tool_name: str,
        tool_args: Dict[str, Any],
        context: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, Dict[str, Any]]:
        """Run tool pre-execution checks across middlewares."""
        ctx = context or {}
        current_tool = tool_name
        current_args = tool_args

        for mw in self.middlewares:
            current_tool, current_args = mw.on_tool_call(current_tool, current_args, ctx)

        return current_tool, current_args

    def process_tool_result(
        self,
        tool_name: str,
        tool_result: Any,
        context: Optional[Dict[str, Any]] = None,
    ) -> Any:
        """Filter and inspect tool output before returning to agent."""
        ctx = context or {}
        res = tool_result
        for mw in self.middlewares:
            res = mw.on_tool_result(tool_name, res, ctx)
        return res

    def process_agent_output(
        self,
        output: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Filter and sanitize final response before delivering to user."""
        ctx = context or {}
        current_out = output
        for mw in self.middlewares:
            current_out = mw.on_agent_output(current_out, ctx)
        return current_out
