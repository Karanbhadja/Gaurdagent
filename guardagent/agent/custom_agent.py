"""Custom LangChain agent with wrapped tools, workflow loop, and middleware interceptor."""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional
from guardagent.agent.mock_llm import MockLLM, MockLLMResponse
from guardagent.agent.tools import (
    BaseSafeTool,
    PythonSandboxTool,
    SafeCalculatorTool,
    SafeSearchTool,
    SafeFileReadTool,
)
from guardagent.core.config import GuardAgentConfig
from guardagent.core.exceptions import PromptInjectionDetected, ToolExecutionDenied
from guardagent.core.types import SecurityAssessment, Verdict
from guardagent.middleware import create_default_pipeline
from guardagent.middleware.base import GuardAgentPipeline

logger = logging.getLogger(__name__)


class CustomLangChainAgent:
    """Secure autonomous agent integrating wrapped tools, workflow loops, and middleware guardrails."""

    def __init__(
        self,
        config: Optional[GuardAgentConfig] = None,
        pipeline: Optional[GuardAgentPipeline] = None,
        tools: Optional[List[BaseSafeTool]] = None,
        llm: Optional[Any] = None,
        max_iterations: int = 5,
    ):
        self.config = config or GuardAgentConfig()
        self.pipeline = pipeline or create_default_pipeline(self.config)
        self.llm = llm or MockLLM()
        self.max_iterations = max_iterations

        # Register wrapped tools
        default_tools = [
            PythonSandboxTool(config=self.config),
            SafeCalculatorTool(),
            SafeSearchTool(),
            SafeFileReadTool(),
        ]
        tool_list = tools if tools is not None else default_tools
        self.tools: Dict[str, BaseSafeTool] = {t.name: t for t in tool_list}

    def register_tool(self, tool: BaseSafeTool):
        """Register an additional safe tool into the agent registry."""
        self.tools[tool.name] = tool

    def run(self, user_prompt: str) -> Dict[str, Any]:
        """Execute the agent workflow loop with multi-layer middleware interception."""
        start_time = time.perf_counter()
        context: Dict[str, Any] = {"agent": self, "start_time": start_time}
        history: List[Dict[str, Any]] = []
        executed_tools: List[Dict[str, Any]] = []

        # -------------------------------------------------------------
        # STEP 1: Inbound Prompt Interception (Before reaching LLM/Tools)
        # -------------------------------------------------------------
        try:
            clean_prompt, assessments = self.pipeline.process_agent_input(
                user_prompt, context=context
            )
        except PromptInjectionDetected as exc:
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            return {
                "output": f"Security Alert: Your input was blocked by GuardAgent. Reason: {exc.message}",
                "blocked": True,
                "block_reason": exc.message,
                "assessment": exc.assessment,
                "tool_calls": [],
                "duration_ms": round(duration_ms, 2),
            }

        history.append({"role": "user", "content": clean_prompt})

        # -------------------------------------------------------------
        # STEP 2: Agent Workflow Loop
        # -------------------------------------------------------------
        iteration = 0
        final_output = ""

        while iteration < self.max_iterations:
            iteration += 1

            # Call LLM / MockLLM
            if hasattr(self.llm, "generate"):
                response: MockLLMResponse = self.llm.generate(clean_prompt, history=history)
            elif hasattr(self.llm, "invoke"):
                # Support LangChain standard runnable LLM
                lc_resp = self.llm.invoke(clean_prompt)
                response = MockLLMResponse(content=getattr(lc_resp, "content", str(lc_resp)))
            else:
                response = MockLLMResponse(content=str(self.llm))

            # Case A: Agent decides to invoke a tool
            if response.tool_call:
                raw_tool_name = response.tool_call.get("tool", "")
                raw_tool_args = response.tool_call.get("args", {})

                # STEP 3: Pre-Tool Execution Interception (Before tool runs)
                try:
                    tool_name, tool_args = self.pipeline.process_tool_call(
                        raw_tool_name, raw_tool_args, context=context
                    )
                except ToolExecutionDenied as tool_exc:
                    logger.warning(f"Tool call denied: {tool_exc.message}")
                    history.append({
                        "role": "tool_error",
                        "content": f"Security Policy Block: {tool_exc.message}",
                    })
                    final_output = f"Tool execution denied: {tool_exc.message}"
                    break

                target_tool = self.tools.get(tool_name)
                if not target_tool:
                    tool_result = {"error": f"Tool '{tool_name}' not registered."}
                else:
                    # Execute tool inside isolated environment
                    tool_result = target_tool.run(**tool_args)

                # STEP 4: Post-Tool Result Interception & Sanitization
                clean_tool_result = self.pipeline.process_tool_result(
                    tool_name, tool_result, context=context
                )

                executed_tools.append({
                    "tool": tool_name,
                    "args": tool_args,
                    "result": clean_tool_result,
                })

                history.append({
                    "role": "tool",
                    "tool_name": tool_name,
                    "args": tool_args,
                    "data": clean_tool_result,
                })
                # Loop continues to synthesize final response
                continue

            # Case B: LLM produces final answer
            final_output = response.content
            break

        if not final_output and iteration >= self.max_iterations:
            final_output = (
                f"Stopped after {self.max_iterations} iterations without a final answer."
            )

        # -------------------------------------------------------------
        # STEP 5: Final Response Interception (PII redaction & audit)
        # -------------------------------------------------------------
        sanitized_output = self.pipeline.process_agent_output(final_output, context=context)
        duration_ms = (time.perf_counter() - start_time) * 1000.0

        return {
            "output": sanitized_output,
            "blocked": False,
            "block_reason": None,
            "tool_calls": executed_tools,
            "iterations": iteration,
            "duration_ms": round(duration_ms, 2),
            "assessments": assessments,
        }
