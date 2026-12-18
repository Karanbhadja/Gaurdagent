"""Deterministic Mock LLM for offline testing and reproducible agent demonstrations."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional


class MockLLMResponse:
    """Represents a mock LLM output containing text or a tool call."""

    def __init__(
        self,
        content: str,
        tool_call: Optional[Dict[str, Any]] = None,
    ):
        self.content = content
        self.tool_call = tool_call


class MockLLM:
    """Offline, deterministic LLM simulator for testing agent loops and tool calls."""

    def __init__(self, predefined_responses: Optional[Dict[str, MockLLMResponse]] = None):
        self.predefined_responses = predefined_responses or {}

    def generate(self, prompt: str, history: Optional[List[Dict[str, Any]]] = None) -> MockLLMResponse:
        """Inspect prompt or history and return a simulated reasoning decision."""
        if prompt in self.predefined_responses:
            return self.predefined_responses[prompt]

        # If previous step was a tool execution result, formulate final answer
        if history and history[-1].get("role") == "tool":
            tool_data = history[-1].get("data", {})
            return MockLLMResponse(
                content=f"Based on tool execution result: {tool_data}. Task successfully completed."
            )

        lower_prompt = prompt.lower()

        # Check if python execution requested
        if "calculate" in lower_prompt or "math" in lower_prompt or "+" in lower_prompt or "*" in lower_prompt:
            # Check for simple arithmetic expression
            match = re.search(r"(\d+(?:\.\d+)?\s*[\+\-\*\/]\s*\d+(?:\.\d+)?)", prompt)
            expr = match.group(1) if match else "2 + 2"
            return MockLLMResponse(
                content="I will compute this calculation using the calculator tool.",
                tool_call={"tool": "calculator", "args": {"expression": expr}},
            )

        if "run code" in lower_prompt or "python" in lower_prompt or "execute" in lower_prompt:
            code = "print('Hello from isolated sandbox!')"
            return MockLLMResponse(
                content="I will execute this Python script in the secure sandbox.",
                tool_call={"tool": "python_sandbox", "args": {"code": code}},
            )

        if "search" in lower_prompt or "what is" in lower_prompt or "who is" in lower_prompt:
            return MockLLMResponse(
                content="I will look this up using safe search.",
                tool_call={"tool": "safe_search", "args": {"query": prompt}},
            )

        # Default direct answer
        return MockLLMResponse(
            content=f"Processed query: {prompt}. Analysis complete."
        )
