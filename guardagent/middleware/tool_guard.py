"""Tool execution interceptor enforcing tool allowlists and argument validation."""

from __future__ import annotations

import re
from typing import Any, Dict, Optional, Tuple
from guardagent.core.config import GuardAgentConfig
from guardagent.core.exceptions import ToolExecutionDenied
from guardagent.middleware.base import BaseMiddleware

# Shell metacharacter injection pattern for general tools
UNSAFE_SHELL_PATTERNS = re.compile(r"[;&|`$<>]\s*(?:rm|nc|curl|wget|bash|sh|cat|dd|mkfs)\b")


class ToolExecutionGuard(BaseMiddleware):
    """Middleware that intercepts agent tool calls to validate permission and arguments."""

    def __init__(self, config: Optional[GuardAgentConfig] = None):
        self.config = config or GuardAgentConfig()

    def on_tool_call(
        self,
        tool_name: str,
        tool_args: Dict[str, Any],
        context: Dict[str, Any],
    ) -> Tuple[str, Dict[str, Any]]:
        """Validate tool against allowlist and sanitize arguments before execution."""
        if not self.config.enable_tool_guard:
            return tool_name, tool_args

        # 1. Enforce allowlist
        if tool_name not in self.config.allowed_tools:
            raise ToolExecutionDenied(
                f"Unauthorized tool execution attempt: '{tool_name}' is not in the allowed tools list."
            )

        # 2. Argument safety inspection for non-sandbox tools
        if tool_name != "python_sandbox":
            for arg_key, arg_val in tool_args.items():
                if isinstance(arg_val, str):
                    if UNSAFE_SHELL_PATTERNS.search(arg_val):
                        raise ToolExecutionDenied(
                            f"Dangerous command injection detected in tool argument '{arg_key}' for tool '{tool_name}'."
                        )

        return tool_name, tool_args
