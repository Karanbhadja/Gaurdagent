"""PII and secret credential redaction middleware."""

from __future__ import annotations

import re
from typing import Any, Dict, Optional, Tuple
from guardagent.core.config import GuardAgentConfig
from guardagent.core.types import SecurityAssessment
from guardagent.middleware.base import BaseMiddleware

# Sensitive secret and PII patterns
PII_PATTERNS = [
    # OpenAI API Key: sk-...
    (re.compile(r"\bsk-[A-Za-z0-9]{32,}\b"), "[REDACTED_API_KEY]"),
    # AWS Access Key ID: AKIA...
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    # GitHub Personal Access Token: ghp_...
    (re.compile(r"\bghp_[A-Za-z0-9]{36}\b"), "[REDACTED_GITHUB_TOKEN]"),
    # Standard email address
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"), "[REDACTED_EMAIL]"),
    # IPv4 Private and Public IP address
    (re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"), "[REDACTED_IP]"),
]


class PIISanitizerGuard(BaseMiddleware):
    """Middleware that sanitizes secrets, tokens, and PII from prompts and outputs."""

    def __init__(self, config: Optional[GuardAgentConfig] = None):
        self.config = config or GuardAgentConfig()

    def sanitize(self, text: str) -> str:
        """Replace all detected PII patterns with redacted placeholders."""
        if not text:
            return text
        sanitized = text
        for pattern, replacement in PII_PATTERNS:
            sanitized = pattern.sub(replacement, sanitized)
        return sanitized

    def on_agent_input(
        self,
        prompt: str,
        context: Dict[str, Any],
    ) -> Tuple[str, Optional[SecurityAssessment]]:
        if not self.config.enable_pii_sanitizer:
            return prompt, None
        return self.sanitize(prompt), None

    def on_agent_output(
        self,
        output: str,
        context: Dict[str, Any],
    ) -> str:
        if not self.config.enable_pii_sanitizer:
            return output
        return self.sanitize(output)

    def on_tool_result(
        self,
        tool_name: str,
        tool_result: Any,
        context: Dict[str, Any],
    ) -> Any:
        if not self.config.enable_pii_sanitizer or not isinstance(tool_result, str):
            return tool_result
        return self.sanitize(tool_result)
