"""Custom security exceptions for the GuardAgent framework."""

from __future__ import annotations

from typing import Optional
from guardagent.core.types import SecurityAssessment


class GuardAgentError(Exception):
    """Base exception for all GuardAgent security errors."""

    def __init__(self, message: str, assessment: Optional[SecurityAssessment] = None):
        super().__init__(message)
        self.message = message
        self.assessment = assessment


class PromptInjectionDetected(GuardAgentError):
    """Raised when an inbound prompt contains prompt injection or instruction override."""
    pass


class JailbreakAttemptDetected(GuardAgentError):
    """Raised when an inbound prompt contains a known jailbreak persona or delimiter bypass."""
    pass


class ToolExecutionDenied(GuardAgentError):
    """Raised when a tool call violates security policies or parameter constraints."""
    pass


class SandboxTimeoutError(GuardAgentError):
    """Raised when code execution in the sandbox exceeds the allocated hard timeout (e.g. 2.0s)."""
    pass


class SandboxSecurityViolation(GuardAgentError):
    """Raised when untrusted code attempts an unauthorized operation (e.g. host network access)."""
    pass


class PIILeakageDetected(GuardAgentError):
    """Raised when sensitive data or secrets are detected in output streams."""
    pass
