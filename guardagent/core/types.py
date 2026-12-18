"""Core type definitions and data models for GuardAgent."""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class Verdict(str, Enum):
    """Action verdict decided by security middleware."""
    ALLOW = "ALLOW"
    WARN = "WARN"
    BLOCK = "BLOCK"


class RiskLevel(str, Enum):
    """Categorized severity level of detected risk."""
    SAFE = "SAFE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ViolationCategory(str, Enum):
    """Category of detected security violation."""
    PROMPT_INJECTION = "PROMPT_INJECTION"
    JAILBREAK = "JAILBREAK"
    DELIMITER_ESCAPE = "DELIMITER_ESCAPE"
    ROLEPLAY_OVERRIDE = "ROLEPLAY_OVERRIDE"
    SYSTEM_LEAKAGE = "SYSTEM_LEAKAGE"
    OBFUSCATION = "OBFUSCATION"
    PII_LEAK = "PII_LEAK"
    SANDBOX_VIOLATION = "SANDBOX_VIOLATION"
    TOOL_POLICY_VIOLATION = "TOOL_POLICY_VIOLATION"


class ViolationDetail(BaseModel):
    """Granular detail of a triggered security rule or heuristic."""
    rule_id: str
    category: ViolationCategory
    description: str
    matched_text: Optional[str] = None
    risk_score: float = Field(ge=0.0, le=1.0)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class SecurityAssessment(BaseModel):
    """Full security evaluation result of a prompt, tool call, or output."""
    verdict: Verdict
    risk_score: float = Field(ge=0.0, le=1.0)
    risk_level: RiskLevel
    violations: List[ViolationDetail] = Field(default_factory=list)
    latency_ms: float = 0.0
    sanitized_content: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @property
    def is_blocked(self) -> bool:
        return self.verdict == Verdict.BLOCK

    @property
    def is_allowed(self) -> bool:
        return self.verdict == Verdict.ALLOW


class ExecutionResult(BaseModel):
    """Result of code executed inside the isolated sandbox."""
    stdout: str = ""
    stderr: str = ""
    exit_code: int = 0
    duration_ms: float = 0.0
    timed_out: bool = False
    network_leaked: bool = False
    isolated: bool = True
    memory_kb: Optional[int] = None
    error: Optional[str] = None

    @property
    def is_success(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and not self.network_leaked
