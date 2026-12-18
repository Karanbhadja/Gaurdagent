"""Configuration settings and defaults for GuardAgent middleware."""

from __future__ import annotations

from typing import List, Optional
from pydantic import BaseModel, Field


class GuardAgentConfig(BaseModel):
    """Global configuration for GuardAgent security framework."""

    # Risk thresholds
    block_threshold: float = Field(
        default=0.60,
        ge=0.0,
        le=1.0,
        description="Risk score above which requests are strictly blocked"
    )
    warn_threshold: float = Field(
        default=0.35,
        ge=0.0,
        le=1.0,
        description="Risk score above which security warnings are logged"
    )

    # Sandbox execution constraints
    sandbox_timeout_seconds: float = Field(
        default=2.0,
        gt=0.0,
        description="Hard maximum execution timeout in seconds"
    )
    sandbox_memory_limit: str = Field(
        default="128m",
        description="Docker memory limit for ephemeral containers"
    )
    sandbox_cpus: float = Field(
        default=0.5,
        description="Docker CPU quota limit"
    )
    sandbox_network_disabled: bool = Field(
        default=True,
        description="Disable all networking inside Docker container (--network none)"
    )
    sandbox_image: str = Field(
        default="guardagent-sandbox:latest",
        description="Docker image tag used for isolated execution"
    )

    # Guardrail features
    enable_prompt_guard: bool = Field(
        default=True,
        description="Enable regex and heuristic prompt injection detection"
    )
    enable_pii_sanitizer: bool = Field(
        default=True,
        description="Enable redaction of PII, API tokens, and secret keys"
    )
    enable_tool_guard: bool = Field(
        default=True,
        description="Enable pre-execution tool parameter validation"
    )
    enable_audit_logging: bool = Field(
        default=True,
        description="Log detailed security events and audit trails"
    )

    # Tool policy allowlists
    allowed_tools: List[str] = Field(
        default_factory=lambda: ["python_sandbox", "calculator", "safe_search", "safe_file_read"]
    )
    audit_log_path: Optional[str] = Field(
        default=None,
        description="Optional file path to persist structured JSON audit logs"
    )
    audit_db_path: Optional[str] = Field(
        default=None,
        description="Optional SQLite file path to persist the request audit log"
    )
