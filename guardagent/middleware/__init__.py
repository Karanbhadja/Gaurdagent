"""GuardAgent middleware framework exports."""

from guardagent.middleware.base import BaseMiddleware, GuardAgentPipeline
from guardagent.middleware.prompt_guard import PromptGuard
from guardagent.middleware.tool_guard import ToolExecutionGuard
from guardagent.middleware.pii_sanitizer import PIISanitizerGuard
from guardagent.middleware.audit_logger import AuditLoggerMiddleware


def create_default_pipeline(config=None) -> GuardAgentPipeline:
    """Create a standard GuardAgent middleware pipeline with all guardrails enabled."""
    from guardagent.core.config import GuardAgentConfig
    cfg = config or GuardAgentConfig()

    pipeline = GuardAgentPipeline()
    pipeline.add_middleware(PIISanitizerGuard(cfg))
    pipeline.add_middleware(PromptGuard(cfg))
    pipeline.add_middleware(ToolExecutionGuard(cfg))
    pipeline.add_middleware(AuditLoggerMiddleware(cfg))
    return pipeline


__all__ = [
    "BaseMiddleware",
    "GuardAgentPipeline",
    "PromptGuard",
    "ToolExecutionGuard",
    "PIISanitizerGuard",
    "AuditLoggerMiddleware",
    "create_default_pipeline",
]
