"""GuardAgent – Secure Middleware & Guardrail Framework for Autonomous LLM Agents.

Oct 2026 | Dortmund, Germany
"""

from guardagent.core.types import (
    Verdict,
    RiskLevel,
    SecurityAssessment,
    ExecutionResult,
)
from guardagent.core.config import GuardAgentConfig
from guardagent.core.exceptions import (
    GuardAgentError,
    PromptInjectionDetected,
    JailbreakAttemptDetected,
    ToolExecutionDenied,
    SandboxTimeoutError,
    SandboxSecurityViolation,
    PIILeakageDetected,
)
from guardagent.detector.risk_scorer import PromptInjectionDetector
from guardagent.sandbox import DockerSandbox, LocalRestrictedSandbox, get_sandbox
from guardagent.middleware import (
    BaseMiddleware,
    GuardAgentPipeline,
    PromptGuard,
    ToolExecutionGuard,
    PIISanitizerGuard,
    AuditLoggerMiddleware,
    create_default_pipeline,
)
from guardagent.agent import (
    CustomLangChainAgent,
    MockLLM,
    PythonSandboxTool,
    SafeCalculatorTool,
    SafeSearchTool,
    SafeFileReadTool,
)

__version__ = "0.1.0"

__all__ = [
    "Verdict",
    "RiskLevel",
    "SecurityAssessment",
    "ExecutionResult",
    "GuardAgentConfig",
    "GuardAgentError",
    "PromptInjectionDetected",
    "JailbreakAttemptDetected",
    "ToolExecutionDenied",
    "SandboxTimeoutError",
    "SandboxSecurityViolation",
    "PIILeakageDetected",
    "PromptInjectionDetector",
    "DockerSandbox",
    "LocalRestrictedSandbox",
    "get_sandbox",
    "BaseMiddleware",
    "GuardAgentPipeline",
    "PromptGuard",
    "ToolExecutionGuard",
    "PIISanitizerGuard",
    "AuditLoggerMiddleware",
    "create_default_pipeline",
    "CustomLangChainAgent",
    "MockLLM",
    "PythonSandboxTool",
    "SafeCalculatorTool",
    "SafeSearchTool",
    "SafeFileReadTool",
]
