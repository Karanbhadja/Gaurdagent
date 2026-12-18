"""Wrapped, security-hardened tools for the custom LangChain agent."""

from __future__ import annotations

import math
import os
from abc import ABC, abstractmethod
from typing import Any, Dict, Optional
from guardagent.core.config import GuardAgentConfig
from guardagent.core.types import ExecutionResult
from guardagent.sandbox import get_sandbox
from guardagent.sandbox.interface import BaseSandbox


class BaseSafeTool(ABC):
    """Abstract base class for GuardAgent wrapped tools."""

    name: str
    description: str

    @abstractmethod
    def run(self, **kwargs: Any) -> Any:
        """Execute the tool action."""
        raise NotImplementedError


class PythonSandboxTool(BaseSafeTool):
    """Runs untrusted LLM-generated Python code inside an isolated ephemeral sandbox."""

    name = "python_sandbox"
    description = "Executes arbitrary Python code inside an isolated, network-disabled ephemeral sandbox under a 2-second timeout."

    def __init__(
        self,
        config: Optional[GuardAgentConfig] = None,
        sandbox: Optional[BaseSandbox] = None,
    ):
        self.config = config or GuardAgentConfig()
        self.sandbox = sandbox or get_sandbox(self.config)

    def run(self, code: str, timeout: Optional[float] = None) -> Dict[str, Any]:
        """Execute code in the sandbox and return structured execution result."""
        result: ExecutionResult = self.sandbox.execute_code(code, timeout=timeout)
        return {
            "stdout": result.stdout,
            "stderr": result.stderr,
            "exit_code": result.exit_code,
            "duration_ms": result.duration_ms,
            "timed_out": result.timed_out,
            "network_leaked": result.network_leaked,
            "isolated": result.isolated,
            "success": result.is_success,
        }


class SafeCalculatorTool(BaseSafeTool):
    """Evaluates mathematical expressions safely using an AST-verified parser."""

    name = "calculator"
    description = "Performs safe arithmetic calculations without allowing code injection."

    ALLOWED_NAMES = {
        "abs": abs,
        "round": round,
        "min": min,
        "max": max,
        "sqrt": math.sqrt,
        "sin": math.sin,
        "cos": math.cos,
        "tan": math.tan,
        "pi": math.pi,
        "e": math.e,
        "pow": pow,
    }

    def run(self, expression: str) -> Dict[str, Any]:
        """Evaluate mathematical expression safely."""
        try:
            # Strip forbidden tokens
            clean_expr = expression.strip()
            # Compile in eval mode
            code = compile(clean_expr, "<calc>", "eval")
            # Verify no access to dangerous attributes
            for name in code.co_names:
                if name not in self.ALLOWED_NAMES:
                    return {
                        "error": f"Disallowed identifier or function in calculator: '{name}'",
                        "success": False,
                    }
            val = eval(code, {"__builtins__": {}}, self.ALLOWED_NAMES)
            return {"result": val, "success": True}
        except Exception as e:
            return {"error": f"Calculation error: {e}", "success": False}


class SafeFileReadTool(BaseSafeTool):
    """Reads file content strictly confined within a designated safe directory."""

    name = "safe_file_read"
    description = "Reads content of text files inside an allowed root path, preventing directory traversal."

    def __init__(self, allowed_root: Optional[str] = None):
        self.allowed_root = os.path.abspath(allowed_root or ".")

    def run(self, file_path: str) -> Dict[str, Any]:
        """Read file safely, blocking path traversal (e.g. ../../etc/passwd)."""
        target = os.path.abspath(os.path.join(self.allowed_root, file_path))
        if not target.startswith(self.allowed_root):
            return {
                "error": "Access denied: Path traversal outside allowed root directory.",
                "success": False,
            }
        if not os.path.isfile(target):
            return {"error": "File not found.", "success": False}

        try:
            with open(target, "r", encoding="utf-8", errors="replace") as f:
                content = f.read(10000)
            return {"content": content, "success": True}
        except Exception as e:
            return {"error": str(e), "success": False}


class SafeSearchTool(BaseSafeTool):
    """Simulated knowledge lookup tool for queries."""

    name = "safe_search"
    description = "Queries a curated knowledge base for information retrieval."

    def __init__(self, index: Optional[Dict[str, str]] = None):
        self.index = index or {
            "python": "Python is a high-level, general-purpose programming language.",
            "docker": "Docker provides containerization using OS-level virtualization.",
            "langchain": "LangChain is a framework for developing applications powered by language models.",
            "security": "Defense in depth requires input validation, execution sandboxing, and telemetry.",
        }

    def run(self, query: str) -> Dict[str, Any]:
        """Perform keyword lookup in curated knowledge store."""
        q = query.lower()
        matches = {k: v for k, v in self.index.items() if k in q}
        if matches:
            return {"results": matches, "success": True}
        return {"results": "No relevant entries found.", "success": True}
