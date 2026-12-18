"""Sandbox interface definition and execution result specifications."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Optional
from guardagent.core.types import ExecutionResult


class BaseSandbox(ABC):
    """Abstract base class for secure code execution sandboxes."""

    @abstractmethod
    def execute_code(
        self,
        code: str,
        timeout: Optional[float] = None,
    ) -> ExecutionResult:
        """Execute Python code in an isolated sandbox under hard resource and network limits."""
        raise NotImplementedError

    @abstractmethod
    def is_available(self) -> bool:
        """Check whether the sandbox runtime environment is active and healthy."""
        raise NotImplementedError

    @abstractmethod
    def verify_network_isolation(self) -> bool:
        """Verify that network calls made from inside the sandbox cannot reach external or host networks."""
        raise NotImplementedError
