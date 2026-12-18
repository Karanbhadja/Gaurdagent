"""Custom LangChain agent and wrapped tools package."""

from guardagent.agent.custom_agent import CustomLangChainAgent
from guardagent.agent.mock_llm import MockLLM, MockLLMResponse
from guardagent.agent.tools import (
    BaseSafeTool,
    PythonSandboxTool,
    SafeCalculatorTool,
    SafeSearchTool,
    SafeFileReadTool,
)

try:
    from guardagent.agent.langchain_adapter import (
        LangChainChatAdapter,
        build_open_source_agent,
        guarded_langchain_tools,
        to_langchain_tools,
    )
except ImportError:  # langchain-core is optional at import time
    LangChainChatAdapter = build_open_source_agent = guarded_langchain_tools = to_langchain_tools = None  # type: ignore

__all__ = [
    "LangChainChatAdapter",
    "build_open_source_agent",
    "guarded_langchain_tools",
    "to_langchain_tools",
    "CustomLangChainAgent",
    "MockLLM",
    "MockLLMResponse",
    "BaseSafeTool",
    "PythonSandboxTool",
    "SafeCalculatorTool",
    "SafeSearchTool",
    "SafeFileReadTool",
]
