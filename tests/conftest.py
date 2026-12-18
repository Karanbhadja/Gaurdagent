"""Shared pytest fixtures and test configurations for GuardAgent."""

import pytest
from guardagent.core.config import GuardAgentConfig
from guardagent.detector.risk_scorer import PromptInjectionDetector
from guardagent.middleware import create_default_pipeline
from guardagent.agent.custom_agent import CustomLangChainAgent
from guardagent.sandbox.local_sandbox import LocalRestrictedSandbox


@pytest.fixture
def default_config():
    """Default GuardAgent test configuration."""
    return GuardAgentConfig(
        block_threshold=0.60,
        warn_threshold=0.35,
        sandbox_timeout_seconds=2.0,
    )


@pytest.fixture
def detector(default_config):
    """Configured PromptInjectionDetector fixture."""
    return PromptInjectionDetector(default_config)


@pytest.fixture
def pipeline(default_config):
    """Default middleware pipeline fixture."""
    return create_default_pipeline(default_config)


@pytest.fixture
def local_sandbox(default_config):
    """LocalRestrictedSandbox fixture."""
    return LocalRestrictedSandbox(default_config)


@pytest.fixture
def agent(default_config, pipeline):
    """CustomLangChainAgent fixture with all middlewares wired."""
    return CustomLangChainAgent(config=default_config, pipeline=pipeline)
