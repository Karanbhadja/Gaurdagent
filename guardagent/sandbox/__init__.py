"""Isolated execution sandbox package with Docker and local runtime engines."""

from typing import Optional
from guardagent.core.config import GuardAgentConfig
from guardagent.sandbox.interface import BaseSandbox
from guardagent.sandbox.docker_sandbox import DockerSandbox
from guardagent.sandbox.local_sandbox import LocalRestrictedSandbox


def get_sandbox(
    config: Optional[GuardAgentConfig] = None,
    prefer_docker: bool = True,
) -> BaseSandbox:
    """Return an active execution sandbox, prioritizing Docker with local isolation fallback."""
    cfg = config or GuardAgentConfig()
    if prefer_docker:
        docker_box = DockerSandbox(config=cfg)
        if docker_box.is_available():
            return docker_box
    return LocalRestrictedSandbox(config=cfg)


__all__ = [
    "BaseSandbox",
    "DockerSandbox",
    "LocalRestrictedSandbox",
    "get_sandbox",
]
