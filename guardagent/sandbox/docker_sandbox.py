"""Ephemeral, network-disabled Docker container execution sandbox."""

from __future__ import annotations

import logging
import time
from typing import Optional
from guardagent.core.config import GuardAgentConfig
from guardagent.core.types import ExecutionResult
from guardagent.sandbox.interface import BaseSandbox

logger = logging.getLogger(__name__)

# Verification probe script testing network isolation
NETWORK_TEST_PROBE = """
import socket, sys
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    s.connect(("8.8.8.8", 53))
    s.close()
    print("LEAK_DETECTED")
    sys.exit(99)
except Exception as e:
    print("ISOLATED_OK")
    sys.exit(0)
"""


class DockerSandbox(BaseSandbox):
    """Executes code inside ephemeral, network-disabled Docker containers with hard timeouts."""

    def __init__(
        self,
        config: Optional[GuardAgentConfig] = None,
        docker_client=None,
    ):
        self.config = config or GuardAgentConfig()
        self._client = docker_client
        self._client_initialized = False

    def _get_client(self):
        """Lazy-initialize Docker client."""
        if self._client is not None:
            return self._client
        if not self._client_initialized:
            try:
                import docker
                self._client = docker.from_env()
            except Exception as e:
                logger.warning(f"Docker daemon not accessible: {e}")
                self._client = None
            self._client_initialized = True
        return self._client

    def is_available(self) -> bool:
        """Return True if Docker daemon is accessible and responding."""
        client = self._get_client()
        if client is None:
            return False
        try:
            client.ping()
            return True
        except Exception:
            return False

    def execute_code(
        self,
        code: str,
        timeout: Optional[float] = None,
    ) -> ExecutionResult:
        """Run code inside an ephemeral container with --network none and hard timeout."""
        effective_timeout = timeout or self.config.sandbox_timeout_seconds
        client = self._get_client()

        if client is None:
            return ExecutionResult(
                stdout="",
                stderr="Docker daemon is not available on this host.",
                exit_code=1,
                isolated=False,
                error="DOCKER_UNAVAILABLE",
            )

        start_time = time.perf_counter()
        container = None

        # The image entrypoint is already "python", so the command is only the arguments.
        # Passing ["python", "-c", code] ran "python python -c ..." and failed instantly.
        cmd = ["-c", code]

        try:
            # Create container with network disabled and resource caps
            container = client.containers.create(
                image=self.config.sandbox_image,
                entrypoint=["python"],
                command=cmd,
                network_mode="none" if self.config.sandbox_network_disabled else "bridge",
                mem_limit=self.config.sandbox_memory_limit,
                nano_cpus=int(self.config.sandbox_cpus * 1e9),
                user="nobody",
                detach=True,
            )

            container.start()

            # Wait with hard timeout
            timed_out = False
            exit_code = 0
            try:
                result = container.wait(timeout=effective_timeout)
                exit_code = result.get("StatusCode", 0)
            except Exception:
                timed_out = True
                try:
                    container.kill()
                except Exception:
                    pass

            duration_ms = (time.perf_counter() - start_time) * 1000.0

            # Collect logs
            stdout = ""
            stderr = ""
            try:
                logs = container.logs(stdout=True, stderr=True)
                if isinstance(logs, bytes):
                    logs = logs.decode("utf-8", errors="replace")
                stdout = logs
            except Exception:
                pass

            if timed_out:
                stderr = f"Execution exceeded hard timeout limit ({effective_timeout}s)."
                exit_code = -1

            # Check network leak indicator
            network_leaked = "LEAK_DETECTED" in stdout

            return ExecutionResult(
                stdout=stdout,
                stderr=stderr,
                exit_code=exit_code,
                duration_ms=round(duration_ms, 2),
                timed_out=timed_out,
                network_leaked=network_leaked,
                isolated=not network_leaked,
            )

        except Exception as exc:
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            return ExecutionResult(
                stdout="",
                stderr=str(exc),
                exit_code=1,
                duration_ms=round(duration_ms, 2),
                error=f"Container execution error: {exc}",
                isolated=True,
            )
        finally:
            if container is not None:
                try:
                    container.remove(force=True)
                except Exception:
                    pass

    def verify_network_isolation(self) -> bool:
        """Run network probe inside container to verify network access is blocked."""
        result = self.execute_code(NETWORK_TEST_PROBE, timeout=2.0)
        return not result.network_leaked and "ISOLATED_OK" in result.stdout
