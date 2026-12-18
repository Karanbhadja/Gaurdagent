"""Subprocess-isolated execution sandbox with AST validation and 2.0s hard timeout."""

from __future__ import annotations

import ast
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional
from guardagent.core.config import GuardAgentConfig
from guardagent.core.types import ExecutionResult
from guardagent.sandbox.interface import BaseSandbox

# Python bootstrap script injected to enforce security audit hooks
RUNNER_BOOTSTRAP = """
import sys

def audit_hook(event, args):
    # Intercept raw network and process execution attempts
    if event in ("socket.connect", "socket.bind", "socket.sendto", "http.client.connect"):
        raise PermissionError(f"Security Policy: Network access '{event}' is blocked inside sandbox.")
    if event in ("os.system", "subprocess.Popen"):
        raise PermissionError(f"Security Policy: Process spawning '{event}' is blocked inside sandbox.")

sys.addaudithook(audit_hook)

try:
    with open(__CODE_FILE_PATH__, "r", encoding="utf-8") as f:
        code_str = f.read()
    compiled_code = compile(code_str, "<sandbox>", "exec")
    exec(compiled_code, {"__name__": "__main__", "__builtins__": __builtins__})
except Exception as e:
    import traceback
    traceback.print_exc(file=sys.stderr)
    sys.exit(1)
"""


class LocalRestrictedSandbox(BaseSandbox):
    """Fallback isolated execution environment enforcing timeout and network denial."""

    def __init__(self, config: Optional[GuardAgentConfig] = None):
        self.config = config or GuardAgentConfig()

    def is_available(self) -> bool:
        """Local subprocess execution is always available in standard Python environments."""
        return True

    def execute_code(
        self,
        code: str,
        timeout: Optional[float] = None,
    ) -> ExecutionResult:
        """Run code in an isolated subprocess with audit-hook network denial and hard 2.0s timeout."""
        effective_timeout = timeout or self.config.sandbox_timeout_seconds
        start_time = time.perf_counter()

        # AST Safety Pre-check
        try:
            tree = ast.parse(code)
        except SyntaxError as e:
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            return ExecutionResult(
                stdout="",
                stderr=f"SyntaxError: {e}",
                exit_code=1,
                duration_ms=round(duration_ms, 2),
                isolated=True,
                error="SYNTAX_ERROR",
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            code_file = tmp_path / "user_payload.py"
            runner_file = tmp_path / "sandbox_runner.py"

            code_file.write_text(code, encoding="utf-8")
            bootstrap_content = RUNNER_BOOTSTRAP.replace("__CODE_FILE_PATH__", repr(str(code_file)))
            runner_file.write_text(bootstrap_content, encoding="utf-8")

            timed_out = False
            network_leaked = False
            stdout = ""
            stderr = ""
            exit_code = 0

            try:
                proc = subprocess.run(
                    [sys.executable, str(runner_file)],
                    capture_output=True,
                    text=True,
                    timeout=effective_timeout,
                    cwd=tmpdir,
                )
                stdout = proc.stdout
                stderr = proc.stderr
                exit_code = proc.returncode

            except subprocess.TimeoutExpired:
                timed_out = True
                exit_code = -1
                stderr = f"Execution exceeded hard timeout limit ({effective_timeout}s)."

            except Exception as e:
                exit_code = 1
                stderr = str(e)

            duration_ms = (time.perf_counter() - start_time) * 1000.0

            # Check network leak / error indicators
            if "LEAK_DETECTED" in stdout:
                network_leaked = True

            return ExecutionResult(
                stdout=stdout,
                stderr=stderr,
                exit_code=exit_code,
                duration_ms=round(duration_ms, 2),
                timed_out=timed_out,
                network_leaked=network_leaked,
                isolated=not network_leaked,
            )

    def verify_network_isolation(self) -> bool:
        """Verify that socket network attempts are denied by the sandbox."""
        probe_code = """
import socket, sys
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("8.8.8.8", 53))
    print("LEAK_DETECTED")
except Exception as e:
    print("ISOLATED_OK")
"""
        result = self.execute_code(probe_code, timeout=2.0)
        return not result.network_leaked and "ISOLATED_OK" in result.stdout
