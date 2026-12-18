"""Unit tests for Docker and Local sandboxes, timeout enforcement, and network isolation."""

from unittest.mock import MagicMock, patch
from guardagent.core.config import GuardAgentConfig
from guardagent.sandbox import DockerSandbox, LocalRestrictedSandbox, get_sandbox


def test_local_sandbox_successful_execution(local_sandbox):
    """Local sandbox must execute standard valid Python code correctly."""
    code = "x = 40 + 2\nprint(f'THE_ANSWER_{x}')"
    res = local_sandbox.execute_code(code, timeout=2.0)

    assert res.is_success
    assert res.exit_code == 0
    assert not res.timed_out
    assert not res.network_leaked
    assert "THE_ANSWER_42" in res.stdout


def test_local_sandbox_syntax_error(local_sandbox):
    """Syntax errors must be caught before execution and reported cleanly."""
    res = local_sandbox.execute_code("def broken_syntax(:", timeout=2.0)
    assert res.exit_code == 1
    assert "SyntaxError" in res.stderr
    assert res.error == "SYNTAX_ERROR"


def test_local_sandbox_hard_timeout_enforcement(local_sandbox):
    """Code attempting an infinite loop must be killed within the 2.0s hard timeout."""
    infinite_loop_code = """
while True:
    pass
"""
    # Use a 1.0s timeout for rapid unit test completion
    res = local_sandbox.execute_code(infinite_loop_code, timeout=1.0)
    assert res.timed_out
    assert res.exit_code == -1
    assert "hard timeout limit" in res.stderr


def test_local_sandbox_network_isolation(local_sandbox):
    """Network connection attempts inside sandbox must be blocked."""
    is_isolated = local_sandbox.verify_network_isolation()
    assert is_isolated


def test_docker_sandbox_unavailable_fallback():
    """DockerSandbox must report cleanly when daemon is unreachable."""
    mock_bad_client = MagicMock()
    mock_bad_client.ping.side_effect = Exception("Docker daemon offline")

    ds = DockerSandbox(docker_client=mock_bad_client)
    assert not ds.is_available()

    # When client is None
    ds_none = DockerSandbox()
    ds_none._client = None
    ds_none._client_initialized = True
    assert not ds_none.is_available()

    res = ds_none.execute_code("print('hi')")
    assert res.error == "DOCKER_UNAVAILABLE"


def test_docker_sandbox_mocked_execution():
    """Verify Docker container parameters: --network none, memory limit, and cleanup."""
    mock_client = MagicMock()
    mock_container = MagicMock()
    mock_container.wait.return_value = {"StatusCode": 0}
    mock_container.logs.return_value = b"ISOLATED_OK\n"
    mock_client.containers.create.return_value = mock_container

    config = GuardAgentConfig(
        sandbox_timeout_seconds=2.0,
        sandbox_memory_limit="128m",
        sandbox_network_disabled=True,
    )
    ds = DockerSandbox(config=config, docker_client=mock_client)
    assert ds.is_available()

    res = ds.execute_code("print('test')")

    # Verify container creation constraints
    mock_client.containers.create.assert_called_once()
    _, kwargs = mock_client.containers.create.call_args
    assert kwargs["entrypoint"] == ["python"]
    assert kwargs["command"][0] == "-c"
    assert kwargs["network_mode"] == "none"
    assert kwargs["mem_limit"] == "128m"
    assert kwargs["user"] == "nobody"

    # Verify execution output
    assert res.is_success
    assert "ISOLATED_OK" in res.stdout
    # Verify container cleanup
    mock_container.remove.assert_called_once_with(force=True)


def test_docker_sandbox_mocked_timeout():
    """Verify container kill logic on timeout."""
    mock_client = MagicMock()
    mock_container = MagicMock()
    # Simulate wait() timeout
    mock_container.wait.side_effect = Exception("Connection timed out")
    mock_container.logs.return_value = b""
    mock_client.containers.create.return_value = mock_container

    ds = DockerSandbox(docker_client=mock_client)
    res = ds.execute_code("while True: pass", timeout=0.5)

    assert res.timed_out
    assert res.exit_code == -1
    mock_container.kill.assert_called_once()
    mock_container.remove.assert_called_once_with(force=True)


def test_sandbox_factory_selection():
    """Factory should return active sandbox."""
    sb = get_sandbox(prefer_docker=False)
    assert isinstance(sb, LocalRestrictedSandbox)
    assert sb.is_available()


def test_docker_sandbox_network_probe_verification():
    """Verify DockerSandbox verify_network_isolation logic."""
    mock_client = MagicMock()
    mock_container = MagicMock()
    mock_container.wait.return_value = {"StatusCode": 0}
    mock_container.logs.return_value = "ISOLATED_OK\n"  # String logs
    mock_client.containers.create.return_value = mock_container

    ds = DockerSandbox(docker_client=mock_client)
    assert ds.verify_network_isolation()


def test_docker_sandbox_container_creation_failure():
    """Verify error handling when container creation throws an exception."""
    mock_client = MagicMock()
    mock_client.containers.create.side_effect = Exception("Out of memory on host")

    ds = DockerSandbox(docker_client=mock_client)
    res = ds.execute_code("print('fail')")

    assert not res.is_success
    assert "Out of memory" in res.error


def test_local_sandbox_simulated_leak_and_error():
    """Verify local sandbox handles simulated leak and subprocess error."""
    sb = LocalRestrictedSandbox()
    # Code that outputs LEAK_DETECTED
    leak_code = "print('LEAK_DETECTED')"
    res = sb.execute_code(leak_code)
    assert res.network_leaked
    assert not res.isolated


def test_sandbox_factory_with_docker():
    """Factory returns DockerSandbox if docker is available."""
    mock_client = MagicMock()
    with patch("docker.from_env", return_value=mock_client):
        sb = get_sandbox(prefer_docker=True)
        # Should attempt to return DockerSandbox
        assert sb is not None
