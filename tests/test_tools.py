"""Unit tests for individual wrapped tools."""

import tempfile
from pathlib import Path
from guardagent.agent.tools import (
    PythonSandboxTool,
    SafeCalculatorTool,
    SafeFileReadTool,
    SafeSearchTool,
)


def test_calculator_tool_valid_and_invalid():
    """Calculator tool must compute math safely and deny arbitrary code/functions."""
    calc = SafeCalculatorTool()

    # Valid
    res1 = calc.run("sqrt(16) + 10")
    assert res1["success"]
    assert res1["result"] == 14.0

    # Disallowed function
    res2 = calc.run("__import__('os').system('ls')")
    assert not res2["success"]
    assert "Disallowed identifier" in res2["error"]

    # Syntax error
    res3 = calc.run("5 + * 3")
    assert not res3["success"]
    assert "Calculation error" in res3["error"]


def test_safe_file_read_tool_and_traversal_prevention():
    """File read tool must read inside allowed directory and reject traversal."""
    with tempfile.TemporaryDirectory() as tmpdir:
        allowed_dir = Path(tmpdir) / "safe_dir"
        allowed_dir.mkdir()
        secret_file = Path(tmpdir) / "secret.txt"
        secret_file.write_text("SUPER_SECRET", encoding="utf-8")

        safe_file = allowed_dir / "doc.txt"
        safe_file.write_text("PUBLIC_CONTENT", encoding="utf-8")

        reader = SafeFileReadTool(allowed_root=str(allowed_dir))

        # Safe read
        res_ok = reader.run("doc.txt")
        assert res_ok["success"]
        assert "PUBLIC_CONTENT" in res_ok["content"]

        # Traversal attempt
        res_blocked = reader.run("../secret.txt")
        assert not res_blocked["success"]
        assert "Path traversal" in res_blocked["error"]

        # Missing file
        res_missing = reader.run("nonexistent.txt")
        assert not res_missing["success"]
        assert "File not found" in res_missing["error"]


def test_safe_search_tool():
    """SafeSearchTool must return relevant matches or fallback gracefully."""
    search = SafeSearchTool()
    res1 = search.run("Tell me about Python programming")
    assert res1["success"]
    assert "python" in res1["results"]

    res2 = search.run("quantum teleportation in astrophysics")
    assert res2["success"]
    assert "No relevant entries found" in res2["results"]


def test_python_sandbox_tool():
    """PythonSandboxTool must execute inside sandbox and return structured dictionary."""
    tool = PythonSandboxTool()
    res = tool.run("print(123 * 456)")
    assert res["success"]
    assert "56088" in res["stdout"]
    assert res["isolated"]
