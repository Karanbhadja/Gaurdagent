"""Tests for the SQLite results and audit store."""

import sqlite3

from guardagent.benchmarks.run_benchmark import run_benchmark
from guardagent.core.config import GuardAgentConfig
from guardagent.middleware.audit_logger import AuditLoggerMiddleware
from guardagent.storage import GuardAgentStore


def test_benchmark_results_are_saved(tmp_path):
    db = tmp_path / "results.db"
    summary = run_benchmark(verbose=False, db_path=str(db))
    saved = GuardAgentStore(str(db)).fetch_run(summary["run_id"])
    assert saved["run"]["total_attacks"] == summary["total_attacks"]
    assert len(saved["results"]) == summary["total_attacks"]
    assert sum(r["blocked"] for r in saved["results"]) == summary["blocked_attacks"]


def test_audit_events_go_to_sqlite(tmp_path):
    db = tmp_path / "audit.db"
    mw = AuditLoggerMiddleware(GuardAgentConfig(audit_db_path=str(db)))
    mw.on_agent_input("hello", {})
    mw.on_tool_call("calculator", {"expression": "1+1"}, {})
    events = GuardAgentStore(str(db)).fetch_events()
    assert [e["event_type"] for e in events] == ["TOOL_CALL_INITIATED", "AGENT_INPUT_RECEIVED"]
    assert events[0]["data"]["argument_keys"] == ["expression"]


def test_schema_has_three_tables(tmp_path):
    db = tmp_path / "s.db"
    GuardAgentStore(str(db))
    with sqlite3.connect(db) as conn:
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"benchmark_runs", "benchmark_results", "audit_events"} <= names


def test_unknown_run_raises(tmp_path):
    store = GuardAgentStore(str(tmp_path / "x.db"))
    try:
        store.fetch_run(999)
        assert False, "expected KeyError"
    except KeyError:
        pass
