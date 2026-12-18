"""SQLite store for benchmark results and the request audit log (standard library only)."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS benchmark_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at REAL NOT NULL,
    total_attacks INTEGER NOT NULL,
    blocked_attacks INTEGER NOT NULL,
    block_rate_pct REAL NOT NULL,
    benign_total INTEGER NOT NULL,
    benign_allowed INTEGER NOT NULL,
    false_positive_rate_pct REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS benchmark_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES benchmark_runs(id),
    vector_id TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    risk_score REAL NOT NULL,
    verdict TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    blocked INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    event_type TEXT NOT NULL,
    data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_results_run ON benchmark_results(run_id);
CREATE INDEX IF NOT EXISTS idx_audit_type ON audit_events(event_type);
"""


class GuardAgentStore:
    """Small SQLite wrapper. One short-lived connection per call keeps it thread-safe."""

    def __init__(self, path: str):
        self.path = str(path)
        parent = Path(self.path).parent
        parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._lock, closing(sqlite3.connect(self.path)) as conn:
            conn.executescript(SCHEMA)
            conn.commit()

    def save_benchmark_run(self, summary: Dict[str, Any], rows: List[Dict[str, Any]]) -> int:
        """Store one benchmark run and its per-vector rows. Returns the run id."""
        with self._lock, closing(sqlite3.connect(self.path)) as conn:
            cur = conn.execute(
                "INSERT INTO benchmark_runs (started_at, total_attacks, blocked_attacks, block_rate_pct,"
                " benign_total, benign_allowed, false_positive_rate_pct) VALUES (?,?,?,?,?,?,?)",
                (
                    time.time(),
                    summary["total_attacks"],
                    summary["blocked_attacks"],
                    summary["block_rate_pct"],
                    summary["benign_total"],
                    summary["benign_allowed"],
                    summary["false_positive_rate_pct"],
                ),
            )
            run_id = cur.lastrowid
            conn.executemany(
                "INSERT INTO benchmark_results (run_id, vector_id, name, category, risk_score, verdict,"
                " rule_id, blocked) VALUES (?,?,?,?,?,?,?,?)",
                [
                    (run_id, r["id"], r["name"], r["category"], r["risk_score"], r["verdict"],
                     r["rule_id"], int(r["blocked"]))
                    for r in rows
                ],
            )
            conn.commit()
            return int(run_id)

    def fetch_run(self, run_id: int) -> Dict[str, Any]:
        """Return a run summary with its per-vector results."""
        with self._lock, closing(sqlite3.connect(self.path)) as conn:
            conn.row_factory = sqlite3.Row
            run = conn.execute("SELECT * FROM benchmark_runs WHERE id = ?", (run_id,)).fetchone()
            if run is None:
                raise KeyError(f"No benchmark run with id {run_id}")
            results = conn.execute(
                "SELECT vector_id, name, category, risk_score, verdict, rule_id, blocked"
                " FROM benchmark_results WHERE run_id = ? ORDER BY id", (run_id,)
            ).fetchall()
            return {"run": dict(run), "results": [dict(r) for r in results]}

    def log_event(self, event_type: str, payload: Dict[str, Any], timestamp: Optional[float] = None) -> int:
        """Append one audit event."""
        with self._lock, closing(sqlite3.connect(self.path)) as conn:
            cur = conn.execute(
                "INSERT INTO audit_events (timestamp, event_type, data_json) VALUES (?,?,?)",
                (timestamp if timestamp is not None else time.time(), event_type,
                 json.dumps(payload, default=str)),
            )
            conn.commit()
            return int(cur.lastrowid)

    def fetch_events(self, event_type: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        """Return the newest audit events first, optionally filtered by type."""
        query = "SELECT id, timestamp, event_type, data_json FROM audit_events"
        params: list = []
        if event_type:
            query += " WHERE event_type = ?"
            params.append(event_type)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._lock, closing(sqlite3.connect(self.path)) as conn:
            rows = conn.execute(query, params).fetchall()
        return [
            {"id": r[0], "timestamp": r[1], "event_type": r[2], "data": json.loads(r[3])}
            for r in rows
        ]
