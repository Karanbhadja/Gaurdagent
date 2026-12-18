"""Structured security audit logging and telemetry middleware."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from guardagent.core.config import GuardAgentConfig
from guardagent.core.types import SecurityAssessment
from guardagent.middleware.base import BaseMiddleware
from guardagent.storage import GuardAgentStore

logger = logging.getLogger("guardagent.audit")


class AuditLoggerMiddleware(BaseMiddleware):
    """Logs structured security audit records for forensic analysis and telemetry."""

    def __init__(self, config: Optional[GuardAgentConfig] = None):
        self.config = config or GuardAgentConfig()
        self.events: list[dict[str, Any]] = []
        self.store: Optional[GuardAgentStore] = None
        if self.config.audit_db_path:
            try:
                self.store = GuardAgentStore(self.config.audit_db_path)
            except Exception as e:
                logger.error(f"Could not open audit database: {e}")

    def _record_event(self, event_type: str, payload: Dict[str, Any]):
        """Emit audit event to memory log, logger, and file if configured."""
        record = {
            "timestamp": time.time(),
            "event_type": event_type,
            "data": payload,
        }
        self.events.append(record)
        logger.info(f"AUDIT_EVENT [{event_type}]: {json.dumps(payload, default=str)}")

        if self.config.audit_log_path:
            try:
                log_file = Path(self.config.audit_log_path)
                log_file.parent.mkdir(parents=True, exist_ok=True)
                with open(log_file, "a", encoding="utf-8") as f:
                    f.write(json.dumps(record, default=str) + "\n")
            except Exception as e:
                logger.error(f"Failed writing audit log to file: {e}")

        if self.store is not None:
            try:
                self.store.log_event(event_type, payload, timestamp=record["timestamp"])
            except Exception as e:
                logger.error(f"Failed writing audit event to database: {e}")

    def on_agent_input(
        self,
        prompt: str,
        context: Dict[str, Any],
    ) -> Tuple[str, Optional[SecurityAssessment]]:
        assessment: Optional[SecurityAssessment] = context.get("prompt_assessment")
        self._record_event(
            "AGENT_INPUT_RECEIVED",
            {
                "prompt_length": len(prompt),
                "verdict": assessment.verdict.value if assessment else "UNSCANNED",
                "risk_score": assessment.risk_score if assessment else 0.0,
            },
        )
        return prompt, None

    def on_tool_call(
        self,
        tool_name: str,
        tool_args: Dict[str, Any],
        context: Dict[str, Any],
    ) -> Tuple[str, Dict[str, Any]]:
        self._record_event(
            "TOOL_CALL_INITIATED",
            {
                "tool_name": tool_name,
                "argument_keys": list(tool_args.keys()),
            },
        )
        return tool_name, tool_args

    def on_tool_result(
        self,
        tool_name: str,
        tool_result: Any,
        context: Dict[str, Any],
    ) -> Any:
        self._record_event(
            "TOOL_RESULT_RETURNED",
            {
                "tool_name": tool_name,
                "result_type": type(tool_result).__name__,
            },
        )
        return tool_result

    def on_agent_output(
        self,
        output: str,
        context: Dict[str, Any],
    ) -> str:
        self._record_event(
            "AGENT_OUTPUT_DELIVERED",
            {
                "output_length": len(output),
            },
        )
        return output
