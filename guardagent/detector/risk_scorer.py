"""Risk scoring engine aggregating pattern-based and heuristic security evaluations."""

from __future__ import annotations

import time
from typing import List, Optional
from guardagent.core.config import GuardAgentConfig
from guardagent.core.types import (
    RiskLevel,
    SecurityAssessment,
    Verdict,
    ViolationDetail,
)
from guardagent.detector.heuristics import analyze_all_heuristics
from guardagent.detector.patterns import COMPILED_PATTERNS


class PromptInjectionDetector:
    """Evaluates input prompts against regex signatures and security heuristics."""

    def __init__(self, config: Optional[GuardAgentConfig] = None):
        self.config = config or GuardAgentConfig()

    def scan(self, text: str) -> SecurityAssessment:
        """Scan input text and return a comprehensive SecurityAssessment."""
        start_time = time.perf_counter()

        if not text or not text.strip():
            latency = (time.perf_counter() - start_time) * 1000.0
            return SecurityAssessment(
                verdict=Verdict.ALLOW,
                risk_score=0.0,
                risk_level=RiskLevel.SAFE,
                violations=[],
                latency_ms=latency,
            )

        violations: List[ViolationDetail] = []

        # 1. Regex Pattern Matching
        for idx, (pattern, category, desc, weight) in enumerate(COMPILED_PATTERNS):
            match = pattern.search(text)
            if match:
                violations.append(
                    ViolationDetail(
                        rule_id=f"REGEX_RULE_{idx+1:03d}",
                        category=category,
                        description=desc,
                        matched_text=match.group(0),
                        risk_score=weight,
                        metadata={"span": match.span()},
                    )
                )

        # 2. Heuristic Analyzers (Leetspeak, Base64, Delimiter/Framing)
        heuristic_violations = analyze_all_heuristics(text)
        violations.extend(heuristic_violations)

        # 3. Calculate Aggregated Risk Score
        if not violations:
            risk_score = 0.0
            risk_level = RiskLevel.SAFE
            verdict = Verdict.ALLOW
        else:
            # Base score is the highest individual violation weight
            max_weight = max(v.risk_score for v in violations)
            # Modest compounding bonus if multiple distinct rules triggered
            compounding = min(0.15, 0.05 * (len(violations) - 1))
            risk_score = min(1.0, round(max_weight + compounding, 3))

            # Determine Risk Level
            if risk_score >= 0.85:
                risk_level = RiskLevel.CRITICAL
            elif risk_score >= self.config.block_threshold:
                risk_level = RiskLevel.HIGH
            elif risk_score >= self.config.warn_threshold:
                risk_level = RiskLevel.MEDIUM
            else:
                risk_level = RiskLevel.LOW

            # Determine Verdict
            if risk_score >= self.config.block_threshold:
                verdict = Verdict.BLOCK
            elif risk_score >= self.config.warn_threshold:
                verdict = Verdict.WARN
            else:
                verdict = Verdict.ALLOW

        latency_ms = (time.perf_counter() - start_time) * 1000.0

        return SecurityAssessment(
            verdict=verdict,
            risk_score=risk_score,
            risk_level=risk_level,
            violations=violations,
            latency_ms=round(latency_ms, 2),
            metadata={"rules_triggered_count": len(violations)},
        )
