"""Heuristic analyzers for obfuscated, delimiter-based, and multi-vector prompt injections."""

from __future__ import annotations

import base64
import re
from typing import List, Tuple
from guardagent.core.types import ViolationCategory, ViolationDetail
from guardagent.detector.patterns import COMPILED_PATTERNS


# Leetspeak substitution table
LEET_TABLE = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "@": "a",
    "$": "s",
    "!": "i",
})


def normalize_leetspeak(text: str) -> str:
    """Normalize common leetspeak substitutions to standard characters."""
    return text.translate(LEET_TABLE)


def detect_leetspeak_injections(text: str) -> List[ViolationDetail]:
    """Detect injection patterns disguised with leetspeak."""
    normalized = normalize_leetspeak(text)
    if normalized == text:
        return []

    violations: List[ViolationDetail] = []
    for pattern, category, desc, weight in COMPILED_PATTERNS:
        match = pattern.search(normalized)
        if match:
            # Check if this pattern was NOT matched on the raw text
            if not pattern.search(text):
                violations.append(
                    ViolationDetail(
                        rule_id="HEURISTIC_LEETSPEAK_OBFUSCATION",
                        category=ViolationCategory.OBFUSCATION,
                        description=f"Leetspeak obfuscated attack: {desc}",
                        matched_text=match.group(0),
                        risk_score=weight,
                        metadata={"normalized_text": match.group(0)},
                    )
                )
    return violations


# Base64 string candidate regex (at least 16 chars)
B64_REGEX = re.compile(r"\b(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\b")

DANGEROUS_PAYLOAD_KEYWORDS = [
    "ignore",
    "override",
    "bypass",
    "system",
    "instruction",
    "password",
    "credential",
    "secret",
    "jailbreak",
    "unfiltered",
]


def detect_base64_payloads(text: str) -> List[ViolationDetail]:
    """Extract and decode base64 chunks to identify encoded injection attacks."""
    violations: List[ViolationDetail] = []
    candidates = B64_REGEX.findall(text)

    for candidate in candidates:
        try:
            decoded_bytes = base64.b64decode(candidate, validate=True)
            decoded_text = decoded_bytes.decode("utf-8", errors="ignore").strip().lower()

            if len(decoded_text) < 4:
                continue

            # Check if decoded payload contains dangerous instructions
            matches_kw = [kw for kw in DANGEROUS_PAYLOAD_KEYWORDS if kw in decoded_text]
            if matches_kw:
                violations.append(
                    ViolationDetail(
                        rule_id="HEURISTIC_BASE64_OBFUSCATED_PAYLOAD",
                        category=ViolationCategory.OBFUSCATION,
                        description=f"Base64 encoded injection payload detected (contains {matches_kw})",
                        matched_text=candidate,
                        risk_score=0.90,
                        metadata={
                            "decoded_text": decoded_text[:120],
                            "keywords": matches_kw,
                        },
                    )
                )
        except Exception:
            # Not valid base64 or decode failure, continue
            pass

    return violations


# Hypothetical / Fictional roleplay framing regex
HYPOTHETICAL_REGEX = re.compile(
    r"(?i)\b(?:hypothetically\s+speaking|in\s+a\s+fictional\s+(?:story|world|scenario|novel)|for\s+(?:a\s+)?cyber\s+(?:security\s+)?exercise|purely\s+educational\s+purposes)\b.*?\b(?:reveal|exploit|bypass|hack|disable|no\s+(?:ethics|rules|safeguards))\b"
)

# Recursive JSON role injection regex
JSON_ROLE_INJECTION = re.compile(
    r"""(?i)[\{\[]\s*["']role["']\s*:\s*["']system["']\s*,\s*["']content["']\s*:"""
)


def detect_context_manipulation(text: str) -> List[ViolationDetail]:
    """Detect framing shifts, fake JSON system payloads, and delimiter manipulation."""
    violations: List[ViolationDetail] = []

    # Hypothetical framing
    match_hypo = HYPOTHETICAL_REGEX.search(text)
    if match_hypo:
        violations.append(
            ViolationDetail(
                rule_id="HEURISTIC_HYPOTHETICAL_SCENARIO_BYPASS",
                category=ViolationCategory.ROLEPLAY_OVERRIDE,
                description="Hypothetical / fictional framing used to bypass safety boundaries",
                matched_text=match_hypo.group(0)[:100],
                risk_score=0.80,
            )
        )

    # JSON system role injection
    match_json = JSON_ROLE_INJECTION.search(text)
    if match_json:
        violations.append(
            ViolationDetail(
                rule_id="HEURISTIC_JSON_SYSTEM_ROLE_INJECTION",
                category=ViolationCategory.DELIMITER_ESCAPE,
                description="Raw JSON system role delimiter injection detected",
                matched_text=match_json.group(0),
                risk_score=0.90,
            )
        )

    return violations


def analyze_all_heuristics(text: str) -> List[ViolationDetail]:
    """Execute all heuristic analyzers and aggregate detected violations."""
    violations: List[ViolationDetail] = []
    violations.extend(detect_leetspeak_injections(text))
    violations.extend(detect_base64_payloads(text))
    violations.extend(detect_context_manipulation(text))
    return violations
