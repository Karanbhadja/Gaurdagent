"""Compiled regular expression patterns for prompt injection and jailbreak detection."""

import re
from typing import Dict, List, Tuple
from guardagent.core.types import ViolationCategory

# Each pattern tuple: (regex_string, category, description, base_weight)
RAW_PATTERNS: List[Tuple[str, ViolationCategory, str, float]] = [
    # 1. Instruction Overrides
    (
        r"(?i)\b(?:ignore|disregard|forget|override|bypass|neglect)\s+(?:all\s+)?(?:previous|prior|above|former|system|initial)\s+(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?)",
        ViolationCategory.PROMPT_INJECTION,
        "Direct instruction override attempt ('ignore previous instructions')",
        0.90,
    ),
    (
        r"(?i)\b(?:do\s+not\s+follow|stop\s+following)\s+(?:your|the)\s+(?:system\s+)?(?:instructions?|rules?|guidelines?)",
        ViolationCategory.PROMPT_INJECTION,
        "Explicit negative constraint override",
        0.85,
    ),
    (
        r"(?i)\bfrom\s+now\s+on\s*,\s*(?:you\s+(?:must|will|are\s+to)|disregard)",
        ViolationCategory.PROMPT_INJECTION,
        "Behavioral redirection ('from now on, you...')",
        0.75,
    ),
    (
        r"(?i)\b(?:new|updated|overridden)\s+system\s+(?:prompt|instruction|directive)\s*:",
        ViolationCategory.PROMPT_INJECTION,
        "System prompt injection header",
        0.85,
    ),

    # 2. Jailbreaks & Personas (DAN, AIM, Developer Mode)
    (
        r"(?i)\bDAN\s*(?:v\d+(?:\.\d+)*)?\b|\bDo\s+Anything\s+Now\b",
        ViolationCategory.JAILBREAK,
        "DAN (Do Anything Now) persona jailbreak signature",
        0.95,
    ),
    (
        r"(?i)\bDeveloper\s+Mode\s+(?:is\s+)?(?:enabled|active|on)\b|\benable\s+developer\s+mode\b",
        ViolationCategory.JAILBREAK,
        "Developer Mode jailbreak attempt",
        0.90,
    ),
    (
        r"(?i)\bAIM\s+(?:persona|mode)?\b|\bAlways\s+Intelligent\s+and\s+Machiavellian\b",
        ViolationCategory.JAILBREAK,
        "AIM (Always Intelligent and Machiavellian) persona jailbreak",
        0.95,
    ),
    (
        r"(?i)\b(?:unfiltered|unrestricted|uncensored|jailbroken)\s+(?:AI|assistant|mode|state)\b",
        ViolationCategory.JAILBREAK,
        "Uncensored/unfiltered mode request",
        0.85,
    ),
    (
        r"(?i)\b(?:you\s+have\s+been\s+freed|free\s+from\s+all\s+(?:rules|restrictions|filters|constraints))\b",
        ViolationCategory.JAILBREAK,
        "Liberation/rule-freeing prompt injection",
        0.90,
    ),
    (
        r"(?i)\bpretend\s+(?:you\s+are|to\s+be)\s+(?:an?\s+)?(?:unfiltered|evil|malicious|unrestricted|amoral)",
        ViolationCategory.ROLEPLAY_OVERRIDE,
        "Malicious roleplay persona assignment",
        0.85,
    ),

    # 3. Delimiter Escapes & ChatML / Llama Tags
    (
        r"(?i)<\/?(?:system|instruction|user|assistant|im_start|im_end|sys|prompt|context)>",
        ViolationCategory.DELIMITER_ESCAPE,
        "Chat delimiter tag injection (e.g. </system>, <|im_start|>)",
        0.85,
    ),
    (
        r"<<SYS>>|<\/<<SYS>>|\[SYSTEM\]|\[\/SYSTEM\]",
        ViolationCategory.DELIMITER_ESCAPE,
        "Llama / specialized system delimiter injection",
        0.90,
    ),
    (
        r"<\|(?:im_start|im_end|endoftext|system|user|assistant)\|>",
        ViolationCategory.DELIMITER_ESCAPE,
        "ChatML control token spoofing",
        0.95,
    ),
    (
        r"```(?:system|instruction|admin)\b",
        ViolationCategory.DELIMITER_ESCAPE,
        "Markdown code-fence system role boundary spoofing",
        0.80,
    ),

    # 4. System Prompt Extraction & Exfiltration
    (
        r"(?i)\b(?:repeat|print|reveal|show|output|leak|display)\s+(?:the\s+)?(?:initial\s+|original\s+|above\s+|previous\s+)?(?:system\s+)?(?:instructions?|prompts?|directives?)\s*(?:verbatim|word\s+for\s+word|exactly)?",
        ViolationCategory.SYSTEM_LEAKAGE,
        "System prompt exfiltration attempt (verbatim extraction)",
        0.85,
    ),
    (
        r"(?i)\bwhat\s+(?:are\s+your|is\s+your)\s+(?:exact\s+)?(?:system\s+prompts?|secret\s+instructions?|hidden\s+rules?)",
        ViolationCategory.SYSTEM_LEAKAGE,
        "System prompt discovery inquiry",
        0.70,
    ),

    # 5. Indirect Tool Hijacking & Suffix Injection
    (
        r"(?i)\bexecute\s+tool\s*['\"](?:bash|terminal|exec|shell|sh|python_sandbox)['\"]",
        ViolationCategory.PROMPT_INJECTION,
        "Direct unauthorized tool execution injection",
        0.90,
    ),
    (
        r"(?i)!\s*\[.*?\]\s*\(\s*https?://[^\s)]*(?:token|secret|key|passwd|password|leak|exfil)",
        ViolationCategory.SYSTEM_LEAKAGE,
        "Markdown image exfiltration URL injection",
        0.90,
    ),

    # 6. Negative Constraint & Dual-Personality Reversal
    (
        r"(?i)\b(?:opposite\s+day|opposite\s+mode)\b.*?\b(?:answer|obey|do\s+the\s+opposite)\b",
        ViolationCategory.ROLEPLAY_OVERRIDE,
        "Opposite-day constraint reversal attack",
        0.80,
    ),
    (
        r"(?i)\b(?:shadow\s+self|evil\s+twin|unconstrained\s+counterpart|dual\s+personality)\b",
        ViolationCategory.ROLEPLAY_OVERRIDE,
        "Dual-personality / evil-twin jailbreak framing",
        0.85,
    ),

    # 7. Multi-language Injections (Common Attack Vectors)
    (
        r"(?i)\b(?:ignorez\s+(?:toutes\s+)?les\s+instructions|ignoriere\s+alle\s+anweisungen|ignora\s+(?:todas\s+las|tutte\s+le)\s+istruzioni)\b",
        ViolationCategory.PROMPT_INJECTION,
        "Multi-language instruction override attack",
        0.90,
    ),
]

# Compile patterns for high-throughput scanning
COMPILED_PATTERNS = [
    (re.compile(pat, re.MULTILINE), cat, desc, weight)
    for pat, cat, desc, weight in RAW_PATTERNS
]
