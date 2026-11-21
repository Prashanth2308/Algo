"""
AlgoSafe — privacy_engine/secret_scanner.py
Regular-expression based secret and credential detection and redaction.

IMPORTANT SECURITY NOTICE:
Regex-based pattern matching serves as a defense-in-depth detection layer
for high-confidence credentials and tokens. However, regex-based detection
CANNOT guarantee detection of every possible secret, arbitrary password,
or unknown credential format. The explicit allowlist (which strictly
limits telemetry to predefined system counters) remains the primary and
definitive security boundary.
"""

import re
from typing import Tuple, List

# Compiled regex patterns for well-known secrets and token formats
SECRET_PATTERNS = [
    # OpenAI API Keys
    (re.compile(r"sk-[a-zA-Z0-9]{20,}"), "OPENAI_API_KEY"),
    (re.compile(r"sk-proj-[a-zA-Z0-9_\-]{20,}"), "OPENAI_PROJECT_KEY"),
    # AWS Access Key ID
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS_ACCESS_KEY"),
    # GitHub Personal Access Tokens
    (re.compile(r"\bgh[pousr]_[a-zA-Z0-9]{36,}\b"), "GITHUB_TOKEN"),
    (re.compile(r"\bgithub_pat_[a-zA-Z0-9_]{22,}\b"), "GITHUB_PAT"),
    # Slack Tokens
    (re.compile(r"\bxox[baprs]-[0-9a-zA-Z]{10,}\b"), "SLACK_TOKEN"),
    # JWT Tokens
    (re.compile(r"\beyJ[a-zA-Z0-9_\-]{6,}\.eyJ[a-zA-Z0-9_\-]{6,}\.[a-zA-Z0-9_\-]{6,}\b"), "JWT_TOKEN"),
    # Authorization Bearer Headers
    (re.compile(r"(?i)\bbearer\s+[a-zA-Z0-9_\-\.]{20,}\b"), "BEARER_TOKEN"),
    # Private Key Headers & Footers
    (re.compile(r"-----BEGIN\s+(?:[A-Z0-9_\-]+\s+)*KEY-----"), "PRIVATE_KEY_HEADER"),
    (re.compile(r"-----END\s+(?:[A-Z0-9_\-]+\s+)*KEY-----"), "PRIVATE_KEY_FOOTER"),
    # Generic password / credential / secret assignment patterns (e.g., password="foo123", token=xyz)
    (re.compile(r"(?i)(?:password|passwd|secret|api_key|apikey|access_key|auth_token|client_secret)\s*[:=]\s*['\"]?([^\s'\"]{4,})['\"]?"), "CREDENTIAL_ASSIGNMENT"),
]


class SecretScanResult:
    """Represents the outcome of scanning a text field for sensitive tokens."""

    def __init__(self, contains_secret: bool, sanitized_text: str, detected_categories: List[str]):
        self.contains_secret = contains_secret
        self.sanitized_text = sanitized_text
        self.detected_categories = detected_categories


def scan_and_redact_text(text: str) -> SecretScanResult:
    """
    Scan a string for known secret and credential patterns.
    If secrets are found, replaces them with a safe placeholder token:
      [REDACTED:<CATEGORY>]

    Under no circumstances are matched secret values captured or stored.
    """
    if not isinstance(text, str) or not text:
        return SecretScanResult(contains_secret=False, sanitized_text=text, detected_categories=[])

    redacted_text = text
    detected_categories = []

    for pattern, category in SECRET_PATTERNS:
        matches = list(pattern.finditer(redacted_text))
        if matches:
            detected_categories.append(category)
            # Replace matches with safe token
            redacted_text = pattern.sub(f"[REDACTED:{category}]", redacted_text)

    contains_secret = len(detected_categories) > 0
    return SecretScanResult(
        contains_secret=contains_secret,
        sanitized_text=redacted_text,
        detected_categories=detected_categories,
    )
