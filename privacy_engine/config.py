"""
AlgoSafe — privacy_engine/config.py
Configuration options for the Privacy Engine.

Supports configurable identity masking (exclusion or pseudonymization)
for device identity fields (hostname, os_info) to protect against
organizational or device fingerprinting.
"""

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class PrivacyConfig:
    """
    Configuration settings governing the behavior of the Privacy Engine.

    Attributes:
        exclude_hostname: If True, completely omit the hostname from sanitized telemetry.
        pseudonymize_hostname: If True, replace the hostname with a deterministic HMAC-SHA256
                               pseudonym (e.g., 'node-a1b2c3d4e5f60718') rather than raw machine name.
        exclude_os_info: If True, completely omit os_info from sanitized telemetry.
        pseudonymize_os_info: If True, replace detailed os_info with a generic platform family
                              (e.g., 'Linux', 'Windows', 'Darwin').
        pseudonym_salt: Secret salt string used for HMAC-SHA256 device pseudonymization.
                        Never exposed in logs, audit records, or API responses.
        max_string_length: Maximum allowed string length for text fields (defense-in-depth).
    """
    exclude_hostname: bool = False
    pseudonymize_hostname: bool = False
    exclude_os_info: bool = False
    pseudonymize_os_info: bool = False
    pseudonym_salt: str = "algosafe-privacy-default-hmac-salt-secure-key-32b"
    max_string_length: int = 256
