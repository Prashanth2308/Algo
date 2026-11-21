"""
AlgoSafe — privacy_engine/allowlist.py
Defines the explicit telemetry allowlist and field specification.

Security Invariant:
Any field not explicitly listed in APPROVED_TELEMETRY_FIELDS is
unconditionally rejected. Arbitrary dictionaries or unexpected
nested keys cannot pass through this boundary.
"""

from dataclasses import dataclass
from typing import Set, Dict, Type, Tuple, Any


@dataclass(frozen=True)
class FieldSpec:
    name: str
    expected_types: Tuple[Type, ...]
    min_value: Optional[float] = None
    max_value: Optional[float] = None
    is_string: bool = False
    is_numeric: bool = False
    is_integer_counter: bool = False
    is_timestamp: bool = False


# Sensible maximum upper bounds for counter and rate fields (defense against overflow and memory exhaustion)
MAX_SENSIBLE_BYTE_COUNTER = 10**18  # 1 Exabyte
MAX_SENSIBLE_RATE = 10**12          # 1 TB/sec
MAX_SENSIBLE_UPTIME = 10**9         # ~31 years

APPROVED_FIELD_SPECS: Dict[str, FieldSpec] = {
    "timestamp": FieldSpec(
        name="timestamp",
        expected_types=(str,),
        is_timestamp=True,
    ),
    "hostname": FieldSpec(
        name="hostname",
        expected_types=(str,),
        is_string=True,
    ),
    "os_info": FieldSpec(
        name="os_info",
        expected_types=(str,),
        is_string=True,
    ),
    "cpu_percent": FieldSpec(
        name="cpu_percent",
        expected_types=(int, float),
        min_value=0.0,
        max_value=100.0,
        is_numeric=True,
    ),
    "ram_percent": FieldSpec(
        name="ram_percent",
        expected_types=(int, float),
        min_value=0.0,
        max_value=100.0,
        is_numeric=True,
    ),
    "disk_percent": FieldSpec(
        name="disk_percent",
        expected_types=(int, float),
        min_value=0.0,
        max_value=100.0,
        is_numeric=True,
    ),
    "net_bytes_sent": FieldSpec(
        name="net_bytes_sent",
        expected_types=(int,),
        min_value=0,
        max_value=MAX_SENSIBLE_BYTE_COUNTER,
        is_numeric=True,
        is_integer_counter=True,
    ),
    "net_bytes_recv": FieldSpec(
        name="net_bytes_recv",
        expected_types=(int,),
        min_value=0,
        max_value=MAX_SENSIBLE_BYTE_COUNTER,
        is_numeric=True,
        is_integer_counter=True,
    ),
    "net_upload_rate": FieldSpec(
        name="net_upload_rate",
        expected_types=(int, float),
        min_value=0.0,
        max_value=MAX_SENSIBLE_RATE,
        is_numeric=True,
    ),
    "net_download_rate": FieldSpec(
        name="net_download_rate",
        expected_types=(int, float),
        min_value=0.0,
        max_value=MAX_SENSIBLE_RATE,
        is_numeric=True,
    ),
    "uptime_seconds": FieldSpec(
        name="uptime_seconds",
        expected_types=(int, float),
        min_value=0.0,
        max_value=MAX_SENSIBLE_UPTIME,
        is_numeric=True,
    ),
}

APPROVED_TELEMETRY_FIELDS: Set[str] = set(APPROVED_FIELD_SPECS.keys())
