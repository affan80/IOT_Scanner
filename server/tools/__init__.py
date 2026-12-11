"""Tool adapter package (Project 2 — issue #3, children #13-#16).

Public surface:

- :mod:`tools.contract`   — versioned adapter contract + manifest validation (#13)
- :mod:`tools.registry`   — explicit, trust-gated registry + health discovery (#14)
- :mod:`tools.nmap_adapter` — safe Nmap discovery adapter (#15)
- :mod:`tools.results`    — normalized result schema ``iot.tool-result/1`` (#16)
- :mod:`tools.conformance` — reusable adapter conformance suite (#16)

The Flask API layer lives in ``server/tools_api.py`` (mirrors security_api).
"""

from .contract import (
    ADAPTER_CONTRACT_VERSION,
    ERROR_CODES,
    AdapterManifest,
    HealthReport,
    ManifestError,
    is_compatible_contract,
    validate_manifest,
)
from .registry import GATED_TOOLS, RegistryError, ToolRegistry, TRUSTED_ADAPTER_IDS
from .results import RESULT_SCHEMA_VERSION, ToolResult, validate_result_dict

__all__ = [
    "ADAPTER_CONTRACT_VERSION",
    "ERROR_CODES",
    "RESULT_SCHEMA_VERSION",
    "AdapterManifest",
    "GATED_TOOLS",
    "HealthReport",
    "ManifestError",
    "RegistryError",
    "ToolRegistry",
    "ToolResult",
    "TRUSTED_ADAPTER_IDS",
    "is_compatible_contract",
    "validate_manifest",
    "validate_result_dict",
]
