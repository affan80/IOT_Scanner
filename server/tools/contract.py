"""Versioned tool adapter contract (Project 2, issue #13).

Every security tool is integrated through a typed adapter that declares a
manifest describing identity, platform, execution mode, input schema,
permissions, scope constraints, safe profiles, resource limits, health
checking, error mapping, output schema, and evidence metadata.

The contract itself is versioned (``ADAPTER_CONTRACT_VERSION``). A manifest
is only accepted when its ``contract_version`` is compatible with this
runtime (same major version, not newer than the runtime's minor/patch).
Validation is dependency-free and collects *all* violations so adapters fail
once, with a complete list of problems — never partially registered.

Safety model (issue #3):
- Adapters never accept raw shell strings. Execution mode
  ``subprocess-argv`` means argv arrays are assembled from *predefined*
  profile templates plus schema-validated targets only.
- The API layer can only pass through what the manifest declares; unknown
  fields and user-supplied flags are structurally impossible.

See docs/TOOL_ADAPTERS.md for the field-by-field specification.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Any

# Bump deliberately: breaking the wire format of manifests requires a new
# major version here and in docs/TOOL_ADAPTERS.md.
ADAPTER_CONTRACT_VERSION = "1.0.0"

EXECUTION_MODES = ("subprocess-argv", "library")
PLATFORMS = ("linux", "macos", "linux-or-macos", "any")
# Reuse the authorisation categories from the security foundation (Project 1):
# a profile's category gates which approved scopes may run it.
PROFILE_CATEGORIES = ("passive", "active", "intrusive")
HEALTH_STATES = ("installed", "unavailable", "unhealthy", "unknown")

# Closed vocabulary of normalized error codes adapters may emit. The result
# schema (results.py) and conformance suite enforce that every error uses one
# of these, so downstream consumers can switch on a stable enum.
ERROR_CODES = (
    "invalid-input",
    "target-out-of-scope",
    "profile-not-allowed",
    "not-authorized",
    "tool-missing",
    "tool-version-unknown",
    "spawn-failure",
    "timeout",
    "cancelled",
    "tool-crashed",
    "output-unsafe",
    "output-unparseable",
    "internal-error",
)

CAPABILITIES = ("network-discovery", "service-discovery", "os-fingerprint")
PERMISSIONS = ("network-probe", "raw-socket", "elevated-privileges")

_SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
_PROFILE_ID_RE = re.compile(r"^[a-z][a-z0-9._-]{2,63}$")
_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")

_PROFILE_REQUIRED_KEYS = (
    "id", "title", "category", "argv_template", "timeout_s",
    "max_targets", "requires_root", "requires_approval",
)
_MANIFEST_REQUIRED_KEYS = (
    "id", "version", "contract_version", "title", "platform",
    "execution_mode", "capabilities", "input_schema", "permissions",
    "scope", "profiles", "resource_limits", "health", "error_mapping",
    "output_schema", "evidence", "selectable",
)


class ManifestError(ValueError):
    """Raised when an adapter manifest violates the contract.

    ``.errors`` lists every violation found (validation is not fail-fast so
    adapter authors see the complete picture in one run).
    """

    def __init__(self, errors: list[str]) -> None:
        assert errors, "ManifestError requires at least one violation"
        self.errors = errors
        super().__init__("; ".join(errors))


def parse_semver(version: str) -> tuple[int, int, int] | None:
    """Return (major, minor, patch) for a strict semver string, else None."""
    if not isinstance(version, str):
        return None
    match = _SEMVER_RE.match(version.strip())
    if not match:
        return None
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def is_compatible_contract(contract_version: str) -> bool:
    """A manifest is compatible when it targets the same major version and
    does not require a newer minor/patch than this runtime implements."""
    adapter = parse_semver(contract_version)
    runtime = parse_semver(ADAPTER_CONTRACT_VERSION)
    if adapter is None or runtime is None:
        return False
    if adapter[0] != runtime[0]:
        return False
    return adapter[1:] <= runtime[1:]


def _is_str_list(value: Any, *, min_len: int = 1) -> bool:
    return (
        isinstance(value, list)
        and len(value) >= min_len
        and all(isinstance(item, str) and item for item in value)
    )


def _validate_profile(raw: Any, errors: list[str], index: int) -> None:
    where = f"profiles[{index}]"
    if not isinstance(raw, dict):
        errors.append(f"{where}: must be an object")
        return
    for key in _PROFILE_REQUIRED_KEYS:
        if key not in raw:
            errors.append(f"{where}: missing required key '{key}'")
    if not isinstance(raw.get("id"), str) or not _PROFILE_ID_RE.match(raw.get("id", "")):
        errors.append(f"{where}: 'id' must match {_PROFILE_ID_RE.pattern}")
    if not isinstance(raw.get("title"), str) or not raw.get("title"):
        errors.append(f"{where}: 'title' must be a non-empty string")
    if raw.get("category") not in PROFILE_CATEGORIES:
        errors.append(
            f"{where}: 'category' must be one of {PROFILE_CATEGORIES}, "
            f"got {raw.get('category')!r}"
        )
    if not _is_str_list(raw.get("argv_template")):
        errors.append(
            f"{where}: 'argv_template' must be a non-empty list of flag strings "
            "(predefined only — never caller-supplied)"
        )
    else:
        for arg in raw["argv_template"]:
            if any(ch in arg for ch in ("\n", "\0")):
                errors.append(f"{where}: argv entries must not contain control characters")
                break
    for numeric in ("timeout_s", "max_targets"):
        val = raw.get(numeric)
        if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
            errors.append(f"{where}: '{numeric}' must be a positive integer")
    for flag in ("requires_root", "requires_approval"):
        if not isinstance(raw.get(flag), bool):
            errors.append(f"{where}: '{flag}' must be a boolean")


def _validate_input_schema(schema: Any, errors: list[str]) -> None:
    if not isinstance(schema, dict):
        errors.append("input_schema: must be an object")
        return
    if schema.get("type") != "object":
        errors.append("input_schema.type: must be 'object'")
    if not isinstance(schema.get("properties"), dict):
        errors.append("input_schema.properties: must be an object of property schemas")
    else:
        for name, spec in schema["properties"].items():
            if not isinstance(spec, dict) or "type" not in spec:
                errors.append(f"input_schema.properties.{name}: must declare a 'type'")


def validate_manifest(raw: Any) -> "AdapterManifest":
    """Validate a raw manifest dict against contract version 1.0.0.

    Returns an :class:`AdapterManifest` backed by a deep copy of the raw dict
    so later mutation of caller data cannot change a registered adapter's
    declared behaviour. Raises :class:`ManifestError` listing all violations.
    """
    errors: list[str] = []
    if not isinstance(raw, dict):
        raise ManifestError(["manifest: must be a JSON object"])

    for key in _MANIFEST_REQUIRED_KEYS:
        if key not in raw:
            errors.append(f"manifest: missing required key '{key}'")
    if errors:
        # Structural salvage is dangerous; report and stop here.
        raise ManifestError(errors)

    adapter_id = raw["id"]
    if not isinstance(adapter_id, str) or not _SLUG_RE.match(adapter_id):
        errors.append("id: must be a lowercase slug matching ^[a-z][a-z0-9-]{1,31}$")
    if parse_semver(raw["version"]) is None:
        errors.append("version: must be strict semver (MAJOR.MINOR.PATCH)")
    if not is_compatible_contract(raw["contract_version"]):
        errors.append(
            f"contract_version: {raw['contract_version']!r} is not compatible with "
            f"runtime contract {ADAPTER_CONTRACT_VERSION} (same major, not newer)"
        )
    if not isinstance(raw["title"], str) or not raw["title"]:
        errors.append("title: must be a non-empty string")
    if raw["platform"] not in PLATFORMS:
        errors.append(f"platform: must be one of {PLATFORMS}")
    if raw["execution_mode"] not in EXECUTION_MODES:
        errors.append(f"execution_mode: must be one of {EXECUTION_MODES}")

    if not _is_str_list(raw["capabilities"]):
        errors.append("capabilities: must be a non-empty list of strings")
    else:
        unknown_caps = [c for c in raw["capabilities"] if c not in CAPABILITIES]
        if unknown_caps:
            errors.append(f"capabilities: unknown values {unknown_caps} (allowed: {CAPABILITIES})")

    if not _is_str_list(raw["permissions"]):
        errors.append("permissions: must be a non-empty list of strings")
    else:
        unknown_perms = [p for p in raw["permissions"] if p not in PERMISSIONS]
        if unknown_perms:
            errors.append(f"permissions: unknown values {unknown_perms} (allowed: {PERMISSIONS})")

    _validate_input_schema(raw["input_schema"], errors)

    scope = raw["scope"]
    if not isinstance(scope, dict):
        errors.append("scope: must be an object")
    else:
        if not isinstance(scope.get("requires_approved_scope"), bool):
            errors.append("scope.requires_approved_scope: must be a boolean")
        if scope.get("target_containment") != "ip-in-approved-networks":
            errors.append(
                "scope.target_containment: must be 'ip-in-approved-networks' "
                "(targets are validated inside approved CIDRs before execution)"
            )

    profiles = raw["profiles"]
    if not isinstance(profiles, list) or not profiles:
        errors.append("profiles: must be a non-empty list of predefined profiles")
    else:
        seen_ids: set[str] = set()
        for index, profile in enumerate(profiles):
            _validate_profile(profile, errors, index)
            if isinstance(profile, dict) and isinstance(profile.get("id"), str):
                if profile["id"] in seen_ids:
                    errors.append(f"profiles[{index}]: duplicate profile id {profile['id']!r}")
                seen_ids.add(profile["id"])

    limits = raw["resource_limits"]
    if not isinstance(limits, dict):
        errors.append("resource_limits: must be an object")
    else:
        for numeric in ("timeout_s", "max_output_bytes", "max_targets", "max_concurrent"):
            val = limits.get(numeric)
            if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
                errors.append(f"resource_limits.{numeric}: must be a positive integer")

    health = raw["health"]
    if not isinstance(health, dict):
        errors.append("health: must be an object")
    else:
        if health.get("mode") != "version-flag":
            errors.append("health.mode: must be 'version-flag' (run binary with --version)")
        if not _is_str_list(health.get("args")):
            errors.append("health.args: must be a non-empty list of argument strings")
        if not isinstance(health.get("pattern"), str) or not health.get("pattern"):
            errors.append("health.pattern: regex string required to extract the tool version")
        timeout = health.get("timeout_s")
        if not isinstance(timeout, int) or isinstance(timeout, bool) or timeout <= 0:
            errors.append("health.timeout_s: must be a positive integer")

    mapping = raw["error_mapping"]
    if not isinstance(mapping, dict) or not mapping:
        errors.append("error_mapping: must be a non-empty object mapping conditions to error codes")
    else:
        for condition, code in mapping.items():
            if code not in ERROR_CODES:
                errors.append(f"error_mapping.{condition}: {code!r} is not a known ERROR_CODES value")

    output_schema = raw["output_schema"]
    if not isinstance(output_schema, dict):
        errors.append("output_schema: must be an object")
    else:
        if not isinstance(output_schema.get("schema"), str) or not output_schema.get("schema"):
            errors.append("output_schema.schema: result schema identifier required")
        if not isinstance(output_schema.get("parser"), str) or not output_schema.get("parser"):
            errors.append("output_schema.parser: parser identifier required")

    evidence = raw["evidence"]
    if not isinstance(evidence, dict):
        errors.append("evidence: must be an object")
    else:
        if evidence.get("capture_output") is not True:
            errors.append("evidence.capture_output: must be true (raw evidence is retained)")
        if evidence.get("digest") != "sha256":
            errors.append("evidence.digest: must be 'sha256'")

    if not isinstance(raw["selectable"], bool):
        errors.append("selectable: must be a boolean")

    if errors:
        raise ManifestError(errors)

    return AdapterManifest(raw=copy.deepcopy(raw))


@dataclass(frozen=True)
class AdapterManifest:
    """Validated, immutable view of an adapter manifest."""

    raw: dict = field(repr=False)

    @property
    def id(self) -> str:
        return self.raw["id"]

    @property
    def version(self) -> str:
        return self.raw["version"]

    @property
    def contract_version(self) -> str:
        return self.raw["contract_version"]

    @property
    def selectable(self) -> bool:
        return self.raw["selectable"]

    @property
    def profiles(self) -> tuple[dict, ...]:
        return tuple(self.raw["profiles"])

    def profile(self, profile_id: str) -> dict | None:
        return next((p for p in self.raw["profiles"] if p["id"] == profile_id), None)

    def to_api_dict(self) -> dict:
        """JSON-safe manifest for the API surface (backed by the copied raw)."""
        return dict(self.raw)


@dataclass(frozen=True)
class HealthReport:
    """Outcome of an adapter health check (issue #14 acceptance: the three
    states installed / unavailable / unhealthy are distinct and explicit)."""

    state: str
    tool_version: str | None = None
    detail: str = ""

    def __post_init__(self) -> None:
        if self.state not in HEALTH_STATES:
            raise ValueError(f"unknown health state {self.state!r} (allowed: {HEALTH_STATES})")

    def to_dict(self) -> dict:
        return {"state": self.state, "tool_version": self.tool_version, "detail": self.detail}
