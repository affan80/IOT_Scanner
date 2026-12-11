"""Tool registry and adapter discovery (Project 2, issue #14).

The registry is the single place adapters become visible to the platform:

- Registration is *explicit*: there is no filesystem scanning, no plugin
  auto-import, no dynamic loading. An adapter only appears here if this
  module's allow-list says its id is trusted AND its manifest validates
  against the current contract version.
- Health states (installed / unavailable / unhealthy) are reported per
  adapter so the API can distinguish "not installed on this sensor" from
  "installed but broken".
- "Gated" tools (arp-scan, Scapy per issue #3/#16) are listed with a reason
  but can never be registered or selected until their platform and safety
  requirements are validated in later issues.

Only adapters reported by :meth:`ToolRegistry.selectable` may be chosen for
execution jobs (Project 3 consumes this).
"""

from __future__ import annotations

from typing import Any

from .contract import ADAPTER_CONTRACT_VERSION, AdapterManifest, ManifestError, validate_manifest
from .results import RESULT_SCHEMA_VERSION

# ---------------------------------------------------------------------------
# Trust model: an adapter id must be explicitly allow-listed here AND ship a
# valid manifest. This prevents untrusted plugins from silently becoming
# executable (issue #14 acceptance).
# ---------------------------------------------------------------------------
TRUSTED_ADAPTER_IDS: tuple[str, ...] = ("nmap",)

# Tools that are planned for the platform but explicitly gated this phase
# (issue #16 acceptance): they are surfaced in listings with a reason, and
# the registry rejects any attempt to register them.
GATED_TOOLS: dict[str, str] = {
    "arp-scan": (
        "arp-scan requires sensor-platform validation: interface binding and "
        "raw-frame privileges are platform-specific and must be tested before "
        "the adapter is allowed (tracked as a later issue)."
    ),
    "scapy": (
        "Scapy packet-based discovery is gated until its narrowly scoped "
        "profiles and raw-socket safety requirements are tested (tracked as a "
        "later issue)."
    ),
}


class RegistryError(ValueError):
    """Raised for registration/trust violations."""


class ToolRegistry:
    """Explicit, contract-validated registry of tool adapters."""

    def __init__(self) -> None:
        self._adapters: dict[str, Any] = {}

    def register(self, adapter: Any) -> AdapterManifest:
        """Register an adapter instance.

        The adapter must expose a ``manifest`` attribute that validates
        against the current contract, its id must be trusted (allow-listed)
        and not gated, and ids are unique. Returns the validated manifest.
        """
        manifest = getattr(adapter, "manifest", None)
        if manifest is None:
            raise RegistryError("adapter does not declare a manifest attribute")
        if manifest.id in GATED_TOOLS:
            raise RegistryError(
                f"adapter {manifest.id!r} is gated this phase: {GATED_TOOLS[manifest.id]}"
            )
        if manifest.id not in TRUSTED_ADAPTER_IDS:
            raise RegistryError(
                f"adapter {manifest.id!r} is not in the trusted allow-list "
                f"{TRUSTED_ADAPTER_IDS}; untrusted plugins cannot be registered"
            )
        if manifest.id in self._adapters:
            raise RegistryError(f"adapter {manifest.id!r} is already registered")
        # Double-check the manifest still validates (guards against callers
        # mutating a manifest after its own constructor validated it).
        validate_manifest(manifest.raw)
        self._adapters[manifest.id] = adapter
        return manifest

    def get(self, tool_id: str):
        return self._adapters.get(tool_id)

    def ids(self) -> tuple[str, ...]:
        return tuple(self._adapters)

    def list_tools(self, *, refresh_health: bool = True) -> list[dict]:
        """Summary of every registered adapter for the API surface.

        Health is refreshed by default so callers never see stale state.
        """
        summaries = []
        for tool_id in sorted(self._adapters):
            adapter = self._adapters[tool_id]
            manifest: AdapterManifest = adapter.manifest
            health = {"state": "unknown", "tool_version": None, "detail": ""}
            if refresh_health and hasattr(adapter, "check_health"):
                health = adapter.check_health().to_dict()
            summaries.append({
                "id": manifest.id,
                "title": manifest.raw["title"],
                "version": manifest.version,
                "contract_version": manifest.contract_version,
                "platform": manifest.raw["platform"],
                "execution_mode": manifest.raw["execution_mode"],
                "capabilities": list(manifest.raw["capabilities"]),
                "selectable": manifest.selectable,
                "profiles": [
                    {
                        "id": p["id"],
                        "title": p["title"],
                        "category": p["category"],
                        "timeout_s": p["timeout_s"],
                        "max_targets": p["max_targets"],
                        "requires_root": p["requires_root"],
                        "requires_approval": p["requires_approval"],
                    }
                    for p in manifest.profiles
                ],
                "health": health,
            })
        return summaries

    def selectable_ids(self) -> list[str]:
        """Ids of adapters that may be selected for jobs: trusted, registered,
        marked selectable, and currently healthy (installed with a version)."""
        chosen = []
        for tool_id, adapter in self._adapters.items():
            manifest: AdapterManifest = adapter.manifest
            if not manifest.selectable:
                continue
            if not hasattr(adapter, "check_health"):
                continue
            if adapter.check_health().state != "installed":
                continue
            chosen.append(tool_id)
        return sorted(chosen)

    def summary(self, *, refresh_health: bool = True) -> dict:
        """Full registry listing including gated tools and schema ids."""
        return {
            "contract_version": ADAPTER_CONTRACT_VERSION,
            "result_schema": RESULT_SCHEMA_VERSION,
            "registered": self.list_tools(refresh_health=refresh_health),
            "selectable": self.selectable_ids(),
            "gated": [{"id": tool_id, "reason": reason} for tool_id, reason in GATED_TOOLS.items()],
        }


def build_default_registry() -> ToolRegistry:
    """Create a registry with the platform's built-in adapters.

    Registration here does NOT mean a tool is installed — health checks
    report that separately, so this is safe in containers without nmap.
    """
    from .nmap_adapter import NmapAdapter

    registry = ToolRegistry()
    registry.register(NmapAdapter())
    return registry


# Module-level registry used by the API layer. Built lazily by
# ``get_default_registry`` so importing tools_api never spawns probes.
_default_registry: ToolRegistry | None = None


def get_default_registry() -> ToolRegistry:
    global _default_registry
    if _default_registry is None:
        _default_registry = build_default_registry()
    return _default_registry
