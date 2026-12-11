"""Normalized tool result schema ``iot.tool-result/1`` (Project 2, issue #16).

Every adapter execution returns one normalized, JSON-serialisable result
covering tool output, errors, timing, and evidence references. Downstream
consumers (job records in Project 3, the API, the UI) never see tool-specific
formats — adapters parse defensively and map into this schema.

Design rules (issue #3):
- Tool output is untrusted: parsing happens inside the adapter, and the raw
  evidence is only referenced here by digest/size, never embedded.
- Error codes come from the closed vocabulary in contract.ERROR_CODES.
- Every result carries the schema id and adapter identity so records remain
  interpretable as the platform evolves.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

RESULT_SCHEMA_VERSION = "iot.tool-result/1"
RESULT_STATUSES = ("completed", "failed", "timeout", "cancelled")

# Hard caps so a hostile or runaway tool output cannot blow up consumers.
MAX_HOSTS = 4096
MAX_PORTS_PER_HOST = 512
MAX_HOSTNAME_LEN = 255
MAX_ERROR_MESSAGE_LEN = 400
_MAX_STATS_KEYS = 16


def _clean_str(value: Any, limit: int) -> str | None:
    """Coerce to a bounded, control-character-free string, else None."""
    if not isinstance(value, str):
        return None
    cleaned = value.replace("\x00", "").strip()
    if not cleaned:
        return None
    return cleaned[:limit]


def _parse_port_entry(entry: Any) -> dict | None:
    if not isinstance(entry, dict):
        return None
    port = entry.get("port")
    proto = entry.get("proto")
    state = entry.get("state")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        return None
    if proto not in ("tcp", "udp", "sctp"):
        return None
    if not isinstance(state, str) or not state:
        return None
    normalized = {
        "port": port,
        "proto": proto,
        "state": state[:32],
    }
    service = _clean_str(entry.get("service"), 64)
    if service:
        normalized["service"] = service
    banner = _clean_str(entry.get("banner"), 256)
    if banner:
        normalized["banner"] = banner
    return normalized


def _parse_host_entry(entry: Any) -> dict | None:
    if not isinstance(entry, dict):
        return None
    ip = entry.get("ip")
    if not isinstance(ip, str) or not ip:
        return None
    host: dict[str, Any] = {"ip": ip[:64]}
    state = entry.get("state")
    if isinstance(state, str) and state:
        host["state"] = state[:32]
    hostnames = entry.get("hostnames")
    if isinstance(hostnames, list):
        cleaned_names = []
        for name in hostnames:
            clean = _clean_str(name, MAX_HOSTNAME_LEN)
            if clean and clean not in cleaned_names and len(cleaned_names) < 16:
                cleaned_names.append(clean)
        if cleaned_names:
            host["hostnames"] = cleaned_names
    ports_raw = entry.get("ports")
    if isinstance(ports_raw, list):
        ports = []
        seen: set[tuple[int, str]] = set()
        for raw_port in ports_raw[: MAX_PORTS_PER_HOST * 4]:
            parsed = _parse_port_entry(raw_port)
            if parsed is None:
                continue
            key = (parsed["port"], parsed["proto"])
            if key in seen:
                continue
            seen.add(key)
            ports.append(parsed)
            if len(ports) >= MAX_PORTS_PER_HOST:
                break
        if ports:
            host["ports"] = ports
    return host


def validate_result_dict(payload: Any) -> list[str]:
    """Structural validation for a serialized ``iot.tool-result/1`` document.

    Returns a list of violations (empty when valid). Kept dependency-free and
    deliberately permissive about unknown keys so the schema can grow.
    """
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["result: must be a JSON object"]
    if payload.get("schema") != RESULT_SCHEMA_VERSION:
        errors.append(f"schema: must be {RESULT_SCHEMA_VERSION!r}")
    if payload.get("status") not in RESULT_STATUSES:
        errors.append(f"status: must be one of {RESULT_STATUSES}")
    adapter = payload.get("adapter")
    if not isinstance(adapter, dict):
        errors.append("adapter: must be an object with id/version/contract_version")
    else:
        for key in ("id", "version", "contract_version"):
            if not isinstance(adapter.get(key), str) or not adapter.get(key):
                errors.append(f"adapter.{key}: must be a non-empty string")
    if not isinstance(payload.get("profile_id"), str) or not payload.get("profile_id"):
        errors.append("profile_id: must be a non-empty string")
    if not isinstance(payload.get("argv"), list):
        errors.append("argv: must be a list (exact, validated command array)")
    elif not all(isinstance(arg, str) for arg in payload["argv"]):
        errors.append("argv: every element must be a string")
    if not isinstance(payload.get("started_at"), str) or not payload.get("started_at"):
        errors.append("started_at: ISO-8601 timestamp required")
    if not isinstance(payload.get("finished_at"), str) or not payload.get("finished_at"):
        errors.append("finished_at: ISO-8601 timestamp required")
    if not isinstance(payload.get("duration_ms"), int) or isinstance(payload.get("duration_ms"), bool):
        errors.append("duration_ms: integer milliseconds required")
    error = payload.get("error")
    from .contract import ERROR_CODES  # local import avoids a cycle at import time

    if error is not None:
        if not isinstance(error, dict):
            errors.append("error: must be an object or null")
        else:
            if error.get("code") not in ERROR_CODES:
                errors.append(f"error.code: must be one of {ERROR_CODES}")
            if not isinstance(error.get("message"), str):
                errors.append("error.message: must be a string")
    if not isinstance(payload.get("hosts"), list):
        errors.append("hosts: must be a list")
    if not isinstance(payload.get("stats"), dict):
        errors.append("stats: must be an object")
    evidence = payload.get("evidence")
    if not isinstance(evidence, dict):
        errors.append("evidence: must be an object (digest/size reference, never raw output)")
    else:
        if "digest_sha256" not in evidence:
            errors.append("evidence.digest_sha256: required evidence reference")
        if not isinstance(evidence.get("size_bytes"), int) or isinstance(
            evidence.get("size_bytes"), bool
        ):
            errors.append("evidence.size_bytes: integer required")
    return errors


@dataclass
class ToolResult:
    """In-memory normalized result; call :meth:`to_dict` for the wire format."""

    adapter_id: str
    adapter_version: str
    contract_version: str
    profile_id: str
    argv: list[str]
    started_at: str
    finished_at: str
    duration_ms: int
    status: str
    hosts: list[dict] = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    error: dict | None = None
    tool_version: str | None = None
    evidence: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.status not in RESULT_STATUSES:
            raise ValueError(f"unknown result status {self.status!r} (allowed: {RESULT_STATUSES})")

    def to_dict(self) -> dict:
        payload: dict[str, Any] = {
            "schema": RESULT_SCHEMA_VERSION,
            "adapter": {
                "id": self.adapter_id,
                "version": self.adapter_version,
                "contract_version": self.contract_version,
            },
            "profile_id": self.profile_id,
            "argv": list(self.argv),
            "tool_version": self.tool_version,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_ms": self.duration_ms,
            "status": self.status,
            "error": self.error,
            "hosts": list(self.hosts),
            "stats": dict(self.stats),
            "evidence": dict(self.evidence),
        }
        if payload["error"] is None:
            payload.pop("error")
        return payload

    def validate(self) -> list[str]:
        """Return structural violations for this result (empty = valid)."""
        return validate_result_dict(self.to_dict())


def failure_result(
    *,
    adapter_id: str,
    adapter_version: str,
    contract_version: str,
    profile_id: str,
    argv: list[str],
    started_at: str,
    finished_at: str,
    duration_ms: int,
    code: str,
    message: str,
    tool_version: str | None = None,
) -> ToolResult:
    """Build a ``failed`` result with a sanitized error payload.

    The message is bounded and stripped of control characters so hostile tool
    output or injected targets can never smuggle content into logs or the API.
    """
    if code not in (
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
    ):
        raise ValueError(f"unknown error code {code!r}")
    clean_message = _clean_str(message, MAX_ERROR_MESSAGE_LEN) or "unspecified failure"
    return ToolResult(
        adapter_id=adapter_id,
        adapter_version=adapter_version,
        contract_version=contract_version,
        profile_id=profile_id,
        argv=argv,
        started_at=started_at,
        finished_at=finished_at,
        duration_ms=duration_ms,
        status="failed",
        error={"code": code, "message": clean_message},
        tool_version=tool_version,
        evidence={"digest_sha256": "", "size_bytes": 0, "note": "no output captured"},
    )
