"""Safe Nmap discovery adapter (Project 2, issue #15).

Integrates Nmap through:
- predefined, scope-bound discovery profiles (no caller-supplied flags, ever),
- argument arrays (``shell=False`` subprocess execution),
- strict input validation: targets must be IPs/CIDRs contained in an approved
  scope before anything is spawned — shell metacharacters are structurally
  rejected because targets are parsed with :mod:`ipaddress` first,
- wall-clock deadlines, cancellation, resource limits (RLIMIT_CPU, RLIMIT_AS,
  RLIMIT_NPROC, RLIMIT_NOFILE) and process-group cleanup,
- evidence metadata (sha256 digest + size of raw XML) and tool version
  recording,
- defensive parsing of untrusted tool output: XML entity declarations are
  rejected outright, sizes and counts are capped, and parse failures map to
  normalized errors instead of raising.

Nmap writes its XML via ``-oX <tmpfile>`` created by this adapter in a private
temporary directory; stdout is captured (capped) for diagnostics only. This
avoids mixing human-readable and XML output on one stream.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import resource
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from .contract import ADAPTER_CONTRACT_VERSION, AdapterManifest, HealthReport, validate_manifest
from .results import (
    MAX_HOSTS,
    RESULT_SCHEMA_VERSION,
    ToolResult,
    _clean_str,
    _parse_host_entry,
    failure_result,
)

# How long the kernel-side cleanup waits after SIGTERM before SIGKILL.
TERM_GRACE_SECONDS = 3.0
_CAPTURE_SLACK_BYTES = 65536  # allowed overshoot before declaring output-unsafe
_VERSION_RE = re.compile(r"Nmap version (\d+\.\d+[^ \n]*)")
# Placeholder in *recorded* argv for the evidence file: the real file is
# created and removed by the adapter inside a private temporary directory,
# so records stay path-free and reproducible.
EVIDENCE_PLACEHOLDER = "{evidence-file}"
# nmap XML never declares entities; any DOCTYPE/ENTITY declaration is hostile.
_FORBIDDEN_XML_FRAGMENTS = (b"<!DOCTYPE", b"<!ENTITY", b"<!ENTITY ")
_NMAP_BINARY_DEFAULT = os.getenv("NMAP_BINARY_PATH", "nmap")


def _utcnow_iso() -> str:
    return datetime.now(tz=timezone.utc).isoformat()


class NmapAdapter:
    """Contract-compliant adapter around the nmap binary."""

    def __init__(self, *, binary_path: str | None = None, manifest: dict | None = None) -> None:
        self._binary_path = binary_path or _NMAP_BINARY_DEFAULT
        self.manifest: AdapterManifest = validate_manifest(manifest or self._build_manifest())

    # ------------------------------------------------------------------ #
    # Manifest (identity, profiles, limits — see docs/TOOL_ADAPTERS.md)
    # ------------------------------------------------------------------ #
    @staticmethod
    def _build_manifest() -> dict:
        return {
            "id": "nmap",
            "version": "1.0.0",
            "contract_version": ADAPTER_CONTRACT_VERSION,
            "title": "Nmap network discovery",
            "platform": "linux",
            "execution_mode": "subprocess-argv",
            "capabilities": ["network-discovery", "service-discovery"],
            "input_schema": {
                "type": "object",
                "required": ["profile_id", "targets"],
                "properties": {
                    "profile_id": {"type": "string", "enum": [
                        "discovery.ping", "discovery.tcp-top100", "discovery.syn-top100",
                    ]},
                    "targets": {"type": "array", "format": "ip-or-cidr"},
                },
            },
            "permissions": ["network-probe"],
            "scope": {
                "requires_approved_scope": True,
                "target_containment": "ip-in-approved-networks",
            },
            "profiles": [
                {
                    "id": "discovery.ping",
                    "title": "Ping sweep host discovery",
                    "category": "active",
                    "argv_template": ["-sn", "-PE", "-PP", "-PS21,22,80,443,3389"],
                    "timeout_s": 300,
                    "max_targets": 256,
                    "requires_root": False,
                    "requires_approval": False,
                },
                {
                    "id": "discovery.tcp-top100",
                    "title": "TCP connect scan of the top 100 ports",
                    "category": "active",
                    "argv_template": ["-sT", "--top-ports", "100", "-T3", "-Pn"],
                    "timeout_s": 900,
                    "max_targets": 64,
                    "requires_root": False,
                    "requires_approval": False,
                },
                {
                    "id": "discovery.syn-top100",
                    "title": "SYN scan of the top 100 ports (root + approval required)",
                    "category": "intrusive",
                    "argv_template": ["-sS", "--top-ports", "100", "-T3", "-Pn"],
                    "timeout_s": 900,
                    "max_targets": 64,
                    "requires_root": True,
                    "requires_approval": True,
                },
            ],
            "resource_limits": {
                "timeout_s": 900,
                "max_output_bytes": 8_388_608,
                "max_targets": 256,
                "max_concurrent": 1,
            },
            "health": {
                "mode": "version-flag",
                "args": ["--version"],
                "timeout_s": 10,
                "pattern": r"Nmap version (\d+\.\d+[^ \n]*)",
            },
            "error_mapping": {
                "deadline-exceeded": "timeout",
                "nonzero-exit": "tool-crashed",
                "unparseable-output": "output-unparseable",
                "unsafe-output": "output-unsafe",
            },
            "output_schema": {
                "schema": RESULT_SCHEMA_VERSION,
                "parser": "nmap-xml/1",
            },
            "evidence": {"capture_output": True, "digest": "sha256"},
            "selectable": True,
        }

    # ------------------------------------------------------------------ #
    # Input validation (shared by validate() and execute())
    # ------------------------------------------------------------------ #
    @staticmethod
    def _parse_targets(targets, scope_networks) -> tuple[list[str], list[str]]:
        """Return (normalized target networks, violations).

        Every target must be a single IP or CIDR string (no names, no
        ranges with spaces) that is *contained* in one of the approved
        scope networks. Anything that is not parseable as an IP network is
        rejected — this is the shell-injection defence: metacharacters,
        flags, and command substitutions simply do not parse as addresses.
        """
        violations: list[str] = []
        if not isinstance(targets, list) or not targets:
            return [], ["targets: must be a non-empty list of IP or CIDR strings"]
        scope_nets: list[ipaddress._BaseNetwork] = []
        try:
            for net in scope_networks:
                scope_nets.append(ipaddress.ip_network(str(net), strict=False))
        except ValueError:
            return [], ["scope_networks: contains an invalid CIDR (internal misconfiguration)"]
        if not scope_nets:
            return [], ["scope_networks: must contain at least one approved network"]

        normalized: list[str] = []
        for target in targets:
            if not isinstance(target, str):
                violations.append(f"target {target!r}: must be a string")
                continue
            text = target.strip()
            try:
                parsed = ipaddress.ip_network(text, strict=False)
            except ValueError:
                violations.append(
                    f"target {text[:64]!r}: not a valid IP or CIDR (hostnames and flags rejected)"
                )
                continue
            try:
                contained = any(parsed.subnet_of(net) for net in scope_nets)
            except TypeError:
                # IPv4/IPv6 mixing: an address family cannot live in the other
                # family's network, so containment is trivially false.
                contained = False
            if not contained:
                violations.append(
                    f"target {text[:64]!r}: outside the approved scope"
                )
                continue
            normalized.append(str(parsed))
        return normalized, violations

    def _resolve_profile(self, profile_id):
        if not isinstance(profile_id, str) or not profile_id:
            return None, ["profile_id: must be a non-empty string"]
        profile = self.manifest.profile(profile_id)
        if profile is None:
            return None, [
                f"profile_id {profile_id!r}: unknown profile "
                f"(allowed: {[p['id'] for p in self.manifest.profiles]})"
            ]
        return profile, []

    def validate_request(
        self,
        targets,
        profile_id,
        *,
        scope_networks,
        allowed_profiles=None,
        approval_granted=False,
    ) -> tuple[list[str] | None, list[str]]:
        """Dry-run validation. Returns (argv_preview, violations).

        ``argv_preview`` is the exact argv that WOULD execute — targets are
        the only variable part, everything else comes from the predefined
        profile. Never spawns anything.
        """
        profile, errs = self._resolve_profile(profile_id)
        if errs:
            return None, errs
        assert profile is not None
        normalized, violations = self._parse_targets(targets, scope_networks)
        if allowed_profiles is not None and profile["category"] not in allowed_profiles:
            violations.append(
                f"profile {profile_id!r}: category {profile['category']!r} is not "
                "allowed by the approved scope"
            )
        if profile["requires_approval"] and not approval_granted:
            violations.append(
                f"profile {profile_id!r}: requires a live administrator approval"
            )
        if profile["requires_root"] and not self._has_root():
            violations.append(f"profile {profile_id!r}: requires root privileges")
        limit = self.manifest.raw["resource_limits"]["max_targets"]
        if len(normalized) > limit:
            violations.append(f"targets: {len(normalized)} entries exceed the limit of {limit}")
        if violations:
            return None, violations
        return self.build_argv(profile, normalized), []

    @staticmethod
    def _has_root() -> bool:
        return hasattr(os, "geteuid") and os.geteuid() == 0

    @staticmethod
    def build_argv(profile: dict, normalized_targets: list[str]) -> list[str]:
        """argv = [binary, *profile_template, -oX <tmp>, *targets].

        ``-oX`` placement before targets keeps targets positional; every
        element is a fixed string — there is no interpolation of caller data
        anywhere except the validated target networks.
        """
        return list(profile["argv_template"]) + ["-oX", EVIDENCE_PLACEHOLDER] + list(normalized_targets)

    # ------------------------------------------------------------------ #
    # Health check (issue #14: installed / unavailable / unhealthy)
    # ------------------------------------------------------------------ #
    def check_health(self) -> HealthReport:
        binary = shutil.which(self._binary_path) or (
            self._binary_path if os.path.isfile(self._binary_path) and os.access(
                self._binary_path, os.X_OK
            ) else None
        )
        if binary is None:
            return HealthReport(
                state="unavailable",
                detail=f"binary {self._binary_path!r} not found on PATH or as an executable file",
            )
        args = list(self.manifest.raw["health"]["args"])
        timeout = self.manifest.raw["health"]["timeout_s"]
        pattern = re.compile(self.manifest.raw["health"]["pattern"])
        try:
            proc = subprocess.run(
                [binary, *args],
                capture_output=True,
                timeout=timeout,
                check=False,
                shell=False,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            return HealthReport(
                state="unhealthy",
                detail=f"version probe failed: {type(exc).__name__}",
            )
        if proc.returncode != 0:
            return HealthReport(
                state="unhealthy",
                detail=f"version probe exited with code {proc.returncode}",
            )
        match = pattern.search(proc.stdout.decode("utf-8", errors="replace")[:4096])
        if not match:
            return HealthReport(
                state="unhealthy",
                detail="version output did not match the declared pattern",
            )
        return HealthReport(state="installed", tool_version=match.group(1), detail=binary)

    # ------------------------------------------------------------------ #
    # Execution
    # ------------------------------------------------------------------ #
    def execute(
        self,
        targets,
        profile_id,
        *,
        scope_networks,
        allowed_profiles=None,
        approval_granted=False,
        cancel_event: threading.Event | None = None,
        deadline_s=None,
    ) -> ToolResult:
        """Run one predefined profile against validated, contained targets.

        Returns a normalized :class:`ToolResult` — failures are *values*, not
        exceptions, so callers get uniform timeout/cancel/error semantics.
        """
        started = time.monotonic()
        started_iso = _utcnow_iso()
        health = self.check_health()
        tool_version = health.tool_version if health.state == "installed" else None

        argv_preview, violations = self.validate_request(
            targets,
            profile_id,
            scope_networks=scope_networks,
            allowed_profiles=allowed_profiles,
            approval_granted=approval_granted,
        )

        def fail(code: str, message: str) -> ToolResult:
            return failure_result(
                adapter_id=self.manifest.id,
                adapter_version=self.manifest.version,
                contract_version=self.manifest.contract_version,
                profile_id=profile_id if isinstance(profile_id, str) else str(profile_id),
                argv=argv_preview or [],
                started_at=started_iso,
                finished_at=_utcnow_iso(),
                duration_ms=int((time.monotonic() - started) * 1000),
                code=code,
                message=message,
                tool_version=tool_version,
            )

        if health.state == "unavailable":
            return fail("tool-missing", health.detail)
        if health.state == "unhealthy":
            return fail("tool-version-unknown", health.detail)
        if violations:
            code = (
                "target-out-of-scope"
                if any("outside the approved scope" in v for v in violations)
                else "invalid-input"
            )
            if any("requires a live administrator approval" in v for v in violations):
                code = "not-authorized"
            return fail(code, "; ".join(violations[:5]))
        assert argv_preview is not None

        profile = self.manifest.profile(profile_id)
        assert profile is not None
        profile_timeout = profile["timeout_s"]
        effective_timeout = (
            min(profile_timeout, float(deadline_s))
            if deadline_s is not None
            else profile_timeout
        )
        if effective_timeout <= 0:
            return fail("invalid-input", "deadline must be positive")

        max_output = self.manifest.raw["resource_limits"]["max_output_bytes"]
        targets_argv = argv_preview[len(profile["argv_template"]) + 2:]
        with tempfile.TemporaryDirectory(prefix="iot-nmap-") as workdir:
            xml_path = os.path.join(workdir, "result.xml")
            argv = [self._binary_path, *profile["argv_template"], "-oX", xml_path, *targets_argv]

            def _limits():  # child-side resource caps (best effort, POSIX)
                try:
                    cpu = int(effective_timeout) + 5
                    resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
                    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))  # 1 GiB
                    resource.setrlimit(resource.RLIMIT_NPROC, (64, 64))
                    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
                except (ValueError, OSError):  # pragma: no cover - platform guard
                    pass

            try:
                proc = subprocess.Popen(
                    argv,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    stdin=subprocess.DEVNULL,
                    shell=False,
                    start_new_session=True,
                    preexec_fn=_limits if hasattr(os, "setgroups") else None,
                )
            except OSError as exc:
                return fail("spawn-failure", f"could not start tool: {type(exc).__name__}")

            status, detail = self._wait(proc, effective_timeout, cancel_event)
            stdout_b, stderr_b = b"", b""
            if proc.stdout:
                try:
                    stdout_b = proc.stdout.read(max_output + _CAPTURE_SLACK_BYTES) or b""
                except OSError:  # pragma: no cover
                    pass
            if proc.stderr:
                try:
                    stderr_b = proc.stderr.read(4096) or b""
                except OSError:  # pragma: no cover
                    pass
            finished_iso = _utcnow_iso()
            duration_ms = int((time.monotonic() - started) * 1000)

            if status == "timeout":
                result = failure_result(
                    adapter_id=self.manifest.id,
                    adapter_version=self.manifest.version,
                    contract_version=self.manifest.contract_version,
                    profile_id=profile_id,
                    argv=argv_preview,
                    started_at=started_iso,
                    finished_at=finished_iso,
                    duration_ms=duration_ms,
                    code="timeout",
                    message=f"exceeded {effective_timeout:g}s deadline; process group killed",
                    tool_version=tool_version,
                )
                result.status = "timeout"  # dedicated schema status, not "failed"
                return result
            if status == "cancelled":
                result = failure_result(
                    adapter_id=self.manifest.id,
                    adapter_version=self.manifest.version,
                    contract_version=self.manifest.contract_version,
                    profile_id=profile_id,
                    argv=argv_preview,
                    started_at=started_iso,
                    finished_at=finished_iso,
                    duration_ms=duration_ms,
                    code="cancelled",
                    message="cancelled by caller; process group terminated",
                    tool_version=tool_version,
                )
                result.status = "cancelled"  # dedicated schema status
                return result
            if status == "crashed":
                snippet = _clean_str(stderr_b.decode("utf-8", errors="replace"), 200) or detail
                return failure_result(
                    adapter_id=self.manifest.id,
                    adapter_version=self.manifest.version,
                    contract_version=self.manifest.contract_version,
                    profile_id=profile_id,
                    argv=argv_preview,
                    started_at=started_iso,
                    finished_at=finished_iso,
                    duration_ms=duration_ms,
                    code="tool-crashed",
                    message=f"tool exited with {detail}: {snippet}",
                    tool_version=tool_version,
                )

            try:
                with open(xml_path, "rb") as fh:
                    raw = fh.read(max_output + _CAPTURE_SLACK_BYTES)
            except OSError as exc:
                return failure_result(
                    adapter_id=self.manifest.id,
                    adapter_version=self.manifest.version,
                    contract_version=self.manifest.contract_version,
                    profile_id=profile_id,
                    argv=argv_preview,
                    started_at=started_iso,
                    finished_at=finished_iso,
                    duration_ms=duration_ms,
                    code="output-unparseable",
                    message=f"XML evidence file unreadable: {type(exc).__name__}",
                    tool_version=tool_version,
                )

            if len(raw) > max_output:
                return failure_result(
                    adapter_id=self.manifest.id,
                    adapter_version=self.manifest.version,
                    contract_version=self.manifest.contract_version,
                    profile_id=profile_id,
                    argv=argv_preview,
                    started_at=started_iso,
                    finished_at=finished_iso,
                    duration_ms=duration_ms,
                    code="output-unsafe",
                    message=f"output exceeds the {max_output} byte capture limit",
                    tool_version=tool_version,
                )

            hosts, stats, parse_error = self.parse_output(raw)
            if parse_error is not None:
                return failure_result(
                    adapter_id=self.manifest.id,
                    adapter_version=self.manifest.version,
                    contract_version=self.manifest.contract_version,
                    profile_id=profile_id,
                    argv=argv_preview,
                    started_at=started_iso,
                    finished_at=finished_iso,
                    duration_ms=duration_ms,
                    code=parse_error["code"],
                    message=parse_error["message"],
                    tool_version=tool_version,
                )

            return ToolResult(
                adapter_id=self.manifest.id,
                adapter_version=self.manifest.version,
                contract_version=self.manifest.contract_version,
                profile_id=profile_id,
                argv=argv_preview,
                tool_version=tool_version,
                started_at=started_iso,
                finished_at=finished_iso,
                duration_ms=duration_ms,
                status="completed",
                hosts=hosts,
                stats=stats,
                evidence={
                    "kind": "nmap-xml",
                    "parser": "nmap-xml/1",
                    "digest_sha256": hashlib.sha256(raw).hexdigest(),
                    "size_bytes": len(raw),
                },
            )

    # ------------------------------------------------------------------ #
    # Process supervision
    # ------------------------------------------------------------------ #
    @staticmethod
    def _wait(proc: subprocess.Popen, timeout_s: float, cancel_event) -> tuple[str, str]:
        """Wait for *proc* under a deadline and cancellation, killing the
        whole process group on timeout/cancel. Returns (status, detail)."""
        deadline = time.monotonic() + timeout_s
        while True:
            if cancel_event is not None and cancel_event.is_set():
                _kill_group(proc)
                return "cancelled", ""
            ret = proc.poll()
            if ret is not None:
                if ret == 0:
                    return "ok", ""
                return "crashed", f"exit code {ret}"
            if time.monotonic() >= deadline:
                _kill_group(proc)
                return "timeout", ""
            time.sleep(0.05)

    # ------------------------------------------------------------------ #
    # Defensive output parsing
    # ------------------------------------------------------------------ #
    def parse_output(self, data: bytes) -> tuple[list[dict], dict, dict | None]:
        """Parse nmap XML defensively. Returns (hosts, stats, error|None).

        - refuses non-XML and any document containing DOCTYPE/ENTITY
          declarations (XML entity attacks),
        - caps host count and per-host data,
        - never raises: malformed input becomes a normalized error dict.
        """
        max_output = self.manifest.raw["resource_limits"]["max_output_bytes"]
        if len(data) > max_output:
            return [], {}, {
                "code": "output-unsafe",
                "message": f"output exceeds the {max_output} byte capture limit",
            }
        head = data[:2048].upper()
        if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
            return [], {}, {
                "code": "output-unsafe",
                "message": "XML entity declarations are not accepted from tool output",
            }
        if not data.lstrip().startswith(b"<"):
            return [], {}, {
                "code": "output-unparseable",
                "message": "output is not XML",
            }
        try:
            root = ET.fromstring(data.decode("utf-8", errors="strict"))
        except (ET.ParseError, UnicodeDecodeError, ValueError):
            return [], {}, {
                "code": "output-unparseable",
                "message": "XML could not be parsed",
            }
        if root.tag != "nmaprun":
            return [], {}, {
                "code": "output-unparseable",
                "message": f"unexpected XML root {root.tag!r} (expected 'nmaprun')",
            }

        hosts: list[dict] = []
        truncated = False
        for host_el in root.iter("host"):
            if len(hosts) >= MAX_HOSTS:
                truncated = True
                break
            entry: dict = {"ip": None, "state": None, "hostnames": [], "ports": []}
            addr_el = host_el.find("address")
            if addr_el is not None:
                entry["ip"] = _clean_str(addr_el.get("addr"), 64)
            status_el = host_el.find("status")
            if status_el is not None:
                entry["state"] = _clean_str(status_el.get("state"), 32)
            names: list[str] = []
            for hn in host_el.iter("hostname"):
                name = _clean_str(hn.get("name"), 255)
                if name and name not in names and len(names) < 16:
                    names.append(name)
            entry["hostnames"] = names
            ports_el = host_el.find("ports")
            if ports_el is not None:
                seen_port_entries = 0
                for port_el in ports_el.iter("port"):
                    seen_port_entries += 1
                    if seen_port_entries > 2048:  # bounded even for hostile docs
                        break
                    port_id = port_el.get("portid")
                    try:
                        port_num = int(str(port_id))
                    except (TypeError, ValueError):
                        continue
                    proto = port_el.get("protocol")
                    state_el = port_el.find("state")
                    service_el = port_el.find("service")
                    entry["ports"].append({
                        "port": port_num,
                        "proto": proto if proto in ("tcp", "udp", "sctp") else "tcp",
                        "state": _clean_str(state_el.get("state") if state_el is not None else None, 32) or "unknown",
                        "service": _clean_str(service_el.get("name") if service_el is not None else None, 64) or "",
                    })
            parsed = _parse_host_entry(entry)
            if parsed is not None:
                hosts.append(parsed)

        stats: dict = {"hosts_total": len(hosts)}
        if truncated:
            stats["truncated"] = True
        up = sum(1 for h in hosts if h.get("state") == "up")
        stats["hosts_up"] = up
        runstats = root.find("runstats")
        if runstats is not None:
            finished_el = runstats.find("finished")
            if finished_el is not None:
                try:
                    stats["hosts_total_reported"] = int(str(finished_el.get("hosts")))
                except (TypeError, ValueError):
                    pass
        return hosts, stats, None


def _kill_group(proc: subprocess.Popen) -> None:
    """Terminate then kill the child's whole process group (POSIX)."""
    import errno

    if proc.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except OSError as exc:  # already gone / not a group leader
        if exc.errno != errno.ESRCH:
            try:
                proc.terminate()
            except OSError:
                pass
    try:
        proc.wait(timeout=TERM_GRACE_SECONDS)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except OSError:
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:  # pragma: no cover
        pass
