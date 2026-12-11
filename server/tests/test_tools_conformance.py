"""Issue #16 — adapter conformance suite and normalized result schema.

The reusable suite (tools/conformance.py) is driven against the nmap adapter
through a controllable harness (stub binary + canned evidence), and against
deliberately broken adapters to prove it actually catches violations.
"""

import threading

import pytest

from tools.conformance import (
    HOSTILE_OUTPUTS,
    HOSTILE_TARGETS,
    ConformanceHarness,
    run_conformance,
)
from tools.nmap_adapter import NmapAdapter
from tools.results import RESULT_SCHEMA_VERSION, validate_result_dict
from tools_stubs import GOOD_XML, make_stub_tool, write_fixture


class StubNmapHarness(ConformanceHarness):
    """Harness binding the nmap adapter to a stub binary with canned XML.

    ``simulates_slow_tool`` / ``supports_cancellation`` enable the lifecycle
    checks: the stub only sleeps for the harness's dedicated slow targets, so
    the completed-run checks stay fast.
    """

    simulates_slow_tool = True
    supports_cancellation = True

    def __init__(self, tmp_path, monkeypatch):
        stub = make_stub_tool(tmp_path)
        canned = write_fixture(tmp_path, "canned.xml", GOOD_XML)
        monkeypatch.setenv("FAKE_NMAP_XML", str(canned))
        monkeypatch.setenv("FAKE_DELAY", "5")
        monkeypatch.setenv("FAKE_DELAY_TARGETS", "192.0.2.30,192.0.2.31")
        adapter = NmapAdapter(binary_path=str(stub))
        super().__init__(adapter)
        self._tmp_path = tmp_path

    def execute(self, targets, profile_id=None, *, cancel_event=None, deadline_s=None):
        profile_id = profile_id or self.adapter.manifest.profiles[0]["id"]
        return self.adapter.execute(
            targets,
            profile_id,
            scope_networks=self.scope_networks,
            allowed_profiles=self.allowed_profiles,
            approval_granted=self.approval_granted,
            cancel_event=cancel_event,
            deadline_s=deadline_s,
        )


class BrokenAdapter:
    """A contract-valid adapter whose BEHAVIOUR violates the safety rules:
    it accepts any target (including hostile injection payloads) and
    completes without evidence. The conformance suite must catch it."""

    def __init__(self):
        base = NmapAdapter()._build_manifest()
        base["id"] = "fake-tool"  # valid slug (trust list is a registry concern)
        from tools.contract import validate_manifest

        manifest = validate_manifest(base)

        class _ManifestView:  # immutable-ish view, like AdapterManifest
            raw = manifest.raw
            id = manifest.id
            version = manifest.version
            contract_version = manifest.contract_version
            selectable = manifest.selectable
            profiles = manifest.profiles

        self.manifest = _ManifestView()

    def execute(self, targets, profile_id, **kwargs):
        from tools.results import ToolResult

        # Accepts ANYTHING (including hostile targets) — must fail conformance.
        return ToolResult(
            adapter_id=self.manifest.id,
            adapter_version=self.manifest.version,
            contract_version=self.manifest.contract_version,
            profile_id=str(profile_id),
            argv=["fake-tool", *[str(t) for t in targets]],
            started_at="2026-01-01T00:00:00+00:00",
            finished_at="2026-01-01T00:00:01+00:00",
            duration_ms=1000,
            status="completed",
            evidence={"digest_sha256": "", "size_bytes": 0},
        )


# --------------------------------------------------------------------------- #
# Suite passes a compliant adapter
# --------------------------------------------------------------------------- #
def test_nmap_adapter_passes_full_conformance(tmp_path, monkeypatch):
    harness = StubNmapHarness(tmp_path, monkeypatch)
    report = run_conformance(harness.adapter, harness)
    names = [c.name for c in report.failures()]
    assert report.passed, f"failed checks: {names}"
    check_names = {c.name for c in report.checks}
    assert "contract.manifest-valid" in check_names
    assert "input.hostile-targets-rejected" in check_names
    assert "input.out-of-scope-rejected" in check_names
    assert "output.hostile[output-unsafe]" in check_names
    assert "output.hostile[output-unparseable]" in check_names
    assert "lifecycle.timeout-enforced" in check_names
    assert "lifecycle.cancel-honored" in check_names
    assert "schema.result-validates" in check_names
    assert "schema.evidence-digest" in check_names


def test_conformance_report_serialisable(tmp_path, monkeypatch):
    harness = StubNmapHarness(tmp_path, monkeypatch)
    report = run_conformance(harness.adapter, harness)
    dicts = report.to_dicts()
    assert all({"name", "passed", "detail"} == set(d) for d in dicts)
    assert report.adapter_id == "nmap"


# --------------------------------------------------------------------------- #
# Suite catches a broken adapter
# --------------------------------------------------------------------------- #
def test_conformance_catches_accept_all_adapter():
    adapter = BrokenAdapter()
    report = run_conformance(adapter, _BrokenHarness(adapter))
    assert not report.passed
    failed = {c.name for c in report.failures()}
    # a manifest-valid adapter must still be caught by its behaviour
    assert "input.hostile-targets-rejected" in failed
    assert "input.out-of-scope-rejected" in failed
    assert "schema.evidence-digest" in failed


class _BrokenHarness(ConformanceHarness):
    """Harness for the broken adapter (no stub binary needed)."""

    def __init__(self, adapter):
        super().__init__(adapter)

    def execute(self, targets, profile_id=None, *, cancel_event=None, deadline_s=None):
        return self.adapter.execute(targets, profile_id)


def test_hostile_target_table_has_injection_classes():
    joined = "\n".join(HOSTILE_TARGETS)
    for fragment in ("rm -rf", "$(id)", "`id`", "-oG", "--script", "| nc", "\n"):
        assert fragment in joined, f"hostile target table missing {fragment!r}"


def test_hostile_output_table_has_entity_attacks():
    payloads = [p for p, _ in HOSTILE_OUTPUTS]
    assert any(b"<!DOCTYPE" in p for p in payloads)
    assert any(b"<!ENTITY" in p for p in payloads)
    assert any(p == b"" for p in payloads)


# --------------------------------------------------------------------------- #
# Result schema: versioned, documented, validated
# --------------------------------------------------------------------------- #
def test_result_schema_version_is_documented():
    from pathlib import Path

    docs = Path(__file__).resolve().parent.parent.parent / "docs" / "TOOL_ADAPTERS.md"
    text = docs.read_text(encoding="utf-8")
    assert RESULT_SCHEMA_VERSION in text
    assert "contract_version" in text and "digest_sha256" in text


def test_schema_validator_rejects_broken_payloads():
    good = {
        "schema": RESULT_SCHEMA_VERSION,
        "adapter": {"id": "nmap", "version": "1.0.0", "contract_version": "1.0.0"},
        "profile_id": "discovery.ping",
        "argv": ["nmap", "-sn"],
        "started_at": "2026-01-01T00:00:00+00:00",
        "finished_at": "2026-01-01T00:00:01+00:00",
        "duration_ms": 1000,
        "status": "completed",
        "hosts": [],
        "stats": {},
        "evidence": {"digest_sha256": "ab" * 32, "size_bytes": 12},
    }
    assert validate_result_dict(good) == []
    for mutate, fragment in (
        ({"schema": "iot.tool-result/9"}, "schema"),
        ({"status": "warp"}, "status"),
        ({"argv": [1, 2]}, "argv"),
        ({"error": {"code": "explode", "message": "x"}}, "error.code"),
        ({"evidence": {}}, "digest_sha256"),
        ({"started_at": None}, "started_at"),
    ):
        broken = dict(good)
        broken.update(mutate)
        assert any(fragment in e for e in validate_result_dict(broken)), mutate


def test_timeout_and_cancel_results_validate():
    from pathlib import Path
    import os

    tmp = Path("/tmp")
    stub = make_stub_tool(tmp, name="conf-timeout-stub")
    os.environ["FAKE_DELAY"] = "10"
    os.environ["FAKE_DELAY_TARGETS"] = "192.0.2.30,192.0.2.31"
    try:
        adapter = NmapAdapter(binary_path=str(stub))
        slow = adapter.execute(
            ["192.0.2.30"], "discovery.ping",
            scope_networks=["192.0.2.0/24"], deadline_s=0.5,
        )
        assert slow.status == "timeout"
        assert slow.validate() == []
        event = threading.Event()
        event.set()
        cancelled = adapter.execute(
            ["192.0.2.31"], "discovery.ping",
            scope_networks=["192.0.2.0/24"], cancel_event=event,
        )
        assert cancelled.status == "cancelled"
        assert cancelled.validate() == []
    finally:
        os.environ.pop("FAKE_DELAY", None)
        os.environ.pop("FAKE_DELAY_TARGETS", None)
