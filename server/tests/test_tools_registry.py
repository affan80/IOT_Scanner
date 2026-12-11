"""Issue #14 — tool registry, adapter discovery, and the /api/tools surface.

The registry is explicit and trust-gated: only allow-listed ids with valid
manifests can register; duplicates are refused; health states (installed /
unavailable / unhealthy) are distinct; only installed+selectable adapters may
be chosen for jobs; gated tools (arp-scan, scapy) are listed with reasons but
cannot be registered. API endpoints inherit the Project 1 auth guard.
"""

import copy

import pytest

from security_models import AuditEvent, make_session_factory
from security_testbed import (  # noqa: F401
    ADMIN,
    bootstrap_admin,
    client,
    create_scope,
    login_as,
    security_app,
    seed_user,
)
from tools.nmap_adapter import NmapAdapter
from tools.registry import (
    RegistryError,
    ToolRegistry,
    get_default_registry,
)
from tools_stubs import make_stub_tool

SECRET_DIR = "/definitely/not/on/path"


class _FakeAdapter:
    """Adapter-shaped object with a valid manifest for trust-model tests."""

    def __init__(self, manifest_id, *, version="1.0.0"):
        base = NmapAdapter()._build_manifest()
        base["id"] = manifest_id
        base["version"] = version
        from tools.contract import validate_manifest

        self.manifest = validate_manifest(base)


# --------------------------------------------------------------------------- #
# Registry mechanics
# --------------------------------------------------------------------------- #
def test_default_registry_lists_nmap():
    registry = get_default_registry()
    assert "nmap" in registry.ids()
    summary = registry.summary(refresh_health=True)
    entry = next(t for t in summary["registered"] if t["id"] == "nmap")
    assert entry["contract_version"] == "1.0.0"
    assert summary["result_schema"] == "iot.tool-result/1"
    assert entry["capabilities"] == ["network-discovery", "service-discovery"]


def test_gated_tools_listed_with_reasons_and_not_registered():
    registry = get_default_registry()
    summary = registry.summary(refresh_health=False)
    gated_ids = {g["id"] for g in summary["gated"]}
    assert {"arp-scan", "scapy"} <= gated_ids
    assert all(g["reason"].strip() for g in summary["gated"])
    assert "arp-scan" not in registry.ids()
    assert "scapy" not in registry.ids()


def test_untrusted_adapter_id_rejected():
    registry = ToolRegistry()
    with pytest.raises(RegistryError) as excinfo:
        registry.register(_FakeAdapter("evil-scanner"))
    assert "allow-list" in str(excinfo.value)


def test_gated_adapter_id_rejected_even_if_allow_listed():
    # An adapter claiming a gated id must be refused with the gating reason,
    # even when someone has allow-listed the id (defence in depth).
    import tools.registry as registry_module

    registry = ToolRegistry()
    saved = registry_module.TRUSTED_ADAPTER_IDS
    registry_module.TRUSTED_ADAPTER_IDS = saved + ("arp-scan",)
    try:
        with pytest.raises(RegistryError) as excinfo:
            registry.register(_FakeAdapter("arp-scan"))
        assert "gated" in str(excinfo.value)
    finally:
        registry_module.TRUSTED_ADAPTER_IDS = saved


def test_duplicate_registration_rejected():
    registry = ToolRegistry()
    registry.register(NmapAdapter(binary_path=SECRET_DIR))
    with pytest.raises(RegistryError) as excinfo:
        registry.register(NmapAdapter(binary_path=SECRET_DIR))
    assert "already registered" in str(excinfo.value)


def test_invalid_manifest_rejected_at_registration():
    registry = ToolRegistry()
    adapter = NmapAdapter(binary_path=SECRET_DIR)
    adapter.manifest.raw["id"] = "Not-A-Slug"
    with pytest.raises(RegistryError):
        registry.register(adapter)


def test_no_filesystem_plugin_discovery():
    """Registration is explicit: building the default registry discovers
    exactly the built-in adapters, never modules from disk."""
    assert get_default_registry().ids() == ("nmap",)


# --------------------------------------------------------------------------- #
# Health states (installed / unavailable / unhealthy are distinct)
# --------------------------------------------------------------------------- #
def _registry_with(tmp_path, binary):
    registry = ToolRegistry()
    registry.register(NmapAdapter(binary_path=str(binary)))
    return registry


def test_health_installed_with_version(tmp_path):
    stub = make_stub_tool(tmp_path)
    registry = _registry_with(tmp_path, stub)
    health = registry.get("nmap").check_health()
    assert health.state == "installed"
    assert health.tool_version.startswith("7.")
    assert registry.selectable_ids() == ["nmap"]


def test_health_unavailable_when_binary_missing(tmp_path):
    registry = _registry_with(tmp_path, tmp_path / "no-such-binary")
    health = registry.get("nmap").check_health()
    assert health.state == "unavailable"
    assert registry.selectable_ids() == []


def test_health_unhealthy_when_version_probe_fails(tmp_path, monkeypatch):
    stub = make_stub_tool(tmp_path, name="broken-nmap")
    monkeypatch.setenv("FAKE_VERSION_EXIT", "3")
    registry = _registry_with(tmp_path, stub)
    health = registry.get("nmap").check_health()
    assert health.state == "unhealthy"
    assert registry.selectable_ids() == []


def test_health_states_are_mutually_exclusive_in_listing(tmp_path):
    stub = make_stub_tool(tmp_path)
    registry = _registry_with(tmp_path, stub)
    entries = registry.list_tools(refresh_health=True)
    assert entries[0]["health"]["state"] in ("installed", "unavailable", "unhealthy")


# --------------------------------------------------------------------------- #
# API surface (auth inherited from the security guard)
# --------------------------------------------------------------------------- #
@pytest.fixture()
def tools_app(security_app):  # noqa: F811
    from tools_api import register_tools

    register_tools(security_app)
    return security_app


@pytest.fixture()
def tools_client(tools_app):
    return tools_app.test_client()


def _login_admin(client):  # noqa: F811
    bootstrap_admin(client)
    login_as(client, ADMIN, "correct horse battery")


def test_tools_list_requires_authentication(tools_client):
    resp = tools_client.get("/api/tools")
    assert resp.status_code == 401


def test_tools_list_for_viewer(tools_client):
    _login_admin(tools_client)
    resp = tools_client.get("/api/tools")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["contract_version"] == "1.0.0"
    assert body["result_schema"] == "iot.tool-result/1"
    ids = [t["id"] for t in body["registered"]]
    assert "nmap" in ids
    nmap_entry = next(t for t in body["registered"] if t["id"] == "nmap")
    assert {"id", "title", "category", "timeout_s"} <= set(nmap_entry["profiles"][0])
    assert {g["id"] for g in body["gated"]} >= {"arp-scan", "scapy"}


def test_tool_detail_and_gated_detail(tools_client):
    _login_admin(tools_client)
    resp = tools_client.get("/api/tools/nmap")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["id"] == "nmap"
    assert body["manifest"]["execution_mode"] == "subprocess-argv"
    assert body["health"]["state"] in ("installed", "unavailable", "unhealthy")

    resp = tools_client.get("/api/tools/arp-scan")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["status"] == "gated"
    assert "arp-scan" in body["reason"]

    resp = tools_client.get("/api/tools/does-not-exist")
    assert resp.status_code == 404


def test_validate_requires_operator_role(tools_client):
    _login_admin(tools_client)
    scope_id = create_scope(tools_client, ["192.0.2.0/24"], ["passive", "active"]).get_json()["id"]
    # viewer cannot validate
    seed_user(tools_client.application, "peeker", "viewer-password-1", "viewer")
    login_as(tools_client, "peeker", "viewer-password-1")
    resp = tools_client.post("/api/tools/nmap/validate", json={
        "scope_id": scope_id, "profile_id": "discovery.ping",
        "targets": ["192.0.2.10"],
    })
    assert resp.status_code == 403


def test_validate_accepts_safe_request_and_previews_argv(tools_client):
    _login_admin(tools_client)
    scope_id = create_scope(tools_client, ["192.0.2.0/24"], ["passive", "active"]).get_json()["id"]
    resp = tools_client.post("/api/tools/nmap/validate", json={
        "scope_id": scope_id, "profile_id": "discovery.ping",
        "targets": ["192.0.2.10", "192.0.2.0/25"],
    })
    assert resp.status_code == 200, resp.get_data(as_text=True)
    body = resp.get_json()
    assert body["valid"] is True
    assert body["category"] == "active"
    # argv preview: predefined template + evidence placeholder + targets only
    template = ["-sn", "-PE", "-PP", "-PS21,22,80,443,3389"]
    assert body["argv_preview"][:4] == template
    assert body["argv_preview"][4:6] == ["-oX", "{evidence-file}"]
    assert body["argv_preview"][6:] == ["192.0.2.10/32", "192.0.2.0/25"]
    assert body["effective_timeout_s"] == 300


def test_validate_rejects_hostile_target(tools_client):
    _login_admin(tools_client)
    scope_id = create_scope(tools_client, ["192.0.2.0/24"], ["active"]).get_json()["id"]
    for bad in ("192.0.2.1; rm -rf /", "$(id)", "-oG /tmp/x", "lab-device.example"):
        resp = tools_client.post("/api/tools/nmap/validate", json={
            "scope_id": scope_id, "profile_id": "discovery.ping", "targets": [bad],
        })
        assert resp.status_code == 400, bad
        body = resp.get_json()
        assert body["valid"] is False
        assert body["violations"]


def test_validate_rejects_out_of_scope_target(tools_client):
    _login_admin(tools_client)
    scope_id = create_scope(tools_client, ["192.0.2.0/24"], ["active"]).get_json()["id"]
    resp = tools_client.post("/api/tools/nmap/validate", json={
        "scope_id": scope_id, "profile_id": "discovery.ping", "targets": ["203.0.113.9"],
    })
    assert resp.status_code == 400
    body = resp.get_json()
    assert any("outside the approved scope" in v for v in body["violations"])


def test_validate_rejects_unknown_profile(tools_client):
    _login_admin(tools_client)
    scope_id = create_scope(tools_client, ["192.0.2.0/24"], ["active"]).get_json()["id"]
    resp = tools_client.post("/api/tools/nmap/validate", json={
        "scope_id": scope_id, "profile_id": "--script evil", "targets": ["192.0.2.10"],
    })
    assert resp.status_code == 400
    assert resp.get_json()["valid"] is False


def test_validate_isolates_organisations(tools_client):
    _login_admin(tools_client)
    # A different organisation's scope: same 404 as a missing scope.
    org_id, other_user = seed_user(tools_client.application, "rival-org", "rival-password-1", "admin", org_id=None)
    from security_models import ApprovedScope, make_session_factory

    store = tools_client.application.extensions["security"]
    with make_session_factory(store["engine"])() as session:
        foreign = ApprovedScope(organisation_id=org_id, name="rival-lab",
                                networks=["10.0.0.0/8"], allowed_profiles=["active"])
        session.add(foreign)
        session.commit()
        foreign_id = foreign.id
    resp = tools_client.post("/api/tools/nmap/validate", json={
        "scope_id": foreign_id, "profile_id": "discovery.ping", "targets": ["10.0.0.1"],
    })
    assert resp.status_code == 404
    resp = tools_client.post("/api/tools/nmap/validate", json={
        "scope_id": 999999, "profile_id": "discovery.ping", "targets": ["192.0.2.10"],
    })
    assert resp.status_code == 404


def test_validate_rejects_malformed_body(tools_client):
    _login_admin(tools_client)
    scope_id = create_scope(tools_client, ["192.0.2.0/24"], ["active"]).get_json()["id"]
    for payload in (
        {"profile_id": "discovery.ping", "targets": ["192.0.2.10"]},              # no scope_id
        {"scope_id": "abc", "profile_id": "discovery.ping", "targets": ["x"]},     # scope_id not int
        {"scope_id": scope_id, "profile_id": "discovery.ping", "targets": []},     # empty targets
        {"scope_id": scope_id, "profile_id": "discovery.ping", "targets": "192.0.2.1"},  # not a list
        {"scope_id": scope_id, "profile_id": "discovery.ping",
         "targets": [str(i) for i in range(600)]},                                 # too many
    ):
        resp = tools_client.post("/api/tools/nmap/validate", json=payload)
        assert resp.status_code == 400, payload


def test_validate_audits_accept_and_reject(tools_client):
    _login_admin(tools_client)
    scope_id = create_scope(tools_client, ["192.0.2.0/24"], ["active"]).get_json()["id"]
    tools_client.post("/api/tools/nmap/validate", json={
        "scope_id": scope_id, "profile_id": "discovery.ping", "targets": ["192.0.2.10"],
    })
    tools_client.post("/api/tools/nmap/validate", json={
        "scope_id": scope_id, "profile_id": "discovery.ping", "targets": ["not-an-ip"],
    })
    store = tools_client.application.extensions["security"]
    with make_session_factory(store["engine"])() as session:
        actions = [row.action for row in session.query(AuditEvent)
                   .filter(AuditEvent.action.like("tool.%")).all()]
    assert "tool.validate" in actions
    assert "tool.validate_rejected" in actions


def test_validate_unknown_tool_404(tools_client):
    _login_admin(tools_client)
    resp = tools_client.post("/api/tools/nope/validate", json={
        "scope_id": 1, "profile_id": "discovery.ping", "targets": ["192.0.2.10"],
    })
    assert resp.status_code == 404
