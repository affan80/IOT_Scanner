"""Issue #13 — versioned tool adapter contract and capability schema.

Valid manifests are accepted; every class of violation is rejected with a
complete (non-fail-fast) error list; contract-version compatibility is
enforced; manifests are deep-copied so later mutation cannot change a
registered adapter's declared behaviour.
"""

import copy

import pytest

from tools.contract import (
    ADAPTER_CONTRACT_VERSION,
    ERROR_CODES,
    HealthReport,
    ManifestError,
    is_compatible_contract,
    parse_semver,
    validate_manifest,
)
from tools.nmap_adapter import NmapAdapter


@pytest.fixture()
def base_manifest():
    return NmapAdapter()._build_manifest()


def _mutate(base, **changes):
    manifest = copy.deepcopy(base)
    manifest.update(changes)
    return manifest


def test_valid_nmap_manifest_is_accepted(base_manifest):
    manifest = validate_manifest(base_manifest)
    assert manifest.id == "nmap"
    assert manifest.contract_version == ADAPTER_CONTRACT_VERSION
    profile_ids = [p["id"] for p in manifest.profiles]
    assert profile_ids == [
        "discovery.ping", "discovery.tcp-top100", "discovery.syn-top100",
    ]


def test_missing_required_key_is_rejected(base_manifest):
    broken = copy.deepcopy(base_manifest)
    del broken["resource_limits"]
    with pytest.raises(ManifestError) as excinfo:
        validate_manifest(broken)
    assert any("resource_limits" in e for e in excinfo.value.errors)


def test_missing_keys_are_collected_not_fail_fast(base_manifest):
    broken = copy.deepcopy(base_manifest)
    for key in ("id", "version", "contract_version", "profiles", "selectable"):
        del broken[key]
    with pytest.raises(ManifestError) as excinfo:
        validate_manifest(broken)
    missing = {k for k in ("id", "version", "contract_version", "profiles", "selectable")
               if any(f"'{k}'" in e for e in excinfo.value.errors)}
    assert missing == {"id", "version", "contract_version", "profiles", "selectable"}


@pytest.mark.parametrize("raw", [None, [], "nmap", 42])
def test_non_object_manifest_rejected(raw):
    with pytest.raises(ManifestError):
        validate_manifest(raw)


@pytest.mark.parametrize("bad_id", ["Nmap", "nmap scanner", "x", "n" * 40, "", "nmap!"])
def test_invalid_identity_slug_rejected(base_manifest, bad_id):
    with pytest.raises(ManifestError) as excinfo:
        validate_manifest(_mutate(base_manifest, id=bad_id))
    assert any("id:" in e for e in excinfo.value.errors)


@pytest.mark.parametrize("bad_version", ["1.0", "v1.0.0", "1.0.0-rc1", "", None, "1.0.0.0"])
def test_invalid_semver_rejected(base_manifest, bad_version):
    with pytest.raises(ManifestError) as excinfo:
        validate_manifest(_mutate(base_manifest, version=bad_version))
    assert any("version:" in e for e in excinfo.value.errors)


@pytest.mark.parametrize("bad_contract", ["2.0.0", "1.1.0", "0.9.0", "not-semver", None])
def test_incompatible_contract_version_rejected(base_manifest, bad_contract):
    with pytest.raises(ManifestError) as excinfo:
        validate_manifest(_mutate(base_manifest, contract_version=bad_contract))
    assert any("contract_version" in e for e in excinfo.value.errors)


def test_contract_compatibility_rules():
    assert is_compatible_contract("1.0.0")
    assert not is_compatible_contract("2.0.0")      # newer major
    assert not is_compatible_contract("1.1.0")      # requires newer features
    assert not is_compatible_contract("0.9.0")      # older major
    assert not is_compatible_contract("garbage")
    assert parse_semver("1.0.0") == (1, 0, 0)
    assert parse_semver("1.0") is None


def test_duplicate_profile_ids_rejected(base_manifest):
    broken = copy.deepcopy(base_manifest)
    broken["profiles"][1] = copy.deepcopy(broken["profiles"][0])
    with pytest.raises(ManifestError) as excinfo:
        validate_manifest(broken)
    assert any("duplicate profile id" in e for e in excinfo.value.errors)


@pytest.mark.parametrize(
    "changes, fragment",
    [
        ({"category": "unknown"}, "category"),
        ({"argv_template": []}, "argv_template"),
        ({"argv_template": ["-sn\nextra"]}, "control characters"),
        ({"timeout_s": 0}, "timeout_s"),
        ({"max_targets": -1}, "max_targets"),
        ({"requires_root": "yes"}, "requires_root"),
        ({"requires_approval": 1}, "requires_approval"),
        ({"id": "Bad Profile"}, "id"),
    ],
)
def test_invalid_profile_rejected(base_manifest, changes, fragment):
    broken = copy.deepcopy(base_manifest)
    broken["profiles"][0].update(changes)
    with pytest.raises(ManifestError) as excinfo:
        validate_manifest(broken)
    assert any(fragment in e for e in excinfo.value.errors)


def test_unknown_capability_and_permission_rejected(base_manifest):
    broken = copy.deepcopy(base_manifest)
    broken["capabilities"] = ["network-discovery", "mind-control"]
    broken["permissions"] = ["network-probe", "teleport"]
    with pytest.raises(ManifestError) as excinfo:
        validate_manifest(broken)
    messages = "; ".join(excinfo.value.errors)
    assert "mind-control" in messages and "teleport" in messages


def test_unknown_error_mapping_code_rejected(base_manifest):
    broken = copy.deepcopy(base_manifest)
    broken["error_mapping"] = {"boom": "explode"}
    with pytest.raises(ManifestError) as excinfo:
        validate_manifest(broken)
    assert any("explode" in e for e in excinfo.value.errors)


def test_error_mapping_requires_known_codes_only(base_manifest):
    broken = copy.deepcopy(base_manifest)
    broken["error_mapping"] = {}
    with pytest.raises(ManifestError) as excinfo:
        validate_manifest(broken)
    assert any("error_mapping" in e for e in excinfo.value.errors)


def test_resource_limits_validated(base_manifest):
    broken = copy.deepcopy(base_manifest)
    broken["resource_limits"] = {"timeout_s": 0, "max_output_bytes": -5,
                                 "max_targets": "many", "max_concurrent": 0}
    with pytest.raises(ManifestError) as excinfo:
        validate_manifest(broken)
    errors = "; ".join(excinfo.value.errors)
    assert "timeout_s" in errors and "max_output_bytes" in errors
    assert "max_targets" in errors and "max_concurrent" in errors


def test_health_block_validated(base_manifest):
    broken = copy.deepcopy(base_manifest)
    broken["health"] = {"mode": "psychic", "args": [], "pattern": "", "timeout_s": 0}
    with pytest.raises(ManifestError) as excinfo:
        validate_manifest(broken)
    errors = "; ".join(excinfo.value.errors)
    assert "health.mode" in errors and "health.args" in errors
    assert "health.pattern" in errors and "health.timeout_s" in errors


def test_scope_containment_contract_enforced(base_manifest):
    broken = copy.deepcopy(base_manifest)
    broken["scope"] = {"requires_approved_scope": True, "target_containment": "trust-me"}
    with pytest.raises(ManifestError) as excinfo:
        validate_manifest(broken)
    assert any("target_containment" in e for e in excinfo.value.errors)


def test_manifest_is_deep_copied_on_validation(base_manifest):
    raw = copy.deepcopy(base_manifest)
    manifest = validate_manifest(raw)
    raw["profiles"][0]["argv_template"] = ["--evil"]
    raw["id"] = "evil"
    assert manifest.raw["profiles"][0]["argv_template"] != ["--evil"]
    assert manifest.id == "nmap"


def test_health_report_states_are_closed_vocabulary():
    assert HealthReport("installed", tool_version="7.97").state == "installed"
    with pytest.raises(ValueError):
        HealthReport("works-on-my-machine")


def test_runtime_error_codes_are_all_documented():
    """Every error code in the contract vocabulary appears in the docs."""
    docs = (
        __import__("pathlib")
        .Path(__file__).resolve().parent.parent.parent
        / "docs" / "TOOL_ADAPTERS.md"
    )
    text = docs.read_text(encoding="utf-8")
    for code in ERROR_CODES:
        assert f"`{code}`" in text, f"error code {code!r} missing from docs/TOOL_ADAPTERS.md"
