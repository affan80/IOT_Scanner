# Tool Adapters — contract, registry, and result schema (Project 2, issue #3)

Status: implemented for the Project 2 phase (children #13–#16).
Parent: #3 — Tool Registry and adapter SDK. Depends on Project 0 (#1) and
Project 1 (#2: auth, RBAC, approved scopes, audit).

## 1. Purpose and boundaries

The platform integrates security tools through **typed adapters** instead of
executing arbitrary commands assembled by the UI. This phase delivers the
adapter contract, the tool registry, the Nmap discovery adapter, and the
conformance suite. **It deliberately does not schedule or run jobs** — the
orchestration engine (queue, lifecycle, execution records) is Project 3
(issue #4), which will consume `ToolRegistry.selectable_ids()` and
`adapter.execute(...)`.

Initial tool scope (per issue #3): network discovery only — Nmap now;
arp-scan and Scapy are **gated** (§7). Zeek, Suricata, OpenVAS/Greenbone,
Nuclei and protocol-specific checks arrive in later, separate issues.

## 2. Adapter contract `1.0.0` (#13)

`server/tools/contract.py` is the normative implementation; the runtime
constant is `ADAPTER_CONTRACT_VERSION = "1.0.0"`. A manifest is accepted only
when its `contract_version` has the **same major version** and is **not
newer** than the runtime's minor/patch — adapters never silently run against
a contract they were not written for.

Required manifest keys (validation collects *all* violations into one
`ManifestError`; it never fails fast):

| Key | Rules |
| --- | --- |
| `id` | lowercase slug `^[a-z][a-z0-9-]{1,31}$`, globally unique in the registry |
| `version` | strict semver `MAJOR.MINOR.PATCH` of the adapter itself |
| `contract_version` | compatible with the runtime contract (§ above) |
| `title` | non-empty display string |
| `platform` | `linux` \| `macos` \| `linux-or-macos` \| `any` |
| `execution_mode` | `subprocess-argv` \| `library` |
| `capabilities` | non-empty, values from `network-discovery`, `service-discovery`, `os-fingerprint` |
| `input_schema` | declarative schema of the adapter input (`type: object`, typed properties) |
| `permissions` | non-empty, values from `network-probe`, `raw-socket`, `elevated-privileges` |
| `scope` | `requires_approved_scope: bool`, `target_containment: "ip-in-approved-networks"` |
| `profiles` | ≥ 1 predefined profile (below) |
| `resource_limits` | `timeout_s`, `max_output_bytes`, `max_targets`, `max_concurrent` — positive ints |
| `health` | `mode: "version-flag"`, `args`, `pattern` (regex extracting the tool version), `timeout_s` |
| `error_mapping` | condition → code from the closed error vocabulary (§6) |
| `output_schema` | `schema: "iot.tool-result/1"`, `parser` id |
| `evidence` | `capture_output: true`, `digest: "sha256"` |
| `selectable` | bool — whether the adapter may ever be chosen for jobs |

Each **profile** is a server-side, predefined execution recipe:

| Profile key | Rules |
| --- | --- |
| `id` | `^[a-z][a-z0-9._-]{2,63}$`, unique in the adapter |
| `title` | display string |
| `category` | `passive` \| `active` \| `intrusive` — the Project 1 authorisation categories |
| `argv_template` | non-empty list of flag strings; no caller data is ever appended except validated targets |
| `timeout_s`, `max_targets` | positive ints |
| `requires_root`, `requires_approval` | bools; `requires_approval` forces a live `ScanApproval` for the profile's category |

Rejected manifests raise `ManifestError` with a complete violation list —
this is what makes "invalid adapter manifests are rejected" testable
(`server/tests/test_tools_contract.py`).

## 3. Registry and discovery (#14)

`server/tools/registry.py`:

- **Registration is explicit.** No filesystem scanning, no plugin
  auto-import, no dynamic loading. An adapter registers only if (a) its id is
  in the code-level allow-list `TRUSTED_ADAPTER_IDS`, (b) it is not in
  `GATED_TOOLS`, (c) its manifest re-validates at registration time, and
  (d) the id is not already registered.
- **Health states are distinct:** `installed` (binary present, version probe
  matched — version recorded), `unavailable` (binary not found),
  `unhealthy` (present but the version probe failed or mismatched), plus
  `unknown` before the first check.
- **Selection:** `ToolRegistry.selectable_ids()` returns only adapters that
  are registered, marked `selectable`, and currently `installed` — the only
  set Project 3 may schedule.
- **Gated tools** are surfaced in every listing with a machine-readable
  reason but cannot be registered or selected (§7).

API surface (`server/tools_api.py`, blueprint registered after
`register_security`, so the deny-by-default guard, rate limits, and audit
trail all apply):

| Endpoint | Role | Behaviour |
| --- | --- | --- |
| `GET /api/tools` | viewer | registry summary: registered tools, capabilities, profiles, live health, gated list, schema ids. `?detail=full` embeds the manifest |
| `GET /api/tools/<tool_id>` | viewer | manifest + health; gated tools answer `{"status": "gated", "reason": …}`; unknown → 404 |
| `POST /api/tools/<tool_id>/validate` | operator | dry-run validation of `{scope_id, profile_id, targets}` against an **organisation-scoped** approved scope. Never executes. Returns the argv preview + effective timeout, or 400 with violations |

Audit actions: `tool.validate` (accepted dry-runs) and
`tool.validate_rejected` (rejections, incl. scope-not-found) are appended to
the Project 1 audit trail. Org isolation mirrors `security_api`: another
organisation's scope is indistinguishable from a missing one (404).

## 4. Nmap adapter (#15)

`server/tools/nmap_adapter.py`. Manifest `nmap` `1.0.0`, contract `1.0.0`,
execution mode `subprocess-argv`, platform `linux`.

Predefined profiles (the only executable surface):

| Profile | Category | argv template | Limits | Gates |
| --- | --- | --- | --- | --- |
| `discovery.ping` | active | `-sn -PE -PP -PS21,22,80,443,3389` | 300 s, 256 targets | scope + role |
| `discovery.tcp-top100` | active | `-sT --top-ports 100 -T3 -Pn` | 900 s, 64 targets | scope + role |
| `discovery.syn-top100` | intrusive | `-sS --top-ports 100 -T3 -Pn` | 900 s, 64 targets | scope + role + **live approval** + **root** |

Safety pipeline, in order:

1. **Targets are parsed with `ipaddress`** — only single IPs / CIDRs are
   accepted. Shell metacharacters, flags, command substitutions, hostnames,
   and ranges with spaces simply do not parse as addresses, so injection is
   rejected structurally (`invalid-input`), not by pattern matching.
2. **Containment:** every target must be a subnet of an approved scope
   network (`target-out-of-scope` otherwise). IPv4/IPv6 family mismatches
   count as outside the scope.
3. **Profile gating:** the profile must exist; its category must be allowed
   by the scope's `allowed_profiles` (`profile-not-allowed`); `intrusive`
   profiles additionally need a live `ScanApproval` and root privileges
   (`not-authorized`).
4. **Volume cap:** target count is checked against the profile/manifest
   limits before anything spawns.
5. **Execution:** `subprocess.Popen(..., shell=False, start_new_session=True)`
   with argv arrays only. Resource limits are applied child-side
   (`RLIMIT_CPU` = deadline + 5 s, `RLIMIT_AS` 1 GiB, `RLIMIT_NPROC` 64,
   `RLIMIT_NOFILE` 64). XML goes to a private temp file via `-oX <tmpfile>`
   (never to stdout, which is captured only for diagnostics).
6. **Deadline + cancellation:** a poll loop honours a `threading.Event`
   cancel and the effective deadline (`min(profile timeout, caller
   deadline)`). On either, the **whole process group** gets SIGTERM then
   SIGKILL — verified in tests via the child's recorded pid.
7. **Evidence:** the XML file's sha256 digest and size are recorded; the
   recorded `argv` uses the `{evidence-file}` placeholder so records are
   path-free and reproducible.
8. **Version recording:** the health probe's `nmap --version` output is
   parsed and stored in every result (`tool_version`).

The adapter binary is `nmap` from `PATH` by default; override with
`NMAP_BINARY_PATH` (also documented in `server/.env.example`).

## 5. Normalized result schema `iot.tool-result/1` (#16)

`server/tools/results.py`. Every execution — success or failure — returns one
JSON document of schema **`iot.tool-result/1`**:

```json
{
  "schema": "iot.tool-result/1",
  "adapter": {"id": "nmap", "version": "1.0.0", "contract_version": "1.0.0"},
  "profile_id": "discovery.ping",
  "argv": ["-sn", "-PE", "-PP", "-PS21,22,80,443,3389", "-oX", "{evidence-file}", "192.0.2.10/32"],
  "tool_version": "7.97",
  "started_at": "2026-01-01T00:00:00+00:00",
  "finished_at": "2026-01-01T00:00:05+00:00",
  "duration_ms": 5000,
  "status": "completed",
  "hosts": [{"ip": "192.0.2.10", "state": "up",
             "hostnames": ["lab-device.example"],
             "ports": [{"port": 80, "proto": "tcp", "state": "open", "service": "http"}]}],
  "stats": {"hosts_total": 1, "hosts_up": 1, "hosts_total_reported": 1},
  "evidence": {"kind": "nmap-xml", "parser": "nmap-xml/1",
               "digest_sha256": "…64 hex…", "size_bytes": 1234}
}
```

Rules:

- `status` ∈ `completed` | `failed` | `timeout` | `cancelled`. Failures carry
  `error: {code, message}` instead of raising; messages are bounded and
  stripped of control characters, so hostile output cannot smuggle content
  into logs or the API.
- Raw tool output is **never embedded** — only the digest/size reference.
  Persisting evidence blobs is Project 3 work.
- Parsing is defensive (`parse_output`): non-XML, wrong root, truncation and
  invalid UTF-8 → `output-unparseable`; any DOCTYPE/ENTITY declaration →
  `output-unsafe` (XML entity attacks are rejected outright); output above
  `max_output_bytes` → `output-unsafe`; host count capped at 4096
  (`stats.truncated: true`), port entries capped per host, duplicates
  collapsed. Parsed strings are length-bounded and null-byte-stripped.
- `validate_result_dict` is the structural validator used by the conformance
  suite and available to future consumers.

## 6. Error codes (closed vocabulary)

`invalid-input` · `target-out-of-scope` · `profile-not-allowed` ·
`not-authorized` · `tool-missing` · `tool-version-unknown` · `spawn-failure` ·
`timeout` · `cancelled` · `tool-crashed` · `output-unsafe` ·
`output-unparseable` · `internal-error`

Any other code in a result is a conformance failure.

## 7. Gated tools (per #16)

| Tool | Status | Reason |
| --- | --- | --- |
| arp-scan | gated | Interface binding and raw-frame privileges are sensor-platform-specific and must be tested before an adapter is allowed — later issue. |
| scapy | gated | Packet crafting is gated until narrowly scoped profiles and raw-socket safety are tested — later issue. |

They appear in `GET /api/tools` under `gated` with these reasons; the
registry refuses to register them even if someone allow-lists the id.

## 8. Conformance suite (#16)

`server/tools/conformance.py` runs any adapter through grouped checks:
contract (manifest valid, version compatible, profiles predefined), input
safety (unknown profile, hostile targets table, out-of-scope, empty), output
safety (hostile output table incl. entity bombs and binary garbage), lifecycle
(timeout, cancellation — via a harness that simulates a slow tool), and
schema (result validates, schema id declared, error codes known, evidence
digest present). The suite returns a `ConformanceReport` and is asserted
green for nmap in CI (`server/tests/test_tools_conformance.py`), including a
negative case: a contract-valid adapter that accepts hostile targets must be
caught by its behaviour.

## 9. Test map (acceptance criteria)

| Criterion (issue #3) | Tests |
| --- | --- |
| Versioned adapter interface + schema package exist | `tools/contract.py`, `tools/results.py` |
| Registry lists tools + capabilities | `test_tools_registry.py` |
| installed / unavailable / unhealthy distinct | `test_tools_registry.py` (stub binary) |
| Nmap supports only approved predefined profiles | `test_nmap_adapter.py::test_argv_*` |
| Inputs validated; injection impossible | `test_nmap_adapter.py::test_hostile_targets_*`, registry API tests |
| Timeouts, cancellation, limits, cleanup tested | `test_nmap_adapter.py::test_timeout_*`, `::test_cancellation_*` |
| Documented, versioned result schema | this doc §5 + `test_tools_conformance.py` |
| Malformed + hostile output covered | `test_nmap_adapter.py` parametrised cases, `tools/conformance.HOSTILE_OUTPUTS` |
| Conformance suite runs in CI | `test_tools_conformance.py::test_nmap_adapter_passes_full_conformance` |
| arp-scan / Scapy separately gated | `test_tools_registry.py::test_gated_*` |
