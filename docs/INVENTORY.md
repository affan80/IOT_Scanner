# Component Inventory — Current State (Project 0, sub-issue #5)

> Parent: #1 · Sub-issue: #5 · Status: verified against the working tree on 2026-12-11
>
> Scope rules followed: this task only documents; no files are deleted or moved in this
> task (retirement decisions live in the ADR, `docs/adr/0001-canonical-stack.md`, and are
> executed in a later phase).

## 1. Repository shape

74 tracked files across four areas:

| Area | Purpose (as verified by code, not by docs) | Verdict |
| --- | --- | --- |
| `client/` | Next.js 16 App Router dashboard (devices, firewall, logs pages; Socket.IO live updates) | **Canonical frontend** |
| `server/` | Flask + Flask-SocketIO realtime backend, Prisma ORM → MySQL | **Canonical backend** |
| `Flask_server/` | Older, self-contained Flask scanner app (11 Python modules, own README/requirements/Procfile) | **Legacy duplicate — not referenced by the canonical path** |
| repo root | Startup scripts, deployment configs, 9+ overlapping markdown docs, issue-gate workflow | Mixed: several broken or superseded files (below) |

## 2. Runtime entrypoints — what actually works

Verified by reading the code paths end-to-end (not just the docs):

| Entry point | State before this PR | Notes |
| --- | --- | --- |
| `python server/app.py` | Works with caveats | Requires: Python venv, `prisma generate` (client not generated ⇒ `RuntimeError: The Client hasn't been generated yet`), MySQL running. **Bug fixed in this PR:** routes defined *after* the `if __name__ == '__main__':` block (`/api/risk-assessment`) never registered when run directly, because `socketio.run()` blocks the interpreter first. |
| `sudo bash server/start_realtime.sh` | Works | Requires root (Scapy raw sockets / Nmap), `server/venv`, MySQL; kills prior instances on port 5001. |
| `cd client && npm run dev` | **Broken** | `client/package.json` was a copy of the root manifest: scripts did `cd client` *from inside* `client/`, and 5 packages actually imported (`socket.io-client`, `clsx`, `tailwind-merge`, `framer-motion`, `lucide-react`) were absent from the manifest (phantom dependencies that only resolved from a stale lockfile). `npm ci` failed with EUSAGE (lockfile/manifest drift). **Fixed in this PR.** |
| `bash start.sh` (root) | **Broken** | Ran `npm install` inside `server/` (no `package.json` there), generated `run_server.sh` invoking a non-existent npm script, and its final line overwrote the root `Procfile` on every run. **Fixed in this PR.** |
| `npm run server:start` (root manifest) | **Broken** | Points at `cd server && npm start`; `server/` has no npm project. **Fixed in this PR** (root manifest is now a thin task runner). |

## 3. File-by-file inventory

### 3.1 `client/` — canonical frontend (Next.js)

| Path | Responsibility | Status |
| --- | --- | --- |
| `app/layout.tsx` | Root layout, fonts via `next/font/google` | Active |
| `app/page.tsx` | Dashboard: live device table, stats, scan trigger, `io(API_BASE)` socket connection | Active |
| `app/logs/page.tsx` | Live log viewer (Socket.IO `new_log` + REST `/api/logs`) | Active |
| `app/firewall/page.tsx` | Firewall rule CRUD UI against `/api/firewall` | Active |
| `app/middleware.ts` | No-op pass-through middleware (every branch returns `NextResponse.next()`) | Dead scaffolding — candidate for removal later |
| `components/Sidebar.tsx`, `DeviceTable.tsx`, `DeviceModal.tsx`, `StatsCard.tsx` | UI components (`framer-motion` transitions, `lucide-react` icons) | Active |
| `utils.ts` | `cn()` class-merge helper only (`clsx` + `tailwind-merge`) | Active |
| `package.json` / `package-lock.json` | Manifest + lockfile | Manifest was stale/duplicated; repaired in this PR |
| `postcss.config.mjs`, `eslint.config.mjs`, `tsconfig.json`, `next.config.js` | Tooling configs | Active (`autoprefixer` referenced but never installed — removed; Tailwind 4 handles prefixing) |
| `tailwind-animation-fragment.txt` | Stray design-note text file | Not referenced by code — cleanup candidate |
| `app/error.tsx`, `app/not-found.tsx` | — | **Absent** (no custom error/404 pages); follow-up item |
| `.env*` for `NEXT_PUBLIC_API_BASE` | — | **Absent**; `API_BASE` is hardcoded to `http://localhost:5001` in 3 pages — follow-up item |

### 3.2 `server/` — canonical backend (Flask + Socket.IO + Prisma/MySQL)

| Path | Responsibility | Status |
| --- | --- | --- |
| `app.py` | HTTP + Socket.IO API (health, devices, stats, logs, firewall, tools, risk-assessment); background scan orchestration | Active — config defaults repaired + route-order bug fixed in this PR |
| `scanner.py` | `NetworkScanner` (python-nmap — real, needs `nmap` binary), `TrafficSniffer` (Scapy — real, needs root), `WirelessScanner` (**macOS-only**: `/System/Library/PrivateFrameworks/.../airport`), `BluetoothScanner` (**macOS-only**: `system_profiler`) | Active; see §4 honesty matrix |
| `database.py` | `prisma.Prisma` client + persistent background asyncio event loop (`run_async` bridge) | Active; **prisma-client-py is discontinued upstream** — migration planned in ADR |
| `firewall_manager.py` | Applies rules via `sudo pfctl` (macOS Packet Filter), pf anchor files | macOS-only; mislabeled cross-platform elsewhere |
| `advanced_monitoring.py` | — | **Dead code**: imported nowhere |
| `scanner_old.py` | — | **Dead code**: imported nowhere |
| `prisma/schema.prisma` | Models: `Device`, `Log`, `FirewallRule` (datasource `mysql`) | Active |
| `requirements.txt` | Python deps | Unpinned; `mysql-connector-python` declared but never imported — repaired in this PR |
| `.env` | Local secrets | **Was tracked in git — untracked in this PR (sub-issue #7)** |
| `.env.example` | — | **Added in this PR** |
| `security_models.py` | SQLAlchemy 2.0 models: organisations, users, hashed sessions, approved scopes, approvals, scan requests, append-only audit events | **Added in Project 1 (#9–#12)** |
| `security_api.py` | Auth endpoints, deny-by-default `/api/*` guard, RBAC role checks, scope containment validation, intrusive-approval gate, rate limiter, security headers, safe JSON errors, redaction | **Added in Project 1 (#9–#12)** |
| `tools/` | Tool adapter package: `contract.py` (versioned manifest validation), `registry.py` (trust-gated registry + health), `nmap_adapter.py` (safe discovery adapter), `results.py` (`iot.tool-result/1`), `conformance.py` (reusable suite) | **Added in Project 2 (#13–#16)** — see docs/TOOL_ADAPTERS.md |
| `tools_api.py` | `/api/tools` listing + `/api/tools/<id>/validate` dry-run endpoint; org-isolated scope checks; `tool.validate*` audit actions | **Added in Project 2 (#13–#16)** |
| `tests/test_auth.py`, `tests/test_rbac.py`, `tests/test_scope.py`, `tests/test_hardening.py` | Security acceptance suites (33 tests, in-memory SQLite; no eventlet in the pytest process) | **Added in Project 1** |
| `tests/test_tools_contract.py`, `tests/test_tools_registry.py`, `tests/test_nmap_adapter.py`, `tests/test_tools_conformance.py` | Adapter-contract, registry, nmap-safety and conformance suites (121 tests; stub binary so nmap is not required) | **Added in Project 2** |
| `tests/security_testbed.py` | Shared app-building fixture for the security suites | **Added in Project 1** |
| `tests/tools_stubs.py` | Stub tool binary + canned XML fixtures for adapter tests | **Added in Project 2** |
| `job_lifecycle.py` | Pure durable-job state machine: state vocabulary, `LEGAL_TRANSITIONS` table, `IllegalTransition`, terminal states, merged failure-code vocabulary | **Added in Project 3 (#17)** — see docs/JOB_LIFECYCLE.md |
| `job_models.py` | SQLAlchemy 2.0 models `ScanJob` + append-only `JobTransition` on the shared security `Base` (ownership, scope anchor, validated contract, per-state timestamps, evidence refs, #19-ready idempotency/deadline columns) | **Added in Project 3 (#17)** |
| `job_service.py` | Persistence ops: `create_job` (persist-before-dispatch), `transition_job` (validated + audited in one transaction), org-scoped `get_job`/`job_history`, `attach_evidence`, `validate_job_args` (rejects command/credential payloads) | **Added in Project 3 (#17)** |
| `tests/test_job_lifecycle.py`, `tests/test_job_models.py` | State-machine unit tests + persistence/audit/org-isolation/restart-survival suites | **Added in Project 3 (#17)** |
| `job_queue.py` | Bounded wake-up queue (DB is the queue of record) + single local worker: atomic claim, execution-time revalidation (org, active creator, live scope, target containment, registered adapter, profile category, intrusive approval), adapter execution, result/evidence persistence, orphan recovery | **Added in Project 3 (#18)** |
| `tests/test_job_queue.py` | Queue bounds, end-to-end execution against the stub nmap binary, per-rule revalidation, failure/timeout mapping, recovery, thread lifecycle | **Added in Project 3 (#18)** |
| `tests/test_job_policy.py` | Idempotency (org-scoped keys), bounded retryable-only retries, cancellation semantics, deadline expiry, worker cleanup | **Added in Project 3 (#19)** |
| `jobs_api.py` | `/api/jobs` create (idempotent, dry-run validated), org-scoped list/detail, append-only history endpoint, cancel + bounded retry; `job.*` audit actions | **Added in Project 3 (#20)** |
| `tests/test_jobs_api.py` | REST API suites incl. the parent-issue end-to-end authorised discovery on a lab target | **Added in Project 3 (#20)** |
| `start_realtime.sh` | Root-only realtime startup | Active |
| `EVENT_LOOP_FIX.md`, `RISK_BACKEND_ACTIVATION.md` | Narrative fix-notes | Superseded by ADR + README — cleanup candidates |

### 3.3 `Flask_server/` — legacy duplicate backend

Self-contained legacy app; **no canonical-path file imports it**. Its modules overlap heavily with `server/` capabilities:

| Path | Note |
| --- | --- |
| `app.py`, `database.py`, `scanner.py`, `iot_scanner.py` | Older equivalents of the canonical backend's core |
| `advanced_scanner.py`, `ultimate_iot_scanner.py`, `terminal_scanner.py` | Redundant scanner variants (duplicate concern) |
| `url_scanner.py`, `vulnerability_assessor.py`, `device_database.py`, `device_fingerprint.py` | Web/URL scanning + device profiling (capabilities not exposed by the canonical backend UI) |
| `requirements.txt`, `requirements_ultimate.txt`, `runtime.txt`, `Procfile`, `run_dev.sh`, `README.md` | Legacy deployment scaffolding |

Verdict: **retire/merge per ADR §Decision** — keep only after a capability audit confirms
`url_scanner.py` / `vulnerability_assessor.py` are wanted as Phase-2 features.

### 3.4 Repository root

| Path | Responsibility | Status |
| --- | --- | --- |
| `README.md` | Project overview | Stale (pointed at both backends, wrong startup commands) — rewritten in this PR |
| `start.sh` | Fresh-clone bootstrap | Broken — rewritten in this PR |
| `package.json` | Root task runner | Was a duplicate of the client manifest with broken scripts — reduced to a thin task runner in this PR |
| `Procfile`, `.railpack`, `runtime.txt` | Deploy configs (Railpack-era) | Superseded; kept untouched this phase, ADR documents disposition |
| `DEPLOYMENT.md`, `RAILPACK_DEPLOYMENT.md`, `RAILPACK_SUCCESS.md`, `AUTO_DISCOVERY.md`, `README_DEFENSE_GRID.md`, `REALTIME_DEPLOYMENT_GUIDE.md`, `QUICK_START_REALTIME.md`, `RISK_ASSESSMENT.md`, `RISK_DASHBOARD.md`, `VENDOR_DETECTION_FIX.md` | Overlapping narrative docs written at different times | Drift-prone duplicates — superseded by `docs/`; removal planned after Phase 0 merge (list in ADR §Migration) |
| `.github/workflows/sequential-issue-gates.yml` | Issue dependency gate (`blocked`/`ready` labels; auto-closes parents) | Active, works as designed |
| `.github/workflows/ci.yml` | Build/test CI | **Added in this PR** |

## 4. Honesty matrix — implemented vs simulated vs planned

Issue #1 requires the README to distinguish implemented, simulated, and planned
capabilities. Verified against code:

| Capability | Truth | Evidence |
| --- | --- | --- |
| Nmap network discovery | **Implemented** (needs `nmap` binary; risk/type classification is heuristic substring matching on hostname/vendor) | `server/scanner.py` `NetworkScanner` |
| Packet sniffing + PCAP export | **Implemented** (needs root) | `TrafficSniffer`, `/api/logs/export-pcap` |
| MySQL persistence, logs, firewall-rule store | **Implemented** via prisma-client-py | `server/database.py`, `prisma/schema.prisma` |
| Socket.IO realtime dashboard | **Implemented** | `server/app.py` + `client/app/page.tsx`, `logs/page.tsx` |
| "Kismet" wireless scanning | **Not Kismet.** macOS-only `airport` CLI; returns `[]` on Linux, silently | `WirelessScanner.scan()` |
| "BlueHydra" Bluetooth discovery | **Not BlueHydra.** macOS-only `system_profiler`; returns `[]` on Linux, silently | `BluetoothScanner.scan()` |
| Firewall blocking | **macOS-only** (`sudo pfctl`); no Linux backend | `firewall_manager.py` lines 40–61 |
| Risk score | **Heuristic placeholder** (5 if type == IoT Device else 2; `vulnerabilities` list stays empty in network scans) | `NetworkScanner._parse_results` |
| Distributed local sensors / central control plane | **Planned** (Defense Grid, issue #1 non-goals for this phase) | not started |

## 5. Dependency health (checked 2026-12-11)

| Dependency | Where | Health |
| --- | --- | --- |
| Python deps (`server/requirements.txt`) | canonical backend | All unpinned → pinned to current stable versions in this PR |
| `prisma` (prisma-client-py) | ORM | **Upstream discontinued** (RobertCraigie/prisma-client-py#1073). Keep short-term with pin; migrate to SQLAlchemy 2.0 (ADR decision) |
| `eventlet` | async mode | Deprecated upstream; Flask-SocketIO docs recommend gevent/threading — migration path in ADR, **not** changed in Phase 0 (behavioral risk) |
| `mysql-connector-python` | declared, never imported | Removed from requirements (documented here first) |
| Node/npm client deps | `client/` | Manifest ↔ lockfile drift repaired; upgraded to current stable (Next 16.5.1, React 19.3.1, Tailwind 4.3.5) |
| External binaries | runtime | `nmap` required; `airport` / `system_profiler` / `pfctl` macOS-only |

## 6. Acceptance criteria check (sub-issue #5)

- [x] Component inventory links paths to responsibilities — §3
- [x] Actual startup paths and dependencies are verified — §2, §5
- [x] Simulated, placeholder, and implemented features are distinguished — §4
- [x] No files are deleted or moved in this task — inventory only; deletions are planned (ADR), not executed
