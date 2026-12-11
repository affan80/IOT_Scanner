# IOT_Scanner — IoT Defense Grid (Phase 0 baseline)

A local IoT device discovery and monitoring platform: a **Next.js dashboard** wired over
**Socket.IO** to a **Flask realtime backend** that scans with Nmap/Scapy and persists to
**MySQL**.

> Project 0 (issue #1) establishes one canonical application path. Decisions:
> [docs/adr/0001-canonical-stack.md](docs/adr/0001-canonical-stack.md) ·
> Component map: [docs/INVENTORY.md](docs/INVENTORY.md) ·
> Security: [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) ·
> RBAC: [docs/RBAC.md](docs/RBAC.md) ·
> Contributing: [CONTRIBUTING.md](CONTRIBUTING.md)

## Canonical architecture

| Layer | Path | Stack | Entry point |
| --- | --- | --- | --- |
| Frontend | `client/` | Next.js 16 (App Router), React 19, Tailwind 4, socket.io-client | `cd client && npm run dev` → http://localhost:3000 |
| Backend | `server/` | Flask 3.1, Flask-SocketIO (eventlet), prisma-client-py → MySQL 8.x | `sudo bash server/start_realtime.sh` → http://localhost:5001 |
| Legacy (frozen) | `Flask_server/` | old self-contained Flask app | **not part of the canonical path** — retirement plan in the ADR |

The realtime contract (Socket.IO events `new_log`, `traffic_data`, `scan_complete`,
`new_device_discovered`, `tools_update` + `/api/*` REST) lives in `server/app.py` and
`client/app/page.tsx` / `client/app/logs/page.tsx`.

## Quickstart (fresh clone)

Prerequisites: **Python 3.12+**, **Node.js ≥ 20.9 (24 LTS recommended)**, **MySQL 8.x**,
`nmap` (optional but recommended). Packet capture and Nmap need **root**.

```bash
# 1. Bootstrap everything (venv, deps, prisma client, .env template)
bash start.sh

# 2. Configure credentials
edit server/.env          # DATABASE_URL (MySQL), SECRET_KEY, CORS_ORIGINS

# 3. Run the backend
sudo bash server/start_realtime.sh
#    API-only dev without root:  cd server && source venv/bin/activate && FLASK_DEBUG=1 python app.py

# 4. Run the dashboard
cd client && npm run dev   # http://localhost:3000
```

Root tasks (`npm run`): `setup`, `dev:backend`, `dev:client`, `build:client`, `test:backend`.

CI runs on every push/PR (`.github/workflows/ci.yml`): backend hygiene + smoke tests
(`server/tests/`) and a client lint + production build.

## Capability truth table

Honest status per issue #1's requirement to distinguish implemented / simulated / planned
(fully referenced in [docs/INVENTORY.md §4](docs/INVENTORY.md)):

| Capability | Status |
| --- | --- |
| Nmap network + per-IP discovery, stored in MySQL | **Implemented** (needs `nmap`) |
| Packet sniffing with live counters + PCAP export | **Implemented** (needs root) |
| Realtime dashboard, logs, stats, device profiles | **Implemented** |
| Firewall rule store + REST API | **Implemented** |
| Firewall *enforcement* via `pfctl` | **macOS-only** (no Linux backend yet) |
| "Kismet" wireless / "BlueHydra" Bluetooth panels | **Simulated on Linux** — currently macOS-only `airport` / `system_profiler` CLIs; silently empty on Linux |
| Risk scoring / vulnerability lists | **Heuristic placeholder** (substring classification; fixed scores; empty vuln lists) |
| DeviceModal "exploit simulation" | **Visual simulation only** — demonstrates nothing against real devices |
| Server-side auth, RBAC, org isolation, approved scan scopes, approval gates, rate limits, audit trail (Project 1, #9–#12) | **Implemented** (server-side; see [docs/RBAC.md](docs/RBAC.md)) |
| Dashboard login UI + scope-aware scan flow in the client | **Planned** — server enforcement is live; client flow is the next frontend task |
| Distributed sensor grid (Defense Grid target) | **Planned** — starts after Phase 0 (see issue #1 non-goals) |

## Known limitations

- **All `/api/*` routes except `/api/health` and the auth endpoints now require a session**
  (Project 1 deny-by-default). The dashboard client does not render a login UI yet, so
  browser use needs the client login flow (next frontend task); Socket.IO connects are
  rejected without a session.
- The backend boots degraded (API fine, scanning disabled with a logged warning) if the
  `nmap` binary is absent; packet capture still requires root.
- `prisma` (prisma-client-py) is discontinued upstream and `eventlet` is deprecated — both
  are pinned and scheduled for migration in [ADR 0001](docs/adr/0001-canonical-stack.md).
- `API_BASE` is hardcoded to `http://localhost:5001` in three client pages (follow-up:
  `NEXT_PUBLIC_API_BASE`).
- Scanning networks you do not own or are not authorized to test is illegal; this tool is
  for authorized local networks only.

## Documentation map

Current, maintained docs live in `docs/` and this README. The many root-level
`*.md` files (DEPLOYMENT, RAILPACK_*, AUTO_DISCOVERY, RISK_*, …) are older point-in-time
narratives kept for history — where they disagree with the docs above, the docs above win;
they are scheduled for cleanup (ADR migration map).
