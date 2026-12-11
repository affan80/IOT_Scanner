#!/bin/bash
# IOT_Scanner fresh-clone bootstrap (canonical path only — see docs/adr/0001-canonical-stack.md).
#
# What it does:
#   1. Verifies prerequisites (python3, node, npm; nmap recommended)
#   2. Creates server/venv and installs pinned Python deps + prisma client
#   3. Installs client deps from the lockfile
#   4. Creates server/.env from the example if absent (never overwrites)
#
# What it does NOT do: run the servers (root/MySQL required for scanning —
# see "Next steps" printed at the end) or touch Flask_server/ (legacy, frozen).

set -euo pipefail

cd "$(dirname "$0")"

echo "== IOT_Scanner bootstrap =="

for tool in python3 node npm; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: '$tool' is required but not installed." >&2
    exit 1
  fi
done
echo "[ok] python3/node/npm present"
command -v nmap >/dev/null 2>&1 && echo "[ok] nmap present" \
  || echo "[warn] nmap not found — network scanning will be degraded (API still boots)"

# --- Backend (server/) ---
cd server
if [ ! -d venv ]; then
  python3 -m venv venv
  echo "[ok] created server/venv"
fi
# shellcheck disable=SC1091
source venv/bin/activate
pip install -q -r requirements.txt -r requirements-dev.txt
echo "[ok] backend dependencies installed"

prisma generate
echo "[ok] prisma client generated"

if [ ! -f .env ]; then
  cp .env.example .env
  echo "[ok] created server/.env from example — EDIT IT (DB password + SECRET_KEY)"
else
  echo "[ok] server/.env already exists — left untouched"
fi
cd ..

# --- Frontend (client/) ---
cd client
npm ci --no-audit --no-fund
echo "[ok] client dependencies installed (from lockfile)"
cd ..

cat <<'EOF'

== Bootstrap complete — next steps ==

1. Configure the database (MySQL 8.x running):
     edit server/.env  (DATABASE_URL with real credentials, SECRET_KEY)

2. Start the realtime backend (root is required for packet capture / nmap):
     sudo bash server/start_realtime.sh
   ... or without root for API-only development:
     cd server && source venv/bin/activate && FLASK_DEBUG=1 python app.py

3. Start the dashboard:
     cd client && npm run dev     # http://localhost:3000

Docs: README.md, docs/INVENTORY.md, docs/adr/0001-canonical-stack.md,
      docs/SECURITY_AUDIT.md
EOF
