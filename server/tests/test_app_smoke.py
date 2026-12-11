"""Runs app_smoke_standalone.py in a subprocess so eventlet.monkey_patch()
never executes inside the pytest process.

Requires the prisma client to be generated first (`prisma generate` in
server/); otherwise the subprocess fails with the explicit RuntimeError
from prisma-client-py, which the assertion below surfaces verbatim.
"""

import os
import subprocess
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SERVER_DIR = TESTS_DIR.parent
STANDALONE = TESTS_DIR / "app_smoke_standalone.py"


def test_app_smoke_in_subprocess():
    env = dict(os.environ)
    env.setdefault("FLASK_ENV", "development")
    env.setdefault("SECRET_KEY", "smoke-test-not-a-real-secret")
    result = subprocess.run(
        [sys.executable, str(STANDALONE)],
        capture_output=True,
        text=True,
        timeout=180,
        cwd=SERVER_DIR,
        env=env,
    )
    assert result.returncode == 0, (
        "app smoke test failed (if the message says the client hasn't been "
        "generated, run `prisma generate` inside server/ first)\n"
        f"--- stdout ---\n{result.stdout}\n--- stderr ---\n{result.stderr}"
    )
    assert "SMOKE OK" in result.stdout
