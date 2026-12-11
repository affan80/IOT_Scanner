"""Application smoke test — run as a standalone script, NOT inside pytest.

`server/app.py` calls `eventlet.monkey_patch()` at import time; doing that inside
the pytest process can corrupt the running test harness. This script imports the
app in a fresh interpreter, exercises the Flask test client against /api/health,
and exits non-zero on any failure. CI runs it AFTER `prisma generate` (the prisma
client raises RuntimeError on import until it has been generated).

Exit codes: 0 = healthy, 1 = failure.
"""

import os
import sys

os.environ.setdefault("FLASK_ENV", "development")
os.environ.setdefault("SECRET_KEY", "smoke-test-not-a-real-secret")

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))


def main() -> int:
    try:
        import app  # noqa: F401  (importing registers routes)
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: could not import server/app.py: {type(exc).__name__}: {exc}")
        return 1

    try:
        client = app.app.test_client()
        response = client.get("/api/health")
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: /api/health request raised: {type(exc).__name__}: {exc}")
        return 1

    if response.status_code != 200:
        print(f"FAIL: /api/health returned HTTP {response.status_code}")
        return 1

    payload = response.get_json(silent=True) or {}
    if payload.get("status") != "healthy":
        print(f"FAIL: /api/health payload unexpected: {payload!r}")
        return 1

    # The route-registration regression: /api/risk-assessment must exist even
    # though it is defined near the end of app.py.
    risk = client.get("/api/risk-assessment")
    # 503 (DB unavailable) is acceptable in CI; a 404 means the route never registered.
    if risk.status_code == 404:
        print("FAIL: /api/risk-assessment not registered (entrypoint-order regression)")
        return 1

    print(f"SMOKE OK: import + /api/health 200 + /api/risk-assessment HTTP {risk.status_code}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
