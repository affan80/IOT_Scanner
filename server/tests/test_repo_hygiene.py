"""Baseline hygiene tests — stdlib only, no runtime dependencies required.

These run before (and independently of) any heavy imports: syntax health,
secret-leak regression, and configuration-file sanity. Sub-issue #7/#8 of #1.
"""

import compileall
import os
import subprocess
import sys
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parent.parent
REPO_DIR = SERVER_DIR.parent

# Credentials that were committed to history (server/.env). If these strings
# ever reappear in a tracked file, this test fails — see docs/SECURITY_AUDIT.md.
LEAKED_SECRETS = [
    "234567890%40Aa",        # URL-encoded MySQL password from the old server/.env
    "234567890@Aa",          # raw form
    "super-secret-key-change-this",
    "mysql://affan:",
]


def _tracked_files():
    result = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=REPO_DIR,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        return []
    return [Path(p) for p in result.stdout.decode().split("\0") if p]


def test_server_python_files_compile():
    """Every Python file under server/ must be syntactically valid."""
    ok = compileall.compile_dir(
        str(SERVER_DIR), quiet=2, force=True, rx=None, maxlevels=2
    )
    assert ok, "compileall found invalid Python files under server/"


def test_no_tracked_file_contains_leaked_secrets():
    """Regression guard: the committed credentials must never reappear in git."""
    # The test file itself defines the pattern list below, so it trivially
    # matches; every OTHER tracked file must be free of the patterns.
    self_path = Path(__file__).resolve().relative_to(REPO_DIR).as_posix()
    hits = []
    for path in _tracked_files():
        if path.as_posix() == self_path:
            continue
        full = REPO_DIR / path
        if not full.is_file() or full.suffix in {".png", ".jpg", ".ico", ".svg"}:
            continue
        try:
            text = full.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for secret in LEAKED_SECRETS:
            if secret in text:
                hits.append(f"{path}: contains leaked secret pattern")
    assert not hits, "Leaked secret strings found in tracked files:\n" + "\n".join(hits)


def test_gitignore_blocks_env_files():
    gitignore = (REPO_DIR / ".gitignore").read_text(encoding="utf-8")
    assert ".env" in gitignore, ".gitignore must ignore .env"
    assert "!.env.example" in gitignore, ".env.example must stay tracked"


def test_env_example_is_placeholder_only():
    example = SERVER_DIR / ".env.example"
    assert example.is_file(), "server/.env.example must exist"
    text = example.read_text(encoding="utf-8")
    assert "CHANGE_ME" in text, "example file must use CHANGE_ME placeholders"
    for secret in LEAKED_SECRETS:
        assert secret not in text, "example file must not contain real secrets"
    assert 'DATABASE_URL="mysql://' in text, "DATABASE_URL documented in example"


def test_app_py_has_no_permissive_defaults():
    app_py = (SERVER_DIR / "app.py").read_text(encoding="utf-8")
    assert '"secret!"' not in app_py, "hardcoded fallback secret must stay removed"
    assert 'cors_allowed_origins="*"' not in app_py, "wildcard socket CORS must stay removed"
    assert 'debug=True' not in app_py, "always-on debug must stay removed"


def test_prisma_schema_targets_mysql():
    schema = SERVER_DIR / "prisma" / "schema.prisma"
    assert schema.is_file(), "server/prisma/schema.prisma must exist"
    text = schema.read_text(encoding="utf-8")
    assert 'provider = "mysql"' in text, "canonical datasource is MySQL (ADR 0001)"


def test_entrypoint_block_is_last_in_app_py():
    """`socketio.run()` blocks; it must be the last code in the file so every
    route above it gets registered (regression for the risk-assessment bug)."""
    app_py = (SERVER_DIR / "app.py").read_text(encoding="utf-8")
    assert "__main__" in app_py
    assert app_py.rstrip().index("if __name__ == '__main__':") > app_py.index("/api/risk-assessment")


if __name__ == "__main__":
    sys.exit(__import__("pytest").main([__file__, "-v"]))
