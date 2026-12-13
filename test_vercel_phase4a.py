"""
Phase 4A Tests: Vercel Platform Foundations & Serverless Migration Safety
Covers Vercel production/preview detection, fail-safes, cookie Secure defaults,
Vercel client IP extraction & malformed-header defense, vercel.json / .vercelignore /
pyproject.toml CDN rules, cold-start migration skipping, and explicit migrate.py runs.
"""

from __future__ import annotations

import fnmatch
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from typing import Any, Dict

import pytest
from starlette.requests import Request
from starlette.responses import Response
from starlette.testclient import TestClient

import turso_serverless

import db
import main
import migrate

REPO_ROOT = Path(__file__).resolve().parent


@pytest.fixture()
def clean_env(tmp_path, monkeypatch):
    """Provide an isolated temporary SQLite path and clear deployment env vars."""
    for var in (
        "ENVIRONMENT",
        "RENDER",
        "VERCEL",
        "VERCEL_ENV",
        "SECRET_KEY",
        "TURSO_DATABASE_URL",
        "TURSO_AUTH_TOKEN",
        "COOKIE_SECURE",
        "TRUST_PROXY_HEADERS",
        "ALLOWED_ORIGINS",
        "DEBUG",
    ):
        monkeypatch.delenv(var, raising=False)

    test_db = tmp_path / "phase4a_test.db"
    monkeypatch.setattr(main, "DB_NAME", str(test_db))
    main.auth_rate_limiter.clear()
    yield test_db
    main.auth_rate_limiter.clear()


def _make_fake_request(
    headers: list[tuple[bytes, bytes]] | None = None,
    client: tuple[str, int] | None = ("127.0.0.1", 50000),
) -> Request:
    scope: Dict[str, Any] = {
        "type": "http",
        "method": "GET",
        "path": "/auth/login",
        "headers": headers or [],
        "client": client,
    }
    return Request(scope)


# -----------------------------------------------------------------------------
# 1 & 2. Vercel Production and Preview Environment Detection
# -----------------------------------------------------------------------------

@pytest.mark.parametrize(
    "env_map,expected_name",
    [
        ({"VERCEL": "1", "SECRET_KEY": "p" * 40, "TURSO_DATABASE_URL": "libsql://test-bom.turso.io", "TURSO_AUTH_TOKEN": "tok"}, "vercel_production"),
        ({"VERCEL_ENV": "production", "SECRET_KEY": "p" * 40, "TURSO_DATABASE_URL": "libsql://test-bom.turso.io", "TURSO_AUTH_TOKEN": "tok"}, "vercel_production"),
        ({"VERCEL": "1", "VERCEL_ENV": "production", "SECRET_KEY": "p" * 40, "TURSO_DATABASE_URL": "libsql://test-bom.turso.io", "TURSO_AUTH_TOKEN": "tok"}, "vercel_production"),
        ({"VERCEL": "1", "VERCEL_ENV": "preview", "SECRET_KEY": "p" * 40, "TURSO_DATABASE_URL": "libsql://test-bom.turso.io", "TURSO_AUTH_TOKEN": "tok"}, "vercel_preview"),
        ({"VERCEL_ENV": "preview", "SECRET_KEY": "p" * 40, "TURSO_DATABASE_URL": "libsql://test-bom.turso.io", "TURSO_AUTH_TOKEN": "tok"}, "vercel_preview"),
    ],
)
def test_vercel_production_and_preview_detection(clean_env, monkeypatch, env_map, expected_name):
    """VERCEL=1, VERCEL_ENV=production, and VERCEL_ENV=preview enable strict deployment settings."""
    for k, v in env_map.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("DEBUG", "true")

    assert db.is_vercel_deployment() is True
    assert db.is_production_environment() is True

    settings = main.AppSettings.from_env(db_name=str(clean_env), validate_db=True)
    assert settings.is_vercel is True
    assert settings.is_production is True
    assert settings.environment_name == expected_name
    assert settings.skip_startup_migrations is True
    assert settings.cookie_secure is True
    assert settings.trust_proxy_headers is True
    assert settings.debug is False
    assert settings.allowed_origins == ()


def test_vercel_dev_and_existing_render_compatibility(clean_env, monkeypatch):
    """VERCEL_ENV=development stays local SQLite; Render/ENVIRONMENT=production stays compatible."""
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_ENV", "development")
    assert db.is_vercel_deployment() is False
    assert db.is_production_environment() is False
    dev_settings = main.AppSettings.from_env(db_name=str(clean_env), validate_db=True)
    assert dev_settings.skip_startup_migrations is False
    assert dev_settings.cookie_secure is False

    # Invalid VERCEL_ENV fails safely
    monkeypatch.setenv("VERCEL_ENV", "staging-typo")
    with pytest.raises(db.DatabaseConfigError, match="VERCEL_ENV"):
        db.is_vercel_deployment()

    # Render compatibility preserved
    monkeypatch.delenv("VERCEL", raising=False)
    monkeypatch.delenv("VERCEL_ENV", raising=False)
    monkeypatch.setenv("RENDER", "true")
    monkeypatch.setenv("SECRET_KEY", "r" * 40)
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://fitflow-render.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "render-tok")
    render_settings = main.AppSettings.from_env(db_name=str(clean_env), validate_db=True)
    assert render_settings.is_production is True
    assert render_settings.is_vercel is False
    assert render_settings.skip_startup_migrations is False


# -----------------------------------------------------------------------------
# 3, 4 & 5. Fail-Safes for Missing Turso/Secret & Cookie Secure Defaults on Vercel
# -----------------------------------------------------------------------------

@pytest.mark.parametrize(
    "vercel_vars",
    [
        {"VERCEL": "1", "VERCEL_ENV": "production"},
        {"VERCEL": "1", "VERCEL_ENV": "preview"},
    ],
)
def test_vercel_fails_without_turso_or_secret(clean_env, monkeypatch, vercel_vars):
    """Vercel Preview/Production refuse SQLite fallback and weak/missing SECRET_KEY."""
    for k, v in vercel_vars.items():
        monkeypatch.setenv(k, v)

    # Missing SECRET_KEY fails loudly
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://fitflow-mumbai.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "turso-secret-token-abc")
    with pytest.raises(main.ConfigError, match="SECRET_KEY"):
        with TestClient(main.app):
            pass

    # Default / short SECRET_KEY fails loudly
    monkeypatch.setenv("SECRET_KEY", main.DEV_SECRET_KEY)
    with pytest.raises(main.ConfigError, match="SECRET_KEY"):
        with TestClient(main.app):
            pass

    # Valid SECRET_KEY but missing Turso creds fails loudly (no SQLite fallback)
    monkeypatch.setenv("SECRET_KEY", "s" * 48)
    monkeypatch.delenv("TURSO_DATABASE_URL", raising=False)
    monkeypatch.delenv("TURSO_AUTH_TOKEN", raising=False)
    with pytest.raises(db.DatabaseConfigError, match="TURSO_DATABASE_URL"):
        with TestClient(main.app):
            pass


def test_vercel_cookies_default_to_secure_for_preview_and_production(clean_env, monkeypatch):
    """Cookies emitted/deleted on Vercel Preview and Production enforce Secure=True."""
    for v_env in ("preview", "production"):
        monkeypatch.setenv("VERCEL", "1")
        monkeypatch.setenv("VERCEL_ENV", v_env)
        monkeypatch.setenv("SECRET_KEY", "k" * 40)

        res_set = Response()
        main.set_auth_cookie(res_set, "vercel-sess-token")
        hdr = res_set.headers.get("set-cookie", "")
        assert "HttpOnly" in hdr
        assert "SameSite=lax" in hdr
        assert "Path=/" in hdr
        assert "Secure" in hdr

        res_del = Response()
        main.clear_auth_cookie(res_del)
        del_hdr = res_del.headers.get("set-cookie", "")
        assert "Secure" in del_hdr
        assert "SameSite=lax" in del_hdr
        assert "Path=/" in del_hdr


# -----------------------------------------------------------------------------
# 6 & 7. Vercel Client IP Extraction & Malformed Header Defense
# -----------------------------------------------------------------------------

def test_vercel_client_ip_extraction_and_local_spoof_defense(clean_env, monkeypatch):
    """Vercel trusts x-vercel-forwarded-for before x-forwarded-for; local dev ignores both."""
    req = _make_fake_request(
        headers=[
            (b"x-vercel-forwarded-for", b"198.51.100.42"),
            (b"x-forwarded-for", b"203.0.113.9, 10.0.0.1"),
        ],
        client=("10.1.0.5", 44321),
    )

    # Local development ignores forwarded headers completely
    monkeypatch.setenv("ENVIRONMENT", "development")
    assert main.get_client_ip(req) == "10.1.0.5"

    # Vercel Production & Preview trust x-vercel-forwarded-for first
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "v" * 40)
    assert main.get_client_ip(req) == "198.51.100.42"

    monkeypatch.setenv("VERCEL_ENV", "preview")
    assert main.get_client_ip(req) == "198.51.100.42"

    # Supports IPv4:port, IPv6, bracketed IPv6:port, and fallback to x-forwarded-for
    ipv6_req = _make_fake_request(
        headers=[(b"x-vercel-forwarded-for", b"[2001:db8::5]:8443")],
        client=("10.1.0.5", 443),
    )
    assert main.get_client_ip(ipv6_req) == "2001:db8::5"

    xff_only_req = _make_fake_request(
        headers=[(b"x-forwarded-for", b"203.0.113.88:51234, 10.0.0.2")],
        client=("10.1.0.5", 443),
    )
    assert main.get_client_ip(xff_only_req) == "203.0.113.88"


def test_invalid_and_missing_forwarded_headers_handled_safely(clean_env, monkeypatch):
    """Missing or malformed forwarding headers safely fall back to validated peer host or 'unknown'."""
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "v" * 40)

    bad_hdr_req = _make_fake_request(
        headers=[
            (b"x-vercel-forwarded-for", b"not-an-ip, <script>alert(1)</script>"),
            (b"x-forwarded-for", b"garbage;;host, unknown"),
        ],
        client=("192.0.2.55", 50000),
    )
    assert main.get_client_ip(bad_hdr_req) == "192.0.2.55"

    # First bad hop skipped in favor of next valid hop; completely missing -> 'unknown'
    partial_req = _make_fake_request(
        headers=[(b"x-vercel-forwarded-for", b"bad-entry, 203.0.113.77")],
        client=None,
    )
    assert main.get_client_ip(partial_req) == "203.0.113.77"

    empty_req = _make_fake_request(headers=[], client=None)
    assert main.get_client_ip(empty_req) == "unknown"


# -----------------------------------------------------------------------------
# 8 & 9. Deployment Config (vercel.json, .vercelignore, pyproject.toml, .python-version)
# -----------------------------------------------------------------------------

def test_vercel_config_region_bundle_exclusions_and_cdn_settings():
    """Verify vercel.json uses bom1, .vercelignore excludes DBs/secrets/tests, and render.yaml remains."""
    vercel_cfg = json.loads((REPO_ROOT / "vercel.json").read_text(encoding="utf-8"))
    assert vercel_cfg["regions"] == ["bom1"]
    assert "builds" not in vercel_cfg
    assert "routes" not in vercel_cfg
    assert "crons" not in vercel_cfg
    assert "main.py" in vercel_cfg["functions"]
    exclude_glob = vercel_cfg["functions"]["main.py"]["excludeFiles"]
    assert "*.db" in exclude_glob
    assert "test_*.py" in exclude_glob
    assert "render.yaml" in exclude_glob
    assert "static" not in exclude_glob  # static/ preserved unless explicitly served CDN-only

    # Python runtime stays 3.14
    assert (REPO_ROOT / ".python-version").read_text(encoding="utf-8").strip() == "3.14"

    # pyproject.toml configures FastAPI static CDN promotion cleanly
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "[tool.vercel.fastapi.static]" in pyproject
    assert "cdn = true" in pyproject

    # render.yaml untouched on disk
    assert (REPO_ROOT / "render.yaml").is_file()

    # .vercelignore excludes sensitive/dev files while keeping runtime + static files
    vercelignore = (REPO_ROOT / ".vercelignore").read_text(encoding="utf-8")
    for pattern in (
        ".git/",
        ".venv/",
        "__pycache__/",
        ".pytest_cache/",
        ".env",
        ".env.*",
        "!.env.example",
        "*.db",
        "*.db-wal",
        "*.db-shm",
        "*.db-journal",
        "test_*.py",
        "tests/",
        ".coverage",
        "render.yaml",
    ):
        assert pattern in vercelignore

    for required_runtime in (
        "main.py",
        "db.py",
        "migrate.py",
        "requirements.txt",
        ".python-version",
        "vercel.json",
        "pyproject.toml",
        "static/index.html",
        "static/style.css",
        "static/api.js",
        "static/script.js",
    ):
        assert (REPO_ROOT / required_runtime).is_file()
        assert required_runtime not in vercelignore

    # Evaluate effective top-level + static bundle selection using .vercelignore rules
    rules = [
        line.strip()
        for line in vercelignore.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]

    def _is_ignored(rel_path: str, is_dir: bool = False) -> bool:
        ignored = False
        name = Path(rel_path).name
        parts = Path(rel_path).parts
        for rule in rules:
            negated = rule.startswith("!")
            pat = rule[1:] if negated else rule
            dir_only = pat.endswith("/")
            pat_clean = pat.rstrip("/")
            if dir_only:
                matched = any(fnmatch.fnmatch(p, pat_clean) for p in parts[:-1]) or (
                    is_dir and fnmatch.fnmatch(name, pat_clean)
                )
            else:
                matched = fnmatch.fnmatch(rel_path, pat_clean) or fnmatch.fnmatch(name, pat_clean)
            if matched:
                ignored = not negated
        return ignored

    for should_exclude, is_dir in (
        ("fitflow.db", False),
        ("fitflow.db-wal", False),
        ("fitflow.db-shm", False),
        ("fitflow.db-journal", False),
        (".env", False),
        (".env.production", False),
        ("render.yaml", False),
        ("test_phase2.py", False),
        ("test_vercel_phase4a.py", False),
        ("sample_fitness_import.csv", False),
        (".git", True),
        (".venv", True),
        ("__pycache__", True),
        (".pytest_cache", True),
    ):
        assert _is_ignored(should_exclude, is_dir=is_dir) is True

    for should_include in (
        "main.py",
        "db.py",
        "migrate.py",
        "requirements.txt",
        ".python-version",
        "vercel.json",
        "pyproject.toml",
        ".env.example",
        "static/index.html",
        "static/style.css",
        "static/api.js",
        "static/script.js",
    ):
        assert _is_ignored(should_include, is_dir=False) is False


# -----------------------------------------------------------------------------
# 10 & 11. Same-Origin Frontend & Static Asset Routing Remain Intact
# -----------------------------------------------------------------------------

def test_local_fastapi_static_and_api_routes_still_work(clean_env):
    """Static assets load at /, /style.css, /api.js, /script.js and API routes stay reachable."""
    with TestClient(main.app) as client:
        root = client.get("/")
        assert root.status_code == 200
        assert "text/html" in root.headers.get("content-type", "")

        assert client.get("/style.css").status_code == 200
        assert client.get("/api.js").status_code == 200
        assert client.get("/script.js").status_code == 200
        assert client.get("/health").json() == {"status": "healthy"}
        assert client.get("/api/info").json()["status"] == "Running"
        assert client.get("/api/nonexistent").status_code == 404


# -----------------------------------------------------------------------------
# 12, 13 & 14. Import Isolation, Vercel Startup Skips Migrations, Explicit migrate.py
# -----------------------------------------------------------------------------

def test_importing_main_and_migrate_does_not_initialize_database(tmp_path):
    """Importing main.py or migrate.py performs zero DB network or filesystem initialization."""
    env = os.environ.copy()
    for var in ("TURSO_DATABASE_URL", "TURSO_AUTH_TOKEN", "VERCEL", "VERCEL_ENV"):
        env.pop(var, None)

    cmd = [
        sys.executable,
        "-c",
        (
            "import sys; sys.path.insert(0, r'" + str(REPO_ROOT) + "'); "
            "import db, main, migrate; "
            "db.DEFAULT_DB_NAME = r'" + str(tmp_path / "should_not_exist.db") + "'; "
            "print('imported ok')"
        ),
    ]
    res = subprocess.run(cmd, cwd=str(tmp_path), env=env, capture_output=True, text=True, check=True)
    assert "imported ok" in res.stdout
    assert not (tmp_path / "fitflow.db").exists()
    assert not (tmp_path / "should_not_exist.db").exists()


def test_vercel_startup_does_not_run_migrations_while_local_sqlite_does(clean_env, monkeypatch):
    """
    Vercel Preview/Production cold starts skip init_and_migrate_database(),
    while normal local SQLite startup runs it automatically.
    """
    calls = 0

    def _spy_migrate():
        nonlocal calls
        calls += 1
        return orig_migrate()

    orig_migrate = main.init_and_migrate_database
    monkeypatch.setattr(main, "init_and_migrate_database", _spy_migrate)

    # Local SQLite development runs migrations automatically on startup
    with TestClient(main.app) as local_client:
        assert local_client.get("/health").status_code == 200
    assert calls == 1
    assert clean_env.exists()

    # Vercel Production & Preview skip startup migrations completely
    calls = 0
    monkeypatch.setattr(main, "_run_scheduler_tick", lambda: None)
    for vercel_env in ("preview", "production"):
        monkeypatch.setenv("VERCEL", "1")
        monkeypatch.setenv("VERCEL_ENV", vercel_env)
        monkeypatch.setenv("SECRET_KEY", "z" * 40)
        monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://fitflow-mumbai.turso.io")
        monkeypatch.setenv("TURSO_AUTH_TOKEN", "turso-mock-token")

        with TestClient(main.app) as v_client:
            assert v_client.get("/health").status_code == 200
            assert v_client.get("/").status_code == 200
        assert calls == 0


def test_explicit_migration_command_and_safety_guards(tmp_path, monkeypatch):
    """
    migrate.py requires remote Turso credentials or explicit non-default --sqlite-path,
    refuses workspace fitflow.db, redacts secrets on error, and creates schema cleanly.
    """
    for var in (
        "TURSO_DATABASE_URL",
        "TURSO_AUTH_TOKEN",
        "SECRET_KEY",
        db.STAGING_VALIDATION_ENV,
        db.STAGING_EXPECTED_HOST_ENV,
    ):
        monkeypatch.delenv(var, raising=False)

    # No Turso creds & no --sqlite-path -> fails loudly without touching fitflow.db
    with pytest.raises(db.DatabaseConfigError, match="TURSO_DATABASE_URL"):
        migrate.run_explicit_migrations(sqlite_path=None, environ={})

    # Refuses accidental target of default workspace fitflow.db
    with pytest.raises(db.DatabaseConfigError, match="fitflow.db"):
        migrate.run_explicit_migrations(sqlite_path=db.DEFAULT_DB_NAME)

    # CLI run against explicit temp SQLite file succeeds cleanly and creates full schema
    explicit_db = tmp_path / "explicit_migrated.db"
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "migrate.py"), "--sqlite-path", str(explicit_db)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Migrations completed successfully" in proc.stdout
    assert "backend=sqlite" in proc.stdout
    assert explicit_db.exists()

    check_conn = sqlite3.connect(str(explicit_db))
    try:
        tables = {
            r[0]
            for r in check_conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
    finally:
        check_conn.close()
    assert {
        "users",
        "sessions",
        "fitness_records",
        "user_goals",
        "user_achievements",
        "pipeline_runs",
        "pipeline_run_errors",
        "scheduler_config",
        "data_quality_reports",
        "detected_anomalies",
    }.issubset(tables)

    # Unapproved Turso host fails closed before init_and_migrate_database() is called
    secret_tok = "turso-secret-token-should-redact"
    migrate_calls = 0

    def _boom_migrate():
        nonlocal migrate_calls
        migrate_calls += 1
        raise RuntimeError(f"Auth failure with {secret_tok}")

    monkeypatch.setattr(main, "init_and_migrate_database", _boom_migrate)
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://fitflow-mumbai.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", secret_tok)
    err_buf: list[str] = []
    monkeypatch.setattr(sys, "stderr", _CaptureStream(err_buf))
    blocked_exit = migrate._cli([])
    assert blocked_exit == 1
    assert migrate_calls == 0
    assert secret_tok not in "".join(err_buf)

    # Remote migration validation reaches migration step only when staging guard passes,
    # and redacts secrets in failure messages
    monkeypatch.setenv(db.STAGING_VALIDATION_ENV, "1")
    monkeypatch.setenv(db.STAGING_EXPECTED_HOST_ENV, db.APPROVED_STAGING_HOST)
    monkeypatch.setenv("TURSO_DATABASE_URL", f"libsql://{db.APPROVED_STAGING_HOST}")
    err_buf.clear()
    exit_code = migrate._cli([])
    assert exit_code == 1
    assert migrate_calls == 1
    stderr_out = "".join(err_buf)
    assert secret_tok not in stderr_out
    assert "[REDACTED]" in stderr_out


def test_migrate_staging_host_guard_fail_closed_matrix(monkeypatch, tmp_path):
    """
    migrate.py independently verifies staging opt-in, expected host, approved staging
    host equality, remote URL/token validity, and no silent SQLite fallback BEFORE any
    connection or migration runs.
    """
    approved_host = "fitflow-validation-mayankahuja142.aws-ap-south-1.turso.io"
    assert db.APPROVED_STAGING_HOST == approved_host
    assert migrate.APPROVED_STAGING_HOST == approved_host

    open_calls = 0
    migrate_calls = 0
    sqlite_calls = 0

    def _forbid_open(*args, **kwargs):
        nonlocal open_calls
        open_calls += 1
        raise AssertionError("db.open_connection must not be called during guard check")

    def _forbid_turso_connect(*args, **kwargs):
        nonlocal open_calls
        open_calls += 1
        raise AssertionError("turso_serverless.connect must not be called during guard check")

    def _forbid_sqlite_connect(*args, **kwargs):
        nonlocal sqlite_calls
        sqlite_calls += 1
        raise AssertionError("sqlite3.connect must not be called for remote/guarded failure cases")

    def _spy_migrate():
        nonlocal migrate_calls
        migrate_calls += 1

    monkeypatch.setattr(db, "open_connection", _forbid_open)
    monkeypatch.setattr(turso_serverless, "connect", _forbid_turso_connect)
    monkeypatch.setattr(sqlite3, "connect", _forbid_sqlite_connect)
    monkeypatch.setattr(main, "init_and_migrate_database", _spy_migrate)

    valid_env = {
        db.STAGING_VALIDATION_ENV: "1",
        db.STAGING_EXPECTED_HOST_ENV: approved_host,
        "TURSO_DATABASE_URL": f"libsql://{approved_host}",
        "TURSO_AUTH_TOKEN": "dummy-staging-migration-token",
    }

    # 1. Correct staging hostname passes verify_migration_target without opening any connection
    for url_variant, expected_variant in (
        (f"libsql://{approved_host}", approved_host),
        (f"HTTPS://{approved_host.upper()}:443/db", f"  {approved_host.upper()}  "),
    ):
        cfg, verified_host = migrate.verify_migration_target(
            environ={
                **valid_env,
                db.STAGING_EXPECTED_HOST_ENV: expected_variant,
                "TURSO_DATABASE_URL": url_variant,
            }
        )
        assert cfg.backend == "turso"
        assert verified_host == approved_host
    assert open_calls == 0
    assert sqlite_calls == 0
    assert migrate_calls == 0

    # Valid run_explicit_migrations reaches migration step with backend=turso even if main.DB_NAME points to SQLite
    monkeypatch.setattr(main, "DB_NAME", str(tmp_path / "should_not_open.db"))
    ran_cfg = migrate.run_explicit_migrations(environ=valid_env)
    assert ran_cfg.backend == "turso"
    assert migrate_calls == 1
    assert sqlite_calls == 0
    assert not (tmp_path / "should_not_open.db").exists()
    migrate_calls = 0

    # 2. Wrong TURSO_DATABASE_URL host fails closed before connecting
    for bad_host_url in (
        "libsql://fitflow-production.aws-ap-south-1.turso.io",
        f"libsql://not-{approved_host}",
        f"libsql://{approved_host}.evil.example",
    ):
        with pytest.raises(db.StagingTargetError, match="Staging target mismatch"):
            migrate.run_explicit_migrations(environ={**valid_env, "TURSO_DATABASE_URL": bad_host_url})

    # 3. Missing / blank expected hostname fails closed before connecting
    env_no_expected = {k: v for k, v in valid_env.items() if k != db.STAGING_EXPECTED_HOST_ENV}
    with pytest.raises(db.StagingTargetError, match=db.STAGING_EXPECTED_HOST_ENV):
        migrate.run_explicit_migrations(environ=env_no_expected)
    for blank in ("", "   "):
        with pytest.raises(db.StagingTargetError, match=db.STAGING_EXPECTED_HOST_ENV):
            migrate.run_explicit_migrations(environ={**valid_env, db.STAGING_EXPECTED_HOST_ENV: blank})

    # 4. Missing TURSO_DATABASE_URL fails closed before connecting
    env_no_url = {k: v for k, v in valid_env.items() if k != "TURSO_DATABASE_URL"}
    with pytest.raises(db.DatabaseConfigError, match="TURSO_DATABASE_URL"):
        migrate.run_explicit_migrations(environ=env_no_url)
    with pytest.raises(db.DatabaseConfigError, match="TURSO_DATABASE_URL"):
        migrate.run_explicit_migrations(environ={**valid_env, "TURSO_DATABASE_URL": "   "})

    # 5. Missing TURSO_AUTH_TOKEN fails closed before connecting
    env_no_tok = {k: v for k, v in valid_env.items() if k != "TURSO_AUTH_TOKEN"}
    with pytest.raises(db.DatabaseConfigError, match="TURSO_AUTH_TOKEN"):
        migrate.run_explicit_migrations(environ=env_no_tok)
    with pytest.raises(db.DatabaseConfigError, match="TURSO_AUTH_TOKEN"):
        migrate.run_explicit_migrations(environ={**valid_env, "TURSO_AUTH_TOKEN": "  "})

    # 6. Malformed URLs fail closed before connecting
    for bad_url in (
        "libsql://",
        f"ftp://{approved_host}",
        f"libsql://user@{approved_host}",
        f"libsql://{approved_host}:badport",
        f"libsql://{approved_host}.",
        "libsql://invalid host.turso.io",
        "libsql://bare-slug",
    ):
        with pytest.raises(db.DatabaseConfigError):
            migrate.run_explicit_migrations(environ={**valid_env, "TURSO_DATABASE_URL": bad_url})

    # 7. Missing or non-'1' FITFLOW_STAGING_VALIDATION flag fails closed before connecting
    env_no_flag = {k: v for k, v in valid_env.items() if k != db.STAGING_VALIDATION_ENV}
    with pytest.raises(db.StagingTargetError, match=db.STAGING_VALIDATION_ENV):
        migrate.run_explicit_migrations(environ=env_no_flag)
    for bad_flag in ("", "0", "true", "yes", "1 "):
        with pytest.raises(db.StagingTargetError, match=db.STAGING_VALIDATION_ENV):
            migrate.run_explicit_migrations(environ={**valid_env, db.STAGING_VALIDATION_ENV: bad_flag})

    # 8. Local SQLite fallback attempt fails closed (no silent SQLite fallback; default fitflow.db refused)
    with pytest.raises(db.DatabaseConfigError, match="TURSO_DATABASE_URL"):
        migrate.run_explicit_migrations(
            sqlite_path=None,
            environ={"ENVIRONMENT": "development", "DB_NAME": str(tmp_path / "fallback.db")},
        )
    with pytest.raises(db.DatabaseConfigError, match="fitflow.db"):
        migrate.run_explicit_migrations(sqlite_path=db.DEFAULT_DB_NAME)
    assert not (tmp_path / "fallback.db").exists()

    # 9 & 10. Different Turso DB is refused even if caller supplies matching URL & expected host
    for other_host in (
        "fitflow-production-mayankahuja142.aws-ap-south-1.turso.io",
        "fitflow-mumbai.turso.io",
        "fitflow-validation-other.turso.io",
    ):
        with pytest.raises(db.StagingTargetError, match="approved staging hostname"):
            migrate.run_explicit_migrations(
                environ={
                    db.STAGING_VALIDATION_ENV: "1",
                    db.STAGING_EXPECTED_HOST_ENV: other_host,
                    "TURSO_DATABASE_URL": f"libsql://{other_host}",
                    "TURSO_AUTH_TOKEN": "other-db-token",
                }
            )

    assert open_calls == 0
    assert sqlite_calls == 0
    assert migrate_calls == 0


class _CaptureStream:
    def __init__(self, target: list[str]):
        self.target = target

    def write(self, data: str) -> int:
        self.target.append(data)
        return len(data)

    def flush(self) -> None:
        pass
