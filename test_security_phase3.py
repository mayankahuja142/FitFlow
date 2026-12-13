"""
Phase 3 Tests: Security Hardening and Render Deployment Preparation
Covers production fail-safes, secret validation, boolean parsing, cookie security,
CORS hardening, rate limiting (with expiration, bounds, proxy header controls),
API/CSV bounds, safe exception/log handling, scheduler lifecycle, and Render artifacts.
"""

from __future__ import annotations

import io
import logging
from pathlib import Path
import threading
import time
from typing import Any, Dict

import pytest
from starlette.requests import Request
from starlette.responses import Response
from starlette.testclient import TestClient

import db
import main

REPO_ROOT = Path(__file__).resolve().parent


@pytest.fixture()
def isolated_env(tmp_path, monkeypatch):
    """Configure an isolated SQLite DB and clean local environment per test."""
    for key in (
        "ENVIRONMENT",
        "RENDER",
        "SECRET_KEY",
        "TURSO_DATABASE_URL",
        "TURSO_AUTH_TOKEN",
        "COOKIE_SECURE",
        "TRUST_PROXY_HEADERS",
        "ALLOWED_ORIGINS",
        "DEBUG",
        "RATE_LIMIT_LOGIN_MAX_ATTEMPTS",
        "RATE_LIMIT_LOGIN_IP_MAX_ATTEMPTS",
        "RATE_LIMIT_LOGIN_WINDOW_SECONDS",
        "RATE_LIMIT_REGISTER_MAX_ATTEMPTS",
        "RATE_LIMIT_REGISTER_ACCOUNT_MAX_ATTEMPTS",
        "RATE_LIMIT_REGISTER_WINDOW_SECONDS",
        "RATE_LIMIT_MAX_ENTRIES",
    ):
        monkeypatch.delenv(key, raising=False)

    test_db = tmp_path / "test_security_p3.db"
    monkeypatch.setattr(main, "DB_NAME", str(test_db))
    main.auth_rate_limiter.clear()
    yield test_db
    main.auth_rate_limiter.clear()


def _register_and_get_cookie_client(client: TestClient, email: str = "secuser@fitflow.io"):
    reg = client.post(
        "/auth/register",
        json={
            "full_name": "Security Tester",
            "email": email,
            "password": "Password123!",
            "confirm_password": "Password123!",
        },
    )
    assert reg.status_code == 201
    return reg


# -----------------------------------------------------------------------------
# 1 & 2. Production Database Fail-Safe vs Local SQLite Selection
# -----------------------------------------------------------------------------

@pytest.mark.parametrize(
    "env_vars",
    [
        {"ENVIRONMENT": "production", "SECRET_KEY": "p" * 40},
        {"RENDER": "true", "SECRET_KEY": "p" * 40},
        {"ENVIRONMENT": "production", "SECRET_KEY": "p" * 40, "TURSO_DATABASE_URL": "   ", "TURSO_AUTH_TOKEN": ""},
    ],
)
def test_production_startup_fails_without_turso_credentials(isolated_env, monkeypatch, env_vars):
    """Production/Render startup must fail loudly if Turso credentials are missing instead of using SQLite."""
    for k, v in env_vars.items():
        monkeypatch.setenv(k, v)

    with pytest.raises(db.DatabaseConfigError, match="TURSO_DATABASE_URL"):
        with TestClient(main.app):
            pass


def test_local_development_uses_sqlite_without_turso_credentials(isolated_env, monkeypatch):
    """Local dev defaults to SQLite when Turso credentials are omitted."""
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("RENDER", "false")
    cfg = db.resolve_database_config(db_name=str(isolated_env))
    assert cfg.backend == "sqlite"
    assert cfg.db_name == str(isolated_env)

    settings = main.AppSettings.from_env(db_name=str(isolated_env), validate_db=True)
    assert settings.is_production is False
    assert settings.secret_key == main.DEV_SECRET_KEY

    with TestClient(main.app) as client:
        assert client.get("/health").status_code == 200


# -----------------------------------------------------------------------------
# 3 & 4. Production Secret Validation & Boolean Environment Parsing
# -----------------------------------------------------------------------------

@pytest.mark.parametrize(
    "bad_secret",
    [
        None,
        "",
        "   ",
        main.DEV_SECRET_KEY,
        "changeme",
        "too-short-secret",
    ],
)
def test_production_rejects_missing_or_insecure_secret_key(isolated_env, monkeypatch, bad_secret):
    """Production must fail startup if SECRET_KEY is missing, default, or too short."""
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://fitflow-test.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "dummy-prod-token-value")
    if bad_secret is not None:
        monkeypatch.setenv("SECRET_KEY", bad_secret)

    with pytest.raises(main.ConfigError):
        with TestClient(main.app):
            pass


def test_secrets_are_redacted_in_settings_repr_and_errors(isolated_env, monkeypatch):
    """SECRET_KEY and TURSO_AUTH_TOKEN never appear in AppSettings/DatabaseConfig repr or logs."""
    secret = "x" * 48 + "-top-secret"
    turso_tok = "turso-tok-top-secret-987654"
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("SECRET_KEY", secret)
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://fitflow-test.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", turso_tok)

    settings = main.AppSettings.from_env(validate_db=True)
    assert secret not in repr(settings)
    assert turso_tok not in repr(settings)
    assert "secret_key='***'" in repr(settings)

    db_cfg = db.resolve_database_config()
    assert turso_tok not in repr(db_cfg)


def test_boolean_env_parsing_handles_false_and_rejects_invalid(isolated_env, monkeypatch):
    """Strings like 'false'/'0'/'off' parse as False; invalid strings raise errors."""
    for fval in ("false", "FALSE", "0", "no", "off", " False "):
        monkeypatch.setenv("COOKIE_SECURE", fval)
        assert db.parse_bool_env("COOKIE_SECURE", default=True) is False

    for tval in ("true", "TRUE", "1", "yes", "on", " True "):
        monkeypatch.setenv("COOKIE_SECURE", tval)
        assert db.parse_bool_env("COOKIE_SECURE", default=False) is True

    monkeypatch.setenv("COOKIE_SECURE", "not-a-bool")
    with pytest.raises(db.DatabaseConfigError, match="COOKIE_SECURE"):
        db.parse_bool_env("COOKIE_SECURE", default=False)
    monkeypatch.delenv("COOKIE_SECURE", raising=False)

    # Debug stays False in production even if DEBUG=true is set
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("DEBUG", "true")
    monkeypatch.setenv("SECRET_KEY", "s" * 40)
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://fitflow-test.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "dummy-prod-token")
    prod_settings = main.AppSettings.from_env(validate_db=True)
    assert prod_settings.is_production is True
    assert prod_settings.debug is False
    assert prod_settings.cookie_secure is True


# -----------------------------------------------------------------------------
# 5 & 6. Cookie Creation & Deletion Security Attributes
# -----------------------------------------------------------------------------

def test_auth_cookies_use_consistent_secure_attributes_on_set_and_delete(isolated_env, monkeypatch):
    """
    Production/Render uses Secure=True even behind HTTP reverse proxy termination,
    and cookie deletion emits matching Secure/HttpOnly/SameSite/Path attributes.
    """
    # Production defaults (COOKIE_SECURE defaults to True even for http:// proxy requests)
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("SECRET_KEY", "p" * 48)
    monkeypatch.delenv("COOKIE_SECURE", raising=False)

    settings = main.get_runtime_settings()
    assert settings.cookie_secure is True

    res_set = Response()
    main.set_auth_cookie(res_set, "sess-abc-123")
    set_hdr = res_set.headers.get("set-cookie", "")
    assert "fitflow_session=sess-abc-123" in set_hdr
    assert "HttpOnly" in set_hdr
    assert "SameSite=lax" in set_hdr
    assert "Path=/" in set_hdr
    assert "Secure" in set_hdr

    res_del = Response()
    main.clear_auth_cookie(res_del)
    del_hdr = res_del.headers.get("set-cookie", "")
    assert "fitflow_session=" in del_hdr
    assert "HttpOnly" in del_hdr
    assert "SameSite=lax" in del_hdr
    assert "Path=/" in del_hdr
    assert "Secure" in del_hdr

    # Local dev defaults (COOKIE_SECURE defaults to False for local HTTP)
    monkeypatch.setenv("ENVIRONMENT", "development")
    local_settings = main.get_runtime_settings()
    assert local_settings.cookie_secure is False

    res_local_set = Response()
    main.set_auth_cookie(res_local_set, "sess-local")
    assert "Secure" not in res_local_set.headers.get("set-cookie", "")

    res_local_del = Response()
    main.clear_auth_cookie(res_local_del)
    assert "Secure" not in res_local_del.headers.get("set-cookie", "")

    # Explicit override COOKIE_SECURE=false/true respected
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    assert main.get_runtime_settings().cookie_secure is False

    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("COOKIE_SECURE", "true")
    assert main.get_runtime_settings().cookie_secure is True


def test_http_login_and_logout_emit_cookie_via_testclient(isolated_env):
    """End-to-end login/logout cookie emission sets and clears fitflow_session."""
    with TestClient(main.app) as client:
        reg = _register_and_get_cookie_client(client, "cookie_e2e@fitflow.io")
        set_cookie_reg = reg.headers.get("set-cookie", "")
        assert "fitflow_session=" in set_cookie_reg
        assert "HttpOnly" in set_cookie_reg
        assert "SameSite=lax" in set_cookie_reg
        assert "Path=/" in set_cookie_reg

        out = client.post("/auth/logout")
        assert out.status_code == 200
        set_cookie_out = out.headers.get("set-cookie", "")
        assert "fitflow_session=" in set_cookie_out
        assert "HttpOnly" in set_cookie_out
        assert "SameSite=lax" in set_cookie_out
        assert "Path=/" in set_cookie_out


# -----------------------------------------------------------------------------
# 7 & 8. CORS Restrictions
# -----------------------------------------------------------------------------

@pytest.mark.parametrize(
    "bad_origins",
    [
        "null",
        "http://localhost:3000, null",
        "*",
        "https://*.onrender.com",
        "https://fitflow.onrender.com/api",
        "ftp://fitflow.onrender.com",
        "not-a-valid-origin",
    ],
)
def test_cors_rejects_null_wildcard_and_malformed_origins(isolated_env, monkeypatch, bad_origins):
    """null, wildcard, and invalid CORS origin configurations fail validation."""
    monkeypatch.setenv("ALLOWED_ORIGINS", bad_origins)
    with pytest.raises(main.ConfigError):
        main.AppSettings.from_env()


def test_untrusted_origins_do_not_receive_credentialed_cors_headers(isolated_env, monkeypatch):
    """Untrusted origins (and null) are never granted credentialed access."""
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://trusted.fitflow.example")
    with TestClient(main.app) as client:
        # Untrusted cross-origin GET
        evil = client.get("/health", headers={"Origin": "https://evil.attacker.example"})
        assert evil.status_code == 200
        assert "access-control-allow-origin" not in evil.headers
        assert "access-control-allow-credentials" not in evil.headers

        # Null origin
        null_res = client.get("/health", headers={"Origin": "null"})
        assert "access-control-allow-origin" not in null_res.headers
        assert "access-control-allow-credentials" not in null_res.headers

        # Untrusted preflight
        preflight_evil = client.options(
            "/auth/login",
            headers={
                "Origin": "https://evil.attacker.example",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert "access-control-allow-origin" not in preflight_evil.headers

        # Explicitly trusted origin works with credentials
        trusted = client.get("/health", headers={"Origin": "https://trusted.fitflow.example"})
        assert trusted.headers.get("access-control-allow-origin") == "https://trusted.fitflow.example"
        assert trusted.headers.get("access-control-allow-credentials") == "true"

    # Empty ALLOWED_ORIGINS is valid for same-origin production deployments
    origins, regex = main.parse_allowed_origins("", is_production=True)
    assert origins == []
    assert regex is None


# -----------------------------------------------------------------------------
# 9 & 10. Authentication Rate Limiting (429, Retry-After, Expiration, Bounds)
# -----------------------------------------------------------------------------

def test_login_and_signup_rate_limits_return_429_and_retry_after(isolated_env, monkeypatch):
    """Repeated login failures and rapid signups trigger HTTP 429 with Retry-After and generic messages."""
    monkeypatch.setenv("RATE_LIMIT_LOGIN_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("RATE_LIMIT_LOGIN_WINDOW_SECONDS", "120")
    monkeypatch.setenv("RATE_LIMIT_REGISTER_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("RATE_LIMIT_REGISTER_WINDOW_SECONDS", "120")

    with TestClient(main.app) as client:
        # Register 3 distinct users -> allowed
        for idx in range(3):
            res = client.post(
                "/auth/register",
                json={
                    "full_name": f"Rate User {idx}",
                    "email": f"rate_user_{idx}@fitflow.io",
                    "password": "Password123!",
                    "confirm_password": "Password123!",
                },
            )
            assert res.status_code == 201

        # 4th registration hits IP rate limit -> 429 + Retry-After + generic message
        blocked_reg = client.post(
            "/auth/register",
            json={
                "full_name": "Rate User Blocked",
                "email": "rate_user_0@fitflow.io",
                "password": "Password123!",
                "confirm_password": "Password123!",
            },
        )
        assert blocked_reg.status_code == 429
        assert int(blocked_reg.headers.get("Retry-After", "0")) >= 1
        assert "already exists" not in blocked_reg.json()["detail"].lower()

        # Login failures: both nonexistent and existing account get identical generic 401 -> 429
        for _ in range(3):
            bad_login = client.post(
                "/auth/login",
                json={"email": "rate_user_0@fitflow.io", "password": "WrongPassword!"},
            )
            assert bad_login.status_code == 401
            assert bad_login.json()["detail"] == "Invalid email or password"

        blocked_login = client.post(
            "/auth/login",
            json={"email": "rate_user_0@fitflow.io", "password": "Password123!"},
        )
        assert blocked_login.status_code == 429
        assert int(blocked_login.headers.get("Retry-After", "0")) >= 1
        assert "too many" in blocked_login.json()["detail"].lower()

        # Verify stored bucket keys use IP + HMAC account digests with zero raw emails/passwords
        bucket_keys = main.auth_rate_limiter.list_bucket_keys()
        expected_digest = main._hash_rate_limit_identifier(main.DEV_SECRET_KEY, "rate_user_0@fitflow.io")
        assert "reg:ip:testclient" in bucket_keys
        assert f"reg:acct:{expected_digest}" in bucket_keys
        assert "login:ip:testclient" in bucket_keys
        assert f"login:acct:testclient:{expected_digest}" in bucket_keys
        assert all("rate_user_0@fitflow.io" not in k for k in bucket_keys)
        assert all("WrongPassword!" not in k for k in bucket_keys)
        assert all("Password123!" not in k for k in bucket_keys)


def test_proxy_forwarded_headers_trusted_only_when_enabled(isolated_env, monkeypatch):
    """X-Forwarded-For spoofing is ignored locally when TRUST_PROXY_HEADERS=false."""
    fake_scope: Dict[str, Any] = {
        "type": "http",
        "method": "GET",
        "path": "/auth/login",
        "headers": [(b"x-forwarded-for", b"203.0.113.77, 10.0.0.1")],
        "client": ("127.0.0.1", 50000),
    }
    req = Request(fake_scope)

    monkeypatch.setenv("TRUST_PROXY_HEADERS", "false")
    assert main.get_client_ip(req) == "127.0.0.1"

    monkeypatch.setenv("TRUST_PROXY_HEADERS", "true")
    assert main.get_client_ip(req) == "203.0.113.77"


def test_rate_limiter_expires_old_entries_and_stays_bounded():
    """Rate limiter prunes expired timestamps, bounds key count cleanly, and is thread-safe."""
    limiter = main.AuthRateLimiter(max_entries=5)

    # Fill 8 distinct keys -> bounded to <= 5 entries
    for i in range(8):
        allowed, _ = limiter.check_and_record_many([(f"k:{i}", 2, 10)], now=100.0 + i)
        assert allowed is True
    assert limiter.size() <= 5

    # Hit rate limit at t=200, then expire at t=211
    ok1, _ = limiter.check_and_record_many([("exp_key", 1, 10)], now=200.0)
    assert ok1 is True
    ok2, retry = limiter.check_and_record_many([("exp_key", 1, 10)], now=205.0)
    assert ok2 is False
    assert retry == 5

    ok3, _ = limiter.check_and_record_many([("exp_key", 1, 10)], now=211.0)
    assert ok3 is True

    # Concurrent safety check
    concurrent_limiter = main.AuthRateLimiter(max_entries=500)
    results: list[bool] = []
    lock = threading.Lock()

    def _worker(tid: int):
        res, _ = concurrent_limiter.check_and_record_many([("shared", 10, 60)], now=300.0)
        with lock:
            results.append(res)

    threads = [threading.Thread(target=_worker, args=(t,)) for t in range(25)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 10
    assert results.count(False) == 15


# -----------------------------------------------------------------------------
# 11 & 12. Upload & API Input Bounds
# -----------------------------------------------------------------------------

def test_oversized_csv_and_row_limits_rejected(isolated_env):
    """Oversized Content-Length, large streamed payloads, and excess row counts return 413 cleanly."""
    import json as _json
    with TestClient(main.app) as client:
        _register_and_get_cookie_client(client, "csv_bounds@fitflow.io")

        # Exceeds 3.5 MB / 4.0 MB limit on /pipeline/import
        big_csv = "date,steps\n" + ("2026-10-01,5000\n" * 240000)
        res_imp = client.post(
            "/pipeline/import",
            files={"file": ("huge.csv", big_csv.encode("utf-8"), "text/csv")},
            data={
                "filename": "huge.csv",
                "column_mapping": _json.dumps({"date": "record_date", "steps": "steps"}),
            },
        )
        assert res_imp.status_code == 413
        assert "3.5 mb" in res_imp.json()["detail"].lower() or "limit" in res_imp.json()["detail"].lower()

        # Under 3.5 MB byte size (~700 KB) but exceeds MAX_CSV_ROWS (50,000 rows)
        too_many_rows = "date,steps\n" + ("2026-10-01,1\n" * (main.MAX_CSV_ROWS + 5))
        res_rows = client.post(
            "/pipeline/preview",
            files={"file": ("many_rows.csv", too_many_rows.encode("utf-8"), "text/csv")},
            data={"filename": "many_rows.csv"},
        )
        assert res_rows.status_code == 413
        assert str(main.MAX_CSV_ROWS) in res_rows.json()["detail"]


def test_excessive_pagination_and_preview_limits_rejected(isolated_env):
    """Pagination parameters and max_preview_rows enforce safe upper/lower bounds with 422."""
    with TestClient(main.app) as client:
        _register_and_get_cookie_client(client, "bounds_user@fitflow.io")

        # Out-of-bounds query limits
        assert client.get("/analytics/trends?limit=0").status_code == 422
        assert client.get("/analytics/trends?limit=101").status_code == 422
        assert client.get("/pipeline/runs?limit=-1").status_code == 422
        assert client.get("/pipeline/runs?limit=500").status_code == 422
        assert client.get("/pipeline/runs/run_1/errors?limit=0").status_code == 422
        assert client.get("/pipeline/runs/run_1/errors?limit=501").status_code == 422
        assert client.get("/data-quality/anomalies?limit=201").status_code == 422
        assert client.get("/pipeline/monitoring?limit=201").status_code == 422
        assert client.get("/fitness/history?limit=5001").status_code == 422

        # Preview max_preview_rows validation runs before processing
        for bad_preview in (0, -5, 101, "invalid", True):
            r = client.post(
                "/pipeline/preview",
                files={"file": ("sample.csv", b"date,steps\n2026-10-01,5000\n", "text/csv")},
                data={"max_preview_rows": str(bad_preview)},
            )
            assert r.status_code == 422


# -----------------------------------------------------------------------------
# 13. Safe Exception Handling & Secret Log Redaction
# -----------------------------------------------------------------------------

def test_unhandled_exceptions_and_logs_never_leak_sensitive_details(isolated_env, monkeypatch):
    """Unexpected internal errors return generic 500 JSON without tracebacks, SQL, paths, or secrets."""
    secret_val = "s3cr3t-runtime-key-must-not-leak-00001"
    monkeypatch.setenv("SECRET_KEY", secret_val)

    with TestClient(main.app, raise_server_exceptions=False) as client:
        _register_and_get_cookie_client(client, "err_safe@fitflow.io")

        # Trigger 422 validation error with sensitive password field -> scrubbed from response
        bad_reg = client.post(
            "/auth/register",
            json={
                "full_name": "A",
                "email": "not-an-email",
                "password": "MySecretPassword999!",
                "confirm_password": "MySecretPassword999!",
            },
        )
        assert bad_reg.status_code == 422
        assert "MySecretPassword999!" not in bad_reg.text

        # Simulate unexpected internal SQL/driver failure containing paths, SQL, URL, bearer & secret
        def _boom(*_args, **_kwargs):
            raise RuntimeError(
                rf"SQLite failure at C:\Users\fitflow.db during SELECT * FROM sessions "
                f"for libsql://db.turso.io with {secret_val} and Bearer eyJ-secret-jwt-999"
            )

        monkeypatch.setattr(main, "_get_user_goals", _boom)

        log_buf = io.StringIO()
        mem_handler = logging.StreamHandler(log_buf)
        mem_handler.setFormatter(main._SecretRedactingFormatter("%(levelname)s: %(message)s"))
        main.logger.addHandler(mem_handler)
        try:
            err_res = client.get("/goals")
            monkeypatch.setenv("TURSO_AUTH_TOKEN", "turso-leak-guard-token-xyz")
            main.logger.error("Simulated driver error with turso-leak-guard-token-xyz")
        finally:
            main.logger.removeHandler(mem_handler)

        assert err_res.status_code == 500
        body = err_res.json()
        assert body == {"detail": "An internal server error occurred. Please try again later."}
        assert "Traceback" not in err_res.text
        assert "SELECT * FROM" not in err_res.text
        assert "C:\\Users" not in err_res.text
        assert "libsql://" not in err_res.text
        assert secret_val not in err_res.text
        assert "eyJ-secret-jwt-999" not in err_res.text

        # Server-side logs record failure diagnostics while redacting secrets/tokens
        captured_logs = log_buf.getvalue()
        assert "Unhandled server exception" in captured_logs
        assert secret_val not in captured_logs
        assert "eyJ-secret-jwt-999" not in captured_logs
        assert "turso-leak-guard-token-xyz" not in captured_logs
        assert "[REDACTED]" in captured_logs


# -----------------------------------------------------------------------------
# 14 & 15. Health Check, Scheduler Lifecycle & Render Deployment Config Files
# -----------------------------------------------------------------------------

def test_health_and_scheduler_lifecycle_and_render_artifacts(isolated_env):
    """Health check, scheduler lifecycle, render.yaml, .python-version, and .gitignore stay valid."""
    assert main._scheduler_running is False

    with TestClient(main.app) as client:
        assert main._scheduler_running is True
        h = client.get("/health")
        assert h.status_code == 200
        assert h.json() == {"status": "healthy"}

    # Clean shutdown stops scheduler task
    assert main._scheduler_running is False
    assert main._scheduler_task is None

    # Validate Render deployment files and git hygiene
    py_ver = (REPO_ROOT / ".python-version").read_text(encoding="utf-8").strip()
    assert py_ver.startswith("3.14")

    render_yaml = (REPO_ROOT / "render.yaml").read_text(encoding="utf-8")
    assert "plan: free" in render_yaml
    assert "runtime: python" in render_yaml
    assert "healthCheckPath: /health" in render_yaml
    assert "buildCommand: pip install -r requirements.txt" in render_yaml
    assert 'uvicorn main:app --host 0.0.0.0 --port $PORT --workers 1 --proxy-headers --forwarded-allow-ips="*"' in render_yaml
    assert "ENVIRONMENT" in render_yaml
    assert "COOKIE_SECURE" in render_yaml
    assert "TURSO_DATABASE_URL" in render_yaml
    assert "TURSO_AUTH_TOKEN" in render_yaml
    assert "SECRET_KEY" in render_yaml
    assert "sync: false" in render_yaml
    assert "libsql://" not in render_yaml

    gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    for required_pattern in (".env", ".venv/", "*.db", "*.db-wal", "*.db-shm", "*.db-journal", ".pytest_cache/"):
        assert required_pattern in gitignore


def test_concurrent_duplicate_registrations_return_400_without_500(isolated_env, monkeypatch):
    """Synchronized concurrent signups for the same email return one 201 and clean 400s (never 500)."""
    monkeypatch.setenv("RATE_LIMIT_REGISTER_MAX_ATTEMPTS", "20")
    monkeypatch.setenv("RATE_LIMIT_REGISTER_ACCOUNT_MAX_ATTEMPTS", "20")

    main.init_and_migrate_database()

    worker_count = 4
    barrier = threading.Barrier(worker_count)
    orig_hash = main.hash_password

    def _sync_hash(password: str) -> str:
        barrier.wait(timeout=10)
        return orig_hash(password)

    monkeypatch.setattr(main, "hash_password", _sync_hash)

    results: list[tuple[int, str, bool]] = []
    res_lock = threading.Lock()

    def _worker(idx: int) -> None:
        email = "RaceUser@fitflow.io" if idx % 2 == 0 else "raceuser@fitflow.io"
        with TestClient(main.app) as c:
            res = c.post(
                "/auth/register",
                json={
                    "full_name": f"Race Tester {idx}",
                    "email": email,
                    "password": "Password123!",
                    "confirm_password": "Password123!",
                },
            )
            with res_lock:
                results.append((res.status_code, res.json().get("detail", ""), "fitflow_session" in res.cookies))

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(worker_count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)

    assert len(results) == worker_count
    statuses = sorted(code for code, _, _ in results)
    assert statuses == [201, 400, 400, 400]
    assert sum(1 for code, _, has_cookie in results if code == 201 and has_cookie) == 1
    for code, detail, _ in results:
        if code == 400:
            assert "already exists" in detail.lower()

    with main.get_connection() as conn:
        user_count = conn.execute(
            "SELECT COUNT(*) AS c FROM users WHERE email = ? COLLATE NOCASE",
            ("raceuser@fitflow.io",),
        ).fetchone()["c"]
        assert user_count == 1


def test_security_headers_and_auth_cache_control_present(isolated_env):
    """Responses carry baseline security headers and /auth/* enforces Cache-Control: no-store."""
    with TestClient(main.app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.headers.get("x-content-type-options") == "nosniff"
        assert health.headers.get("x-frame-options") == "DENY"
        assert health.headers.get("referrer-policy") == "strict-origin-when-cross-origin"

        static_css = client.get("/style.css")
        assert static_css.status_code == 200
        assert static_css.headers.get("x-content-type-options") == "nosniff"
        assert static_css.headers.get("x-frame-options") == "DENY"

        auth_me = client.get("/auth/me")
        assert auth_me.status_code == 401
        assert auth_me.headers.get("cache-control") == "no-store"
        assert auth_me.headers.get("x-content-type-options") == "nosniff"
