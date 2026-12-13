"""
FitFlow Phase 4B-1 Tests: Shared Database-Backed Authentication Rate Limiter

Verifies:
- Multi-instance counter sharing via auth_rate_limits (SQLite locally & Turso-compatible protocol)
- Cold-start persistence (Vercel startup does not reset rate-limit counters)
- Concurrent thread atomicity and multi-bucket rollback on breach
- Non-overlapping /auth/login transaction boundaries (no nested connections or open handles during bcrypt)
- Successful login clearing account failure buckets while recording IP attempts
- Registration rate limiting, Retry-After calculation, wall-clock expiration resets
- Active-window preservation and max_entries bounding during cleanup
- Fail-closed HTTP 503 behavior when DB storage is unavailable (never falling back to memory)
- Keyed HMAC digests only (no raw emails or passwords persisted)
"""

from __future__ import annotations

import os
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Dict, List

import pytest
from starlette.testclient import TestClient
from turso_serverless.connection import Connection as TursoConnection
from turso_serverless.session import StmtResult

import db
import main

REPO_ROOT = Path(__file__).resolve().parent


@pytest.fixture()
def isolated_rl_env(tmp_path, monkeypatch):
    """Configure an isolated temporary SQLite database and clean runtime env per test."""
    for key in (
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
        "RATE_LIMIT_LOGIN_MAX_ATTEMPTS",
        "RATE_LIMIT_LOGIN_IP_MAX_ATTEMPTS",
        "RATE_LIMIT_LOGIN_WINDOW_SECONDS",
        "RATE_LIMIT_REGISTER_MAX_ATTEMPTS",
        "RATE_LIMIT_REGISTER_ACCOUNT_MAX_ATTEMPTS",
        "RATE_LIMIT_REGISTER_WINDOW_SECONDS",
        "RATE_LIMIT_MAX_ENTRIES",
    ):
        monkeypatch.delenv(key, raising=False)

    test_db = tmp_path / "phase4b_rate_limit.db"
    monkeypatch.setattr(main, "DB_NAME", str(test_db))
    main.init_and_migrate_database()
    main.auth_rate_limiter.configure(max_entries=10000)
    main.auth_rate_limiter.clear()
    yield test_db
    main.auth_rate_limiter.clear()


def _create_verified_user(client: TestClient, email: str, password: str = "Passw0rd!234") -> None:
    res = client.post(
        "/auth/register",
        json={
            "full_name": "Synthetic RL User",
            "email": email,
            "password": password,
            "confirm_password": password,
        },
    )
    assert res.status_code == 201


class _SqliteBackedTursoSession:
    """Simulated Turso HTTP session executing statements against an isolated temp SQLite file."""

    def __init__(self, sqlite_path: str):
        self._sqlite_path = sqlite_path
        self._conn = sqlite3.connect(sqlite_path, check_same_thread=False, timeout=15.0)
        self._baton: str | None = None
        self._autocommit = True
        self.closed = False
        self.lock = threading.Lock()

    @property
    def autocommit(self) -> bool:
        return self._autocommit

    def _unwrap_arg(self, arg: Any) -> Any:
        if isinstance(arg, dict):
            t = arg.get("type")
            if t == "null":
                return None
            if t == "integer":
                return int(arg["value"])
            if t == "float":
                return float(arg["value"])
            return arg.get("value")
        return arg

    def execute_stmt(self, sql: str, args=None, named_args=None, want_rows: bool = True) -> StmtResult:
        with self.lock:
            self._baton = "sim-baton-1"
            upper = sql.strip().upper()
            if upper.startswith("BEGIN"):
                self._conn.execute(sql)
                self._autocommit = False
                return StmtResult(columns=[], rows=[], affected_rows=0, last_insert_rowid=None)
            if upper == "COMMIT":
                self._conn.commit()
                self._autocommit = True
                return StmtResult(columns=[], rows=[], affected_rows=0, last_insert_rowid=None)
            if upper == "ROLLBACK":
                self._conn.rollback()
                self._autocommit = True
                return StmtResult(columns=[], rows=[], affected_rows=0, last_insert_rowid=None)

            params = [self._unwrap_arg(a) for a in (args or [])]
            cur = self._conn.execute(sql, params)
            cols = [desc[0] for desc in (cur.description or [])]
            rows = [list(r) for r in cur.fetchall()] if want_rows and cur.description else []
            if self._autocommit and db._is_dml(sql):
                self._conn.commit()
            return StmtResult(
                columns=cols,
                rows=rows,
                affected_rows=max(0, cur.rowcount or 0),
                last_insert_rowid=cur.lastrowid,
            )

    def close(self) -> None:
        with self.lock:
            if not self.closed:
                self._conn.close()
                self.closed = True
            self._baton = None
            self._autocommit = True


def test_independent_limiter_instances_share_counters(isolated_rl_env):
    """Multiple independent DatabaseAuthRateLimiter instances share state via auth_rate_limits."""
    limiter_a = main.DatabaseAuthRateLimiter(max_entries=100)
    limiter_b = main.DatabaseAuthRateLimiter(max_entries=100)

    checks = [("shared:acct:alpha", 5, 120), ("shared:ip:203.0.113.10", 10, 120)]
    now = 1_750_000_000.0

    # 3 attempts on instance A
    for _ in range(3):
        allowed, retry = limiter_a.check_and_record_many(checks, now=now)
        assert (allowed, retry) == (True, 0)

    # 2 more attempts on independent instance B -> reaches limit of 5
    for _ in range(2):
        allowed, retry = limiter_b.check_and_record_many(checks, now=now + 10.0)
        assert (allowed, retry) == (True, 0)

    # Next attempt on instance A is blocked with accurate Retry-After
    allowed_a, retry_a = limiter_a.check_and_record_many(checks, now=now + 20.0)
    assert allowed_a is False
    assert retry_a == 100

    # Non-mutating check on instance B also sees the block
    allowed_b, retry_b = limiter_b.check_many(checks, now=now + 25.0)
    assert allowed_b is False
    assert retry_b == 95


def test_concurrent_requests_across_instances_cannot_bypass_limit(isolated_rl_env):
    """Concurrent multi-thread check_and_record_many calls enforce exact limit atomically."""
    limit = 5
    checks = [("concurrent:login:ip:198.51.100.4", limit, 120)]
    limiter_a = main.DatabaseAuthRateLimiter(max_entries=500)
    limiter_b = main.DatabaseAuthRateLimiter(max_entries=500)

    results: List[tuple[bool, int]] = []
    res_lock = threading.Lock()
    barrier = threading.Barrier(20)
    base_ts = 1_750_001_000.0

    def _worker(idx: int) -> None:
        limiter = limiter_a if idx % 2 == 0 else limiter_b
        barrier.wait(timeout=10)
        outcome = limiter.check_and_record_many(checks, now=base_ts)
        with res_lock:
            results.append(outcome)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    assert len(results) == 20
    allowed_count = sum(1 for ok, _ in results if ok)
    blocked = [retry for ok, retry in results if not ok]
    assert allowed_count == limit
    assert len(blocked) == 15
    assert all(r == 120 for r in blocked)

    # Rejected requests must have rolled back so DB row remains capped at `limit`
    with main.get_connection() as conn:
        row = conn.execute(
            "SELECT attempt_count FROM auth_rate_limits WHERE bucket_key = ?",
            ("concurrent:login:ip:198.51.100.4",),
        ).fetchone()
        assert row is not None
        assert row["attempt_count"] == limit


def test_multi_bucket_check_and_record_rolls_back_all_buckets_on_breach(isolated_rl_env):
    """If a secondary bucket exceeds its threshold, primary bucket increment is rolled back too."""
    limiter = main.DatabaseAuthRateLimiter(max_entries=100)
    ts = 1_750_002_000.0

    # Fill secondary bucket to its limit (2)
    assert limiter.check_and_record_many([("bucket:sec", 2, 60)], now=ts) == (True, 0)
    assert limiter.check_and_record_many([("bucket:sec", 2, 60)], now=ts + 1) == (True, 0)

    # Joint call fails on bucket:sec -> bucket:prim must NOT retain an increment
    allowed, retry = limiter.check_and_record_many(
        [("bucket:prim", 10, 60), ("bucket:sec", 2, 60)],
        now=ts + 2,
    )
    assert allowed is False
    assert retry == 58

    with main.get_connection() as conn:
        prim = conn.execute(
            "SELECT attempt_count FROM auth_rate_limits WHERE bucket_key = 'bucket:prim'"
        ).fetchone()
        sec = conn.execute(
            "SELECT attempt_count FROM auth_rate_limits WHERE bucket_key = 'bucket:sec'"
        ).fetchone()
        assert prim is None
        assert sec["attempt_count"] == 2


def test_cold_start_and_vercel_lifespan_preserve_rate_limits(isolated_rl_env, monkeypatch):
    """Replacing process limiter instance or cold-starting in Vercel preserves DB counters."""
    monkeypatch.setenv("SECRET_KEY", "v" * 48)
    monkeypatch.setenv("RATE_LIMIT_LOGIN_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("RATE_LIMIT_LOGIN_WINDOW_SECONDS", "120")

    with TestClient(main.app) as client1:
        _create_verified_user(client1, "coldstart_rl@fitflow.io")
        _create_verified_user(client1, "coldstart_ok@fitflow.io")
        for _ in range(3):
            bad = client1.post(
                "/auth/login",
                json={"email": "coldstart_rl@fitflow.io", "password": "WrongPassword!"},
            )
            assert bad.status_code == 401

    # Simulate fresh serverless worker instance with new limiter object & Vercel env
    fresh_limiter = main.DatabaseAuthRateLimiter(max_entries=10000)
    monkeypatch.setattr(main, "auth_rate_limiter", fresh_limiter)
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_ENV", "preview")
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://mock-rl.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "mock-turso-token-xyz")

    # Route Turso connection calls to isolated SQLite-backed simulated Turso sessions
    opened_sessions: List[_SqliteBackedTursoSession] = []

    def _mock_open_conn(db_name=None):
        sim_session = _SqliteBackedTursoSession(str(isolated_rl_env))
        opened_sessions.append(sim_session)
        raw_conn = TursoConnection(sim_session)
        raw_conn.row_factory = db.turso_row_factory
        return db.ManagedConnection(raw_conn, backend="turso", pragmas=db.DEFAULT_PRAGMAS)

    monkeypatch.setattr(main, "open_connection", _mock_open_conn)
    monkeypatch.setattr(db, "open_connection", _mock_open_conn)

    try:
        with TestClient(main.app) as client2:
            # Previously locked account remains blocked across cold start & new instance
            blocked = client2.post(
                "/auth/login",
                json={"email": "coldstart_rl@fitflow.io", "password": "Passw0rd!234"},
            )
            assert blocked.status_code == 429
            assert int(blocked.headers.get("Retry-After", "0")) >= 1

            # Different account logs in cleanly across sequential simulated Turso connections
            allowed = client2.post(
                "/auth/login",
                json={"email": "coldstart_ok@fitflow.io", "password": "Passw0rd!234"},
            )
            assert allowed.status_code == 200
            assert "fitflow_session" in allowed.cookies
            assert len(opened_sessions) >= 4
            assert all(sess.closed for sess in opened_sessions)
    finally:
        for sess in opened_sessions:
            sess.close()


def test_login_clears_account_bucket_and_avoids_nested_connections(isolated_rl_env, monkeypatch):
    """
    Valid login clears the account failure bucket, records the IP event,
    and never holds nested DB connections open simultaneously.
    """
    monkeypatch.setenv("RATE_LIMIT_LOGIN_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("RATE_LIMIT_LOGIN_IP_MAX_ATTEMPTS", "20")
    monkeypatch.setenv("RATE_LIMIT_LOGIN_WINDOW_SECONDS", "120")

    active_connections = 0
    max_concurrent_connections = 0
    orig_open = main.open_connection

    class _TrackedConnection:
        def __init__(self, inner: db.ManagedConnection):
            self._inner = inner

        def __getattr__(self, name: str) -> Any:
            return getattr(self._inner, name)

        def __enter__(self):
            return self._inner.__enter__()

        def __exit__(self, exc_type, exc_val, exc_tb):
            nonlocal active_connections
            try:
                return self._inner.__exit__(exc_type, exc_val, exc_tb)
            finally:
                active_connections -= 1

    def _tracked_open(db_name=None):
        nonlocal active_connections, max_concurrent_connections
        conn = orig_open(db_name=db_name)
        active_connections += 1
        if active_connections > max_concurrent_connections:
            max_concurrent_connections = active_connections
        return _TrackedConnection(conn)

    with TestClient(main.app) as client:
        email = "tx_boundary_rl@fitflow.io"
        _create_verified_user(client, email)

        monkeypatch.setattr(main, "open_connection", _tracked_open)

        # Two failed logins accumulate acct count = 2
        for _ in range(2):
            bad = client.post("/auth/login", json={"email": email, "password": "WrongPassword!"})
            assert bad.status_code == 401
            assert active_connections == 0

        digest = main._hash_rate_limit_identifier(main.DEV_SECRET_KEY, email)
        acct_key = f"login:acct:testclient:{digest}"
        ip_key = "login:ip:testclient"

        with orig_open(db_name=str(isolated_rl_env)) as conn:
            acct_row = conn.execute(
                "SELECT attempt_count FROM auth_rate_limits WHERE bucket_key = ?",
                (acct_key,),
            ).fetchone()
            assert acct_row is not None and acct_row["attempt_count"] == 2

        # Valid login succeeds, clears account bucket, updates IP bucket, creates session
        ok = client.post("/auth/login", json={"email": email, "password": "Passw0rd!234"})
        assert ok.status_code == 200
        assert active_connections == 0
        assert max_concurrent_connections == 1
        assert "fitflow_session" in ok.cookies

        with orig_open(db_name=str(isolated_rl_env)) as conn:
            cleared_acct = conn.execute(
                "SELECT attempt_count FROM auth_rate_limits WHERE bucket_key = ?",
                (acct_key,),
            ).fetchone()
            ip_row = conn.execute(
                "SELECT attempt_count FROM auth_rate_limits WHERE bucket_key = ?",
                (ip_key,),
            ).fetchone()
            assert cleared_acct is None
            assert ip_row is not None and ip_row["attempt_count"] == 3


def test_expiration_reset_and_cleanup_preserve_active_and_bound_rows(isolated_rl_env):
    """Expired windows reset cleanly; cleanup preserves active windows and enforces max_entries."""
    limiter = main.DatabaseAuthRateLimiter(max_entries=5, cleanup_interval_writes=50)
    t0 = 1_750_005_000.0

    # Window exhaustion and Retry-After calculation
    assert limiter.check_and_record_many([("exp:bucket", 2, 60)], now=t0) == (True, 0)
    assert limiter.check_and_record_many([("exp:bucket", 2, 60)], now=t0 + 10.0) == (True, 0)
    blocked, retry = limiter.check_and_record_many([("exp:bucket", 2, 60)], now=t0 + 25.4)
    assert blocked is False
    assert retry == 35  # ceil(1_750_005_060.0 - 1_750_005_025.4) == 35

    # Exact expiration timestamp allows fresh window and resets attempt_count to 1
    assert limiter.check_many([("exp:bucket", 2, 60)], now=t0 + 60.0) == (True, 0)
    assert limiter.check_and_record_many([("exp:bucket", 2, 60)], now=t0 + 60.0) == (True, 0)
    with main.get_connection() as conn:
        row = conn.execute(
            "SELECT attempt_count, expires_at FROM auth_rate_limits WHERE bucket_key = 'exp:bucket'"
        ).fetchone()
        assert row["attempt_count"] == 1
        assert row["expires_at"] == pytest.approx(t0 + 120.0)

    # Insert 4 short-lived (expired at t0 + 120) + keep 2 active entries -> only expired purged
    limiter.clear()
    for i in range(4):
        assert limiter.check_and_record_many([(f"old:{i}", 3, 10)], now=t0 + 100.0) == (True, 0)
    for j in range(2):
        assert limiter.check_and_record_many([(f"active:{j}", 3, 500)], now=t0 + 100.0) == (True, 0)

    deleted = limiter.cleanup_expired(now=t0 + 120.0)
    assert deleted == 4
    keys_left = set(limiter.list_bucket_keys())
    assert keys_left == {"active:0", "active:1"}

    # Bounded capacity: adding active rows beyond max_entries=5 triggers trim to <= 5
    for k in range(6):
        assert limiter.check_and_record_many([(f"burst:{k}", 5, 500)], now=t0 + 130.0 + k) == (True, 0)
    limiter.cleanup_expired(now=t0 + 140.0)
    assert limiter.size() <= 5
    # Newest burst entries remain protected over oldest active entries
    assert "burst:5" in limiter.list_bucket_keys()

    # Automatic periodic cleanup also enforces max_entries after cleanup interval writes
    for k in range(10):
        assert limiter.check_and_record_many([(f"auto:{k}", 5, 500)], now=t0 + 200.0 + k) == (True, 0)
    assert limiter.size() <= 5


def test_registration_rate_limit_and_no_raw_pii_or_passwords_stored(isolated_rl_env, monkeypatch):
    """Registration enforces IP and account buckets and stores only hashed digests in SQLite."""
    monkeypatch.setenv("RATE_LIMIT_REGISTER_MAX_ATTEMPTS", "2")
    monkeypatch.setenv("RATE_LIMIT_REGISTER_WINDOW_SECONDS", "120")

    secret = "custom-hmac-test-secret-0123456789abcdef"
    monkeypatch.setenv("SECRET_KEY", secret)

    with TestClient(main.app) as client:
        emails = ["pii_guard_0@fitflow.io", "pii_guard_1@fitflow.io"]
        for idx, em in enumerate(emails):
            res = client.post(
                "/auth/register",
                json={
                    "full_name": f"PII Guard {idx}",
                    "email": em,
                    "password": "VerySecretPassword!99",
                    "confirm_password": "VerySecretPassword!99",
                },
            )
            assert res.status_code == 201

        blocked = client.post(
            "/auth/register",
            json={
                "full_name": "PII Guard Blocked",
                "email": "pii_guard_2@fitflow.io",
                "password": "VerySecretPassword!99",
                "confirm_password": "VerySecretPassword!99",
            },
        )
        assert blocked.status_code == 429
        assert int(blocked.headers.get("Retry-After", "0")) >= 1

    with main.get_connection() as conn:
        rows = conn.execute("SELECT * FROM auth_rate_limits").fetchall()
        keys = [r["bucket_key"] for r in rows]
        for em in emails:
            digest = main._hash_rate_limit_identifier(secret, em)
            assert f"reg:acct:{digest}" in keys
        assert "reg:ip:testclient" in keys
        serialized = repr([dict(r) for r in rows])
        assert "pii_guard_" not in serialized
        assert "VerySecretPassword!99" not in serialized


def test_rate_limiter_fails_closed_with_503_when_db_unavailable(isolated_rl_env, monkeypatch):
    """Database storage outage must return HTTP 503 instead of bypassing rate limiting or falling back."""
    with TestClient(main.app) as client:
        _create_verified_user(client, "failclosed@fitflow.io")

        def _db_down(*_args, **_kwargs):
            raise RuntimeError("Simulated Turso outage libsql://down.turso.io")

        monkeypatch.setattr(main, "get_connection", _db_down)

        # Direct unit checks fail closed
        for call in (
            lambda: main.auth_rate_limiter.check_many([("k", 5, 60)]),
            lambda: main.auth_rate_limiter.record_many([("k", 5, 60)]),
            lambda: main.auth_rate_limiter.check_and_record_many([("k", 5, 60)]),
            lambda: main.auth_rate_limiter.clear_key("k"),
            lambda: main.auth_rate_limiter.clear_key_and_record("k", [("k2", 5, 60)]),
        ):
            with pytest.raises(main.HTTPException) as exc:
                call()
            assert exc.value.status_code == 503

        # HTTP auth endpoints fail closed cleanly without leaking internals
        reg_res = client.post(
            "/auth/register",
            json={
                "full_name": "Outage User",
                "email": "outage@fitflow.io",
                "password": "Passw0rd!234",
                "confirm_password": "Passw0rd!234",
            },
        )
        assert reg_res.status_code == 503
        assert "temporarily unavailable" in reg_res.json()["detail"].lower()
        assert "libsql://" not in reg_res.text

        login_res = client.post(
            "/auth/login",
            json={"email": "failclosed@fitflow.io", "password": "Passw0rd!234"},
        )
        assert login_res.status_code == 503
        assert "temporarily unavailable" in login_res.json()["detail"].lower()
        assert "libsql://" not in login_res.text


def test_concurrent_failed_logins_on_endpoint_cannot_exceed_limit(isolated_rl_env, monkeypatch):
    """
    Synchronize multiple simultaneous wrong-password POST /auth/login requests inside
    verify_password after passing the early pre-check, proving no check-then-record
    TOCTOU race allows exceeding RATE_LIMIT_LOGIN_MAX_ATTEMPTS.
    """
    monkeypatch.setenv("RATE_LIMIT_LOGIN_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("RATE_LIMIT_LOGIN_IP_MAX_ATTEMPTS", "20")
    monkeypatch.setenv("RATE_LIMIT_LOGIN_WINDOW_SECONDS", "120")

    target_email = "concurrent_login_race@fitflow.io"
    other_email = "concurrent_login_ok@fitflow.io"
    with TestClient(main.app) as setup_client:
        _create_verified_user(setup_client, target_email, password="ValidPassword!1")
        _create_verified_user(setup_client, other_email, password="ValidPassword!2")

    total_requests = 8
    barrier = threading.Barrier(total_requests)
    orig_verify = main.verify_password
    verify_calls = 0
    verify_lock = threading.Lock()

    def _synchronized_verify(plain_password: str, hashed_password: str) -> bool:
        nonlocal verify_calls
        with verify_lock:
            verify_calls += 1
        barrier.wait(timeout=10)
        return orig_verify(plain_password, hashed_password)

    monkeypatch.setattr(main, "verify_password", _synchronized_verify)

    outcomes: List[tuple[int, str | None, str]] = []
    outcomes_lock = threading.Lock()

    def _attack_worker() -> None:
        worker_client = TestClient(main.app)
        res = worker_client.post(
            "/auth/login",
            json={"email": target_email, "password": "WrongPassword!999"},
        )
        worker_client.close()
        with outcomes_lock:
            outcomes.append((res.status_code, res.headers.get("Retry-After"), res.text))

    threads = [threading.Thread(target=_attack_worker) for _ in range(total_requests)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)

    # All 8 requests passed the pre-check simultaneously before failure recording
    assert len(outcomes) == total_requests
    assert verify_calls == total_requests

    status_401 = [item for item in outcomes if item[0] == 401]
    status_429 = [item for item in outcomes if item[0] == 429]
    assert len(status_401) == 3, f"Expected 3 accepted failed attempts (401), got outcomes: {[o[0] for o in outcomes]}"
    assert len(status_429) == 5, f"Expected 5 blocked attempts (429), got outcomes: {[o[0] for o in outcomes]}"
    assert all(int(retry or "0") >= 1 for _, retry, _ in status_429)

    # Database counters must never exceed the configured maximum (3)
    digest = main._hash_rate_limit_identifier(main.DEV_SECRET_KEY, target_email)
    acct_key = f"login:acct:testclient:{digest}"
    with main.get_connection() as conn:
        acct_row = conn.execute(
            "SELECT attempt_count FROM auth_rate_limits WHERE bucket_key = ?",
            (acct_key,),
        ).fetchone()
        ip_row = conn.execute(
            "SELECT attempt_count FROM auth_rate_limits WHERE bucket_key = 'login:ip:testclient'",
        ).fetchone()
        assert acct_row is not None and acct_row["attempt_count"] == 3
        assert ip_row is not None and ip_row["attempt_count"] == 3

    # Subsequent request is blocked at early pre-check without even invoking verify_password
    monkeypatch.setattr(main, "verify_password", orig_verify)
    precheck_blocked = False
    verify_called_after_block = False

    def _trap_verify(plain_password: str, hashed_password: str) -> bool:
        nonlocal verify_called_after_block
        verify_called_after_block = True
        return orig_verify(plain_password, hashed_password)

    monkeypatch.setattr(main, "verify_password", _trap_verify)
    with TestClient(main.app) as client:
        followup = client.post(
            "/auth/login",
            json={"email": target_email, "password": "ValidPassword!1"},
        )
        assert followup.status_code == 429
        assert int(followup.headers.get("Retry-After", "0")) >= 1
        precheck_blocked = True
        assert verify_called_after_block is False

        # Successful login on another user still works and clears its own account bucket
        monkeypatch.setattr(main, "verify_password", orig_verify)
        assert client.post(
            "/auth/login", json={"email": other_email, "password": "Wrong"}
        ).status_code == 401
        ok = client.post(
            "/auth/login", json={"email": other_email, "password": "ValidPassword!2"}
        )
        assert ok.status_code == 200
        assert "fitflow_session" in ok.cookies

    assert precheck_blocked is True
