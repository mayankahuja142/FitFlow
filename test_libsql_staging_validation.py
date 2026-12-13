#test_libsql_staging_validation
"""
FitFlow — Isolated Standard Turso libSQL Staging Compatibility Validation Suite

Validates `db.py` + `turso-serverless==0.1.0` directly against a standard Turso
libSQL staging database using ONLY uniquely prefixed `fitflow_validation_<run_hex>_*`
tables and indexes.

Safety Guarantees:
- Pytest skip condition (`_live_staging_test` / `is_staging_validation_enabled`)
  requires ALL four configuration variables before running live tests:
  1. `TURSO_DATABASE_URL` (non-empty valid remote Turso URL)
  2. `TURSO_AUTH_TOKEN` (non-empty)
  3. `FITFLOW_STAGING_VALIDATION == "1"` (exact explicit opt-in)
  4. `FITFLOW_STAGING_EXPECTED_HOST` (non-empty expected staging FQDN hostname, e.g.
     `<staging-db>-<org>.turso.io`; missing, malformed, or mismatched hosts abort
     via `StagingTargetError` in `verify_staging_target()` before `db.open_connection()`).
- Forces `db.resolve_database_config(require_remote=True)` and asserts `backend == "turso"`.
- Never imports `main`, `migrate`, or `TestClient`.
- Never calls `init_and_migrate_database()`, startup routines, or SQL on app tables.
- Never modifies or reads `fitflow.db`.
"""


from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
import logging
import os
import subprocess
import sys
import threading
import uuid
from typing import Optional

import pytest
import turso_serverless

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

import db  # noqa: E402
from db import (  # noqa: E402
    STAGING_EXPECTED_HOST_ENV,
    STAGING_VALIDATION_ENV,
    StagingTargetError,
    validate_fqdn_hostname as _validate_fqdn_hostname,
    verify_staging_target,
)


logger = logging.getLogger(__name__)


_APP_TABLE_NAMES = frozenset({
    "users",
    "sessions",
    "fitness_records",
    "fitness_records_phase1_backup",
    "user_goals",
    "user_achievements",
    "pipeline_runs",
    "pipeline_run_errors",
    "scheduler_config",
    "data_quality_reports",
    "detected_anomalies",
    "auth_rate_limits",
    "scheduler_job_runs",
    "scheduler_trigger_deliveries",
})


def has_staging_opt_in(environ: Optional[Mapping[str, str]] = None) -> bool:
    """Return True when staging URL, token, and exact '1' opt-in are configured."""
    env = os.environ if environ is None else environ
    return bool(
        (env.get("TURSO_DATABASE_URL") or "").strip()
        and (env.get("TURSO_AUTH_TOKEN") or "").strip()
        and env.get(STAGING_VALIDATION_ENV) == "1"
    )


def is_staging_validation_enabled(environ: Optional[Mapping[str, str]] = None) -> bool:
    """Return True only when all four required staging vars (including expected host) are non-empty."""
    env = os.environ if environ is None else environ
    return bool(
        has_staging_opt_in(environ=env)
        and (env.get(STAGING_EXPECTED_HOST_ENV) or "").strip()
    )


def _staging_validation_enabled() -> bool:
    return is_staging_validation_enabled()


def _live_staging_test(fn):
    """Apply live staging marker and 4-variable skipif gate (opt-in, URL, token, expected host)."""
    gated = pytest.mark.skipif(
        not _staging_validation_enabled(),
        reason=(
            f"Requires {STAGING_VALIDATION_ENV}=1, TURSO_DATABASE_URL, TURSO_AUTH_TOKEN, "
            f"and {STAGING_EXPECTED_HOST_ENV}"
        ),
    )(fn)
    return pytest.mark.live_staging(gated)


def open_verified_staging_connection() -> db.ManagedConnection:
    """
    Validate explicit staging opt-in, remote config, and expected staging hostname
    BEFORE opening a database connection or executing any SQL.
    """
    if not has_staging_opt_in():
        pytest.skip(
            f"Live staging validation requires {STAGING_VALIDATION_ENV}=1, TURSO_DATABASE_URL, "
            f"TURSO_AUTH_TOKEN, and {STAGING_EXPECTED_HOST_ENV}"
        )
    cfg, _verified_host = verify_staging_target()
    assert cfg.backend == "turso"
    conn = db.open_connection()
    if conn.backend != "turso":
        conn.close()
        raise StagingTargetError(f"Expected remote backend 'turso', got {conn.backend!r}")
    return conn


def _open_remote_conn() -> db.ManagedConnection:
    return open_verified_staging_connection()


class _StagingScope:
    """
    Tracks uniquely prefixed staging tables and indexes (`fitflow_validation_<run_hex>_*`)
    and performs idempotent single-attempt cleanup (indexes before tables, children before
    parents) with fresh-connection fallback and strict preservation of primary test failures.
    """

    def __init__(self, fresh_conn_factory=_open_remote_conn) -> None:
        self.run_hex = uuid.uuid4().hex[:8]
        self.prefix = f"fitflow_validation_{self.run_hex}_"
        self._tables: list[str] = []
        self._indexes: list[str] = []
        self._preferred_conn: Optional[db.ManagedConnection] = None
        self._fresh_conn_factory = fresh_conn_factory
        self._cleaned = False
        self._cleanup_attempted = False
        self._cleanup_error: Optional[Exception] = None

    def __enter__(self) -> "_StagingScope":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        self.cleanup(primary_exc=exc_val)
        return False

    def attach_connection(self, conn: db.ManagedConnection) -> None:
        self._preferred_conn = conn

    def table(self, suffix: str) -> str:
        name = f"{self.prefix}{suffix}"
        assert name.startswith(self.prefix)
        assert name.lower() not in _APP_TABLE_NAMES
        if name not in self._tables:
            self._tables.append(name)
        return name

    def index(self, suffix: str) -> str:
        name = f"{self.prefix}idx_{suffix}"
        assert name.startswith(self.prefix)
        if name not in self._indexes:
            self._indexes.append(name)
        return name

    def _drop_all(self, conn: db.ManagedConnection) -> None:
        # Drop indexes before tables, and child tables before parent tables (reverse creation order)
        for idx_name in reversed(self._indexes):
            conn.execute(f"DROP INDEX IF EXISTS {idx_name}")
        for tbl_name in reversed(self._tables):
            conn.execute(f"DROP TABLE IF EXISTS {tbl_name}")

    def cleanup(self, primary_exc: Optional[BaseException] = None) -> None:
        """
        Attempt cleanup at most once per scope (idempotent): try original connection first
        (if open), then fall back to a fresh verified remote connection. Never masks `primary_exc`,
        and surfaces cleanup errors when `primary_exc is None`.
        """
        if self._cleanup_attempted:
            return
        self._cleanup_attempted = True

        if not self._indexes and not self._tables:
            self._cleaned = True
            return

        cleaned = False
        last_cleanup_exc: Optional[Exception] = None

        pref = self._preferred_conn
        if pref is not None and not pref.closed:
            try:
                if pref.in_transaction:
                    pref.rollback()
                self._drop_all(pref)
                if pref.in_transaction:
                    pref.commit()
                cleaned = True
            except Exception as exc:
                last_cleanup_exc = exc

        if not cleaned:
            try:
                with self._fresh_conn_factory() as fresh_conn:
                    self._drop_all(fresh_conn)
                cleaned = True
            except Exception as exc:
                last_cleanup_exc = exc

        self._cleaned = cleaned
        self._cleanup_error = None if cleaned else last_cleanup_exc

        if not cleaned:
            if primary_exc is not None:
                try:
                    logger.warning(
                        "Staging cleanup failed for prefix %s during active test failure (%s); "
                        "preserving primary exception.",
                        self.prefix,
                        type(last_cleanup_exc).__name__,
                    )
                except Exception:
                    pass
                return
            if last_cleanup_exc is not None:
                raise RuntimeError(
                    f"Staging cleanup failed for prefix {self.prefix}: {type(last_cleanup_exc).__name__}"
                ) from last_cleanup_exc


@pytest.fixture()
def staging_scope():
    """Verify staging target upfront and run idempotent fallback teardown if scope wasn't exited."""
    if not has_staging_opt_in():
        pytest.skip(
            f"Live staging validation requires {STAGING_VALIDATION_ENV}=1, TURSO_DATABASE_URL, "
            f"TURSO_AUTH_TOKEN, and {STAGING_EXPECTED_HOST_ENV}"
        )
    verify_staging_target()
    scope = _StagingScope()
    try:
        yield scope
    finally:
        if not scope._cleanup_attempted:
            scope.cleanup()


# ---------------------------------------------------------------------------
# Offline Safety & Guard Verification Tests (No Remote Connection)
# ---------------------------------------------------------------------------

def test_staging_scope_enforces_prefix_order_fallback_and_non_masking(monkeypatch):
    """
    Verify offline that `_StagingScope`:
    - Gates execution strictly on URL + token + FITFLOW_STAGING_VALIDATION == '1'
    - Uses `fitflow_validation_<run_hex>_` names distinct from app tables
    - Drops indexes before tables and children before parents
    - Falls back to a fresh connection if the original connection fails during cleanup
    - Preserves original test exceptions rather than masking them on cleanup errors
    """
    monkeypatch.delenv("TURSO_DATABASE_URL", raising=False)
    monkeypatch.delenv("TURSO_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("FITFLOW_STAGING_VALIDATION", raising=False)
    monkeypatch.delenv("FITFLOW_STAGING_EXPECTED_HOST", raising=False)
    assert has_staging_opt_in() is False
    assert _staging_validation_enabled() is False

    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://offline-check.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "dummy-offline-tok")
    assert has_staging_opt_in() is False
    assert _staging_validation_enabled() is False
    monkeypatch.setenv("FITFLOW_STAGING_VALIDATION", "yes")
    assert has_staging_opt_in() is False
    assert _staging_validation_enabled() is False
    monkeypatch.setenv("FITFLOW_STAGING_VALIDATION", "1")
    assert has_staging_opt_in() is True
    # Expected host still required for pytest skipif condition
    assert _staging_validation_enabled() is False
    monkeypatch.setenv("FITFLOW_STAGING_EXPECTED_HOST", "   ")
    assert _staging_validation_enabled() is False
    monkeypatch.setenv("FITFLOW_STAGING_EXPECTED_HOST", "offline-check.turso.io")
    assert _staging_validation_enabled() is True

    # Reset env back to disabled
    monkeypatch.delenv("TURSO_DATABASE_URL", raising=False)
    monkeypatch.delenv("TURSO_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("FITFLOW_STAGING_VALIDATION", raising=False)
    monkeypatch.delenv("FITFLOW_STAGING_EXPECTED_HOST", raising=False)

    # 1. Preferred-connection drop order (indexes first, child before parent)
    recorded_pref: list[str] = []

    class _FakePrefConn:
        closed = False
        in_transaction = False

        def execute(self, sql: str):
            recorded_pref.append(sql)

        def rollback(self) -> None:
            pass

        def commit(self) -> None:
            pass

    scope = _StagingScope()
    assert scope.prefix.startswith("fitflow_validation_")
    parent = scope.table("parent")
    child = scope.table("child")
    idx = scope.index("child_fk")
    scope.attach_connection(_FakePrefConn())  # type: ignore[arg-type]
    scope.cleanup()
    assert recorded_pref == [
        f"DROP INDEX IF EXISTS {idx}",
        f"DROP TABLE IF EXISTS {child}",
        f"DROP TABLE IF EXISTS {parent}",
    ]

    # 2. Fallback to fresh connection when preferred connection fails
    recorded_fallback: list[str] = []

    class _BrokenPrefConn:
        closed = False
        in_transaction = True

        def execute(self, sql: str):
            raise RuntimeError("broken stream")

        def rollback(self) -> None:
            raise RuntimeError("rollback failed")

    class _FreshConn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, sql: str):
            recorded_fallback.append(sql)

    fallback_scope = _StagingScope(fresh_conn_factory=lambda: _FreshConn())
    t1 = fallback_scope.table("alpha")
    fallback_scope.attach_connection(_BrokenPrefConn())  # type: ignore[arg-type]
    fallback_scope.cleanup()
    assert recorded_fallback == [f"DROP TABLE IF EXISTS {t1}"]

    # 3. Primary test exception is preserved when both preferred & fallback cleanup fail,
    # and repeat cleanup() calls remain strictly idempotent (no second attempt).
    fresh_attempts = 0

    class _AlwaysFailFresh:
        def __enter__(self):
            nonlocal fresh_attempts
            fresh_attempts += 1
            raise RuntimeError("fresh cleanup failed")

        def __exit__(self, *args):
            return False

    non_mask_scope = _StagingScope(fresh_conn_factory=lambda: _AlwaysFailFresh())
    non_mask_scope.table("must_preserve_primary")
    with pytest.raises(ValueError, match="original failure"):
        with non_mask_scope:
            raise ValueError("original failure")
    assert fresh_attempts == 1
    assert non_mask_scope._cleanup_attempted is True
    assert non_mask_scope._cleaned is False
    assert isinstance(non_mask_scope._cleanup_error, RuntimeError)
    # Subsequent cleanup call (such as fixture teardown) is a strict no-op
    non_mask_scope.cleanup()
    assert fresh_attempts == 1

    # 4. Passing body surfaces cleanup failure once rather than ignoring failed teardown
    passing_attempts = 0

    def _counting_failing_fresh():
        nonlocal passing_attempts
        passing_attempts += 1
        return _AlwaysFailFresh()

    failing_cleanup_scope = _StagingScope(fresh_conn_factory=_counting_failing_fresh)
    failing_cleanup_scope.table("cleanup_err")
    with pytest.raises(RuntimeError, match="Staging cleanup failed"):
        failing_cleanup_scope.cleanup()
    assert passing_attempts == 1
    failing_cleanup_scope.cleanup()
    assert passing_attempts == 1


def test_staging_scope_fixture_teardown_preserves_primary_exception_and_skip_gate(tmp_path):
    """
    Exercise the real pytest `staging_scope` fixture teardown lifecycle and `_live_staging_test`
    skip gate in isolated offline subprocess pytest runs (with remote connects blocked):
    1. When a test raises a primary exception inside `with staging_scope:` and cleanup
       also fails, pytest reports the original test exception (no teardown masking, no second attempt).
    2. When a test passes and cleanup fails, pytest reports the cleanup failure once.
    3. When `FITFLOW_STAGING_EXPECTED_HOST` is omitted despite opt-in/URL/token being set,
       `@_live_staging_test` cleanly skips at collection/run time without connecting.
    """
    synthetic_test = tmp_path / "test_fixture_teardown_probe.py"
    synthetic_test.write_text(
        """
import os
import pytest
import db
import turso_serverless
import test_libsql_staging_validation as mod
from test_libsql_staging_validation import staging_scope, _live_staging_test

cleanup_attempts = []

def _failing_open(*args, **kwargs):
    cleanup_attempts.append("open_attempt")
    raise ConnectionError("simulated cleanup connection failure")

@pytest.fixture(autouse=True)
def _block_network(monkeypatch):
    monkeypatch.setattr(db, "open_connection", _failing_open)
    monkeypatch.setattr(turso_serverless, "connect", _failing_open)

def test_primary_failure_preserved_over_cleanup_failure(staging_scope):
    with staging_scope:
        staging_scope.table("probe_err")
        class _BrokenPref:
            closed = False
            in_transaction = False
            def execute(self, sql):
                raise RuntimeError("preferred cleanup failed")
        staging_scope.attach_connection(_BrokenPref())
        raise ValueError("PRIMARY_TEST_FAILURE_TOKEN")

def test_cleanup_failure_observable_when_body_passes(staging_scope):
    with staging_scope:
        staging_scope.table("probe_ok")

def test_assert_single_cleanup_attempts():
    # Each of the two prior fixture scopes ran fresh fallback exactly once (not twice in teardown)
    assert len(cleanup_attempts) == 2

@_live_staging_test
def test_skipped_when_expected_host_missing():
    raise AssertionError("Should have skipped via _live_staging_test")
""".lstrip(),
        encoding="utf-8",
    )

    base_env = os.environ.copy()
    base_env["PYTHONDONTWRITEBYTECODE"] = "1"
    base_env["PYTHONPATH"] = CURRENT_DIR
    base_env["TURSO_DATABASE_URL"] = "libsql://fitflow-validation-offline.turso.io"
    base_env["TURSO_AUTH_TOKEN"] = "dummy-offline-token"
    base_env["FITFLOW_STAGING_VALIDATION"] = "1"
    base_env["FITFLOW_STAGING_EXPECTED_HOST"] = "fitflow-validation-offline.turso.io"

    # Run 1: Exercise fixture teardown paths with all 4 vars configured (no real connects)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            str(synthetic_test),
            "-k",
            "not test_skipped_when_expected_host_missing",
            "-v",
            "-p",
            "no:cacheprovider",
            "--basetemp",
            str(tmp_path / "basetemp_teardown"),
        ],
        cwd=str(tmp_path),
        env=base_env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    out = proc.stdout + proc.stderr
    # Primary exception reported in CALL phase without teardown error masking it
    assert "FAILED test_fixture_teardown_probe.py::test_primary_failure_preserved_over_cleanup_failure" in out
    assert "PRIMARY_TEST_FAILURE_TOKEN" in out
    assert "ERROR at teardown" not in out
    # Passing body surfaces cleanup failure once
    assert "FAILED test_fixture_teardown_probe.py::test_cleanup_failure_observable_when_body_passes" in out
    assert "Staging cleanup failed" in out
    assert "2 failed, 1 passed" in out
    assert "test_fixture_teardown_probe.py::test_assert_single_cleanup_attempts PASSED" in out

    # Run 2: Verify _live_staging_test skips when FITFLOW_STAGING_EXPECTED_HOST is missing
    skip_env = dict(base_env)
    skip_env.pop("FITFLOW_STAGING_EXPECTED_HOST", None)
    skip_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            str(synthetic_test),
            "-k",
            "test_skipped_when_expected_host_missing",
            "-rs",
            "-p",
            "no:cacheprovider",
            "--basetemp",
            str(tmp_path / "basetemp_skip"),
        ],
        cwd=str(tmp_path),
        env=skip_env,
        capture_output=True,
        text=True,
    )
    assert skip_proc.returncode == 0
    skip_out = skip_proc.stdout + skip_proc.stderr
    assert "1 skipped" in skip_out
    assert "FITFLOW_STAGING_EXPECTED_HOST" in skip_out


def test_cleanup_failure_under_runtime_warning_error_filter_preserves_primary_exception(tmp_path, caplog):
    """
    Verify offline that even when `RuntimeWarning` is treated as an error
    (`warnings.simplefilter('error', RuntimeWarning)` and `pytest -W error::RuntimeWarning`):
    1. A cleanup failure during an active primary exception never raises a warning-as-error
       or masks the original exception.
    2. Cleanup failure remains observable via safe logging (`caplog` / pytest captured logs)
       and `scope._cleanup_error`, with `_cleanup_attempted` blocking repeat attempts.
    3. When no primary exception exists, cleanup failure still surfaces as `RuntimeError`.
    """
    import warnings as _warnings

    attempts = 0

    class _AlwaysFailConnFactory:
        def __enter__(self):
            nonlocal attempts
            attempts += 1
            raise ConnectionError("cleanup connection refused")

        def __exit__(self, *args):
            return False

    scope = _StagingScope(fresh_conn_factory=lambda: _AlwaysFailConnFactory())
    scope.table("werror_probe")

    with caplog.at_level(logging.WARNING, logger=__name__):
        with _warnings.catch_warnings():
            _warnings.simplefilter("error", RuntimeWarning)
            with pytest.raises(ValueError, match="ORIGINAL_EXCEPTION_UNMASKED"):
                with scope:
                    raise ValueError("ORIGINAL_EXCEPTION_UNMASKED")

    assert attempts == 1
    assert scope._cleanup_attempted is True
    assert scope._cleaned is False
    assert isinstance(scope._cleanup_error, ConnectionError)
    assert any(
        "Staging cleanup failed for prefix" in rec.message and "ConnectionError" in rec.message
        for rec in caplog.records
    )

    # Second call remains a safe no-op
    scope.cleanup()
    assert attempts == 1

    # Exercise real pytest fixture teardown under `-W error::RuntimeWarning`
    werror_probe = tmp_path / "test_werror_fixture_probe.py"
    werror_probe.write_text(
        """
import pytest
import db
import turso_serverless
from test_libsql_staging_validation import staging_scope

attempts = []

def _fail_connect(*args, **kwargs):
    attempts.append(1)
    raise ConnectionError("simulated werror cleanup failure")

@pytest.fixture(autouse=True)
def _block_connect(monkeypatch):
    monkeypatch.setattr(db, "open_connection", _fail_connect)
    monkeypatch.setattr(turso_serverless, "connect", _fail_connect)

def test_primary_survives_werror_cleanup_failure(staging_scope):
    with staging_scope:
        staging_scope.table("tbl_a")
        raise ValueError("PRIMARY_UNDER_WERROR")

def test_cleanup_still_fails_when_no_primary_exception(staging_scope):
    with staging_scope:
        staging_scope.table("tbl_b")

def test_single_attempt_verified():
    assert len(attempts) == 2
""".lstrip(),
        encoding="utf-8",
    )

    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = CURRENT_DIR
    env["TURSO_DATABASE_URL"] = "libsql://fitflow-validation-offline.turso.io"
    env["TURSO_AUTH_TOKEN"] = "dummy-offline-token"
    env["FITFLOW_STAGING_VALIDATION"] = "1"
    env["FITFLOW_STAGING_EXPECTED_HOST"] = "fitflow-validation-offline.turso.io"

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            str(werror_probe),
            "-W",
            "error::RuntimeWarning",
            "-v",
            "-p",
            "no:cacheprovider",
            "--basetemp",
            str(tmp_path / "basetemp_werror"),
        ],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    out = proc.stdout + proc.stderr
    assert "FAILED test_werror_fixture_probe.py::test_primary_survives_werror_cleanup_failure" in out
    assert "ValueError: PRIMARY_UNDER_WERROR" in out
    assert "Staging cleanup failed for prefix" in out
    assert "ERROR at teardown" not in out
    assert "FAILED test_werror_fixture_probe.py::test_cleanup_still_fails_when_no_primary_exception" in out
    assert "RuntimeError: Staging cleanup failed" in out
    assert "test_werror_fixture_probe.py::test_single_attempt_verified PASSED" in out
    assert "2 failed, 1 passed" in out


def test_staging_identity_verification_blocks_unintended_targets_before_connect(monkeypatch):
    """
    Verify offline that missing, malformed, or mismatched `FITFLOW_STAGING_EXPECTED_HOST`
    or malformed `TURSO_DATABASE_URL` fails closed BEFORE any connection or SQL call.
    """
    connect_calls = 0

    def _forbid_open(*args, **kwargs):
        nonlocal connect_calls
        connect_calls += 1
        raise AssertionError("db.open_connection must not be called when target identity fails")

    def _forbid_turso_connect(*args, **kwargs):
        nonlocal connect_calls
        connect_calls += 1
        raise AssertionError("turso_serverless.connect must not be called when target identity fails")

    monkeypatch.setattr(db, "open_connection", _forbid_open)
    monkeypatch.setattr(turso_serverless, "connect", _forbid_turso_connect)

    expected_staging_host = "fitflow-validation-example.turso.io"
    dummy_token = "dummy-identity-check-token"

    monkeypatch.setenv("FITFLOW_STAGING_VALIDATION", "1")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", dummy_token)
    monkeypatch.setenv("TURSO_DATABASE_URL", f"libsql://{expected_staging_host}")

    # 1. Missing or whitespace-only expected host blocks before connecting
    monkeypatch.delenv(STAGING_EXPECTED_HOST_ENV, raising=False)
    with pytest.raises(StagingTargetError, match="Missing FITFLOW_STAGING_EXPECTED_HOST"):
        open_verified_staging_connection()
    assert connect_calls == 0

    for blank_val in ("", "   ", "\t\n"):
        monkeypatch.setenv(STAGING_EXPECTED_HOST_ENV, blank_val)
        with pytest.raises(StagingTargetError, match="Missing FITFLOW_STAGING_EXPECTED_HOST"):
            open_verified_staging_connection()
        assert connect_calls == 0

    # 2. Malformed expected host values fail closed before connecting
    for bad_expected in (
        "fitflow-validation",  # bare slug, not FQDN
        f"libsql://{expected_staging_host}",  # scheme included
        f"{expected_staging_host}:443",  # port included
        f"{expected_staging_host}/path",  # path included
        "*.turso.io",  # wildcard
        "fitflow validation.turso.io",  # internal whitespace
        f"user@{expected_staging_host}",  # userinfo
        f"{expected_staging_host}.",  # trailing dot
    ):
        monkeypatch.setenv(STAGING_EXPECTED_HOST_ENV, bad_expected)
        with pytest.raises(StagingTargetError, match="Malformed FITFLOW_STAGING_EXPECTED_HOST"):
            open_verified_staging_connection()
        assert connect_calls == 0

    # 3. Mismatched URL host (including prefix/suffix/userinfo spoofing) blocks before connecting
    monkeypatch.setenv(STAGING_EXPECTED_HOST_ENV, expected_staging_host)
    for wrong_url in (
        "libsql://fitflow-production-example.turso.io",
        f"libsql://not-{expected_staging_host}",
        f"libsql://{expected_staging_host}.evil.example",
        f"https://{expected_staging_host}@fitflow-production.turso.io",
    ):
        monkeypatch.setenv("TURSO_DATABASE_URL", wrong_url)
        with pytest.raises(StagingTargetError):
            open_verified_staging_connection()
        assert connect_calls == 0

    # 4. Malformed URLs & URL internal whitespace fail closed before connecting
    for bad_url in (
        "libsql://",
        "ftp://fitflow-validation-example.turso.io",
        "libsql://fitflow validation-example.turso.io",
        "libsql://fitflow-validation",
        f"libsql://user@{expected_staging_host}",
        f"libsql://{expected_staging_host}.",
        f"libsql://{expected_staging_host}:badport",
    ):
        monkeypatch.setenv("TURSO_DATABASE_URL", bad_url)
        with pytest.raises((StagingTargetError, db.DatabaseConfigError)):
            open_verified_staging_connection()
        assert connect_calls == 0

    # 4b. Disabled staging opt-in also fails closed in verify_staging_target()
    with pytest.raises(StagingTargetError, match="FITFLOW_STAGING_VALIDATION"):
        verify_staging_target({
            "FITFLOW_STAGING_VALIDATION": "0",
            "TURSO_DATABASE_URL": f"libsql://{expected_staging_host}",
            "TURSO_AUTH_TOKEN": dummy_token,
            STAGING_EXPECTED_HOST_ENV: expected_staging_host,
        })
    assert connect_calls == 0

    # 5. Matching hostname passes identity check (case-insensitive, port/path allowed, outer whitespace trimmed)
    for valid_url, valid_expected in (
        (f"libsql://{expected_staging_host}", expected_staging_host),
        (f"HTTPS://{expected_staging_host.upper()}:443/db", f"  {expected_staging_host.upper()}  "),
        (f"  libsql://{expected_staging_host}  ", expected_staging_host),
    ):
        monkeypatch.setenv("TURSO_DATABASE_URL", valid_url)
        monkeypatch.setenv(STAGING_EXPECTED_HOST_ENV, valid_expected)
        cfg, verified_host = verify_staging_target()
        assert cfg.backend == "turso"
        assert verified_host == expected_staging_host
        assert dummy_token not in repr(cfg)
    assert connect_calls == 0


# ---------------------------------------------------------------------------
# 17-Capability Live Standard libSQL Compatibility Suite
# ---------------------------------------------------------------------------

@_live_staging_test
def test_live_staging_01_remote_connection_and_closure():
    """Capability 1: Remote connection enforces require_remote=True, executes SELECT 1, and closes."""
    with _open_remote_conn() as conn:
        assert conn.backend == "turso"
        assert not conn.closed
        row = conn.execute("SELECT 1 AS ok").fetchone()
        assert row["ok"] == 1

    assert conn.closed
    conn.close()  # Idempotent second close
    with pytest.raises(db.DatabaseAdapterError):
        conn.execute("SELECT 1")


@_live_staging_test
def test_live_staging_02_select_and_mapping_rows(staging_scope: _StagingScope):
    """Capability 2: SELECT fetchone/fetchall returns Row supporting row['col'] and dict(row)."""
    with staging_scope:
        tbl = staging_scope.table("mapping")
        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            conn.execute(f"CREATE TABLE {tbl} (id INTEGER PRIMARY KEY, label TEXT NOT NULL, score REAL)")
            conn.execute(f"INSERT INTO {tbl} (id, label, score) VALUES (1, 'Alpha', 12.5)")
            conn.execute(f"INSERT INTO {tbl} (id, label, score) VALUES (2, 'Beta', NULL)")

        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            one = conn.execute(f"SELECT id, label, score FROM {tbl} WHERE id = 1").fetchone()
            assert isinstance(one, turso_serverless.Row)
            assert one["id"] == 1
            assert one["label"] == "Alpha"
            assert one["score"] == 12.5
            assert dict(one) == {"id": 1, "label": "Alpha", "score": 12.5}

            many = conn.execute(f"SELECT id, label, score FROM {tbl} ORDER BY id ASC").fetchall()
            assert [dict(r) for r in many] == [
                {"id": 1, "label": "Alpha", "score": 12.5},
                {"id": 2, "label": "Beta", "score": None},
            ]

            assert conn.execute(f"SELECT id FROM {tbl} WHERE id = -999").fetchone() is None
            assert conn.execute(f"SELECT id FROM {tbl} WHERE id = -999").fetchall() == []


@_live_staging_test
def test_live_staging_03_positional_parameters(staging_scope: _StagingScope):
    """Capability 3: Positional '?' placeholders round-trip int, float, UTF-8 text, and NULL."""
    with staging_scope:
        tbl = staging_scope.table("pos_params")
        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            conn.execute(f"CREATE TABLE {tbl} (id INTEGER PRIMARY KEY, i INTEGER, f REAL, s TEXT, n TEXT)")
            conn.execute(
                f"INSERT INTO {tbl} (id, i, f, s, n) VALUES (?, ?, ?, ?, ?)",
                (1, 42, 3.25, "FitFlow-UTF8-\u2713", None),
            )

        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            row = conn.execute(
                f"SELECT i, f, s, n FROM {tbl} WHERE s = ? AND n IS NULL",
                ("FitFlow-UTF8-\u2713",),
            ).fetchone()
            assert dict(row) == {"i": 42, "f": 3.25, "s": "FitFlow-UTF8-\u2713", "n": None}


@_live_staging_test
def test_live_staging_04_named_parameters_dict_binding(staging_scope: _StagingScope):
    """Capability 4: Named ':name' parameters work with unprefixed and ':'-prefixed dicts."""
    with staging_scope:
        tbl = staging_scope.table("named_params")
        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            conn.execute(
                f"CREATE TABLE {tbl} (run_id TEXT NOT NULL, row_number INTEGER NOT NULL, field_name TEXT)"
            )
            conn.execute(
                f"INSERT INTO {tbl} (run_id, row_number, field_name) VALUES (:run_id, :row_number, :field_name)",
                {"run_id": "run_a", "row_number": 7, "field_name": None},
            )
            conn.execute(
                f"INSERT INTO {tbl} (run_id, row_number, field_name) VALUES (:run_id, :row_number, :field_name)",
                {":run_id": "run_b", ":row_number": 8, ":field_name": "steps"},
            )

        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            rows = conn.execute(
                f"SELECT run_id, row_number, field_name FROM {tbl} WHERE row_number >= :min_row ORDER BY row_number ASC",
                {"min_row": 7},
            ).fetchall()
            assert [dict(r) for r in rows] == [
                {"run_id": "run_a", "row_number": 7, "field_name": None},
                {"run_id": "run_b", "row_number": 8, "field_name": "steps"},
            ]


@_live_staging_test
def test_live_staging_05_insert_and_lastrowid(staging_scope: _StagingScope):
    """Capability 5: Single INSERT statements return sequential integer lastrowid."""
    with staging_scope:
        tbl = staging_scope.table("autoinc")
        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            conn.execute(f"CREATE TABLE {tbl} (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)")
            c1 = conn.execute(f"INSERT INTO {tbl} (name) VALUES (?)", ("first",))
            c2 = conn.execute(f"INSERT INTO {tbl} (name) VALUES (?)", ("second",))
            assert c1.lastrowid == 1
            assert c2.lastrowid == 2

        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            rows = conn.execute(f"SELECT id, name FROM {tbl} ORDER BY id ASC").fetchall()
            assert [dict(r) for r in rows] == [
                {"id": 1, "name": "first"},
                {"id": 2, "name": "second"},
            ]


@_live_staging_test
def test_live_staging_06_update_and_delete_rowcount(staging_scope: _StagingScope):
    """Capability 6: UPDATE and DELETE report exact affected rowcount for 0, 1, and N rows."""
    with staging_scope:
        tbl = staging_scope.table("rowcounts")
        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            conn.execute(f"CREATE TABLE {tbl} (id INTEGER PRIMARY KEY, tag TEXT NOT NULL)")
            conn.execute(f"INSERT INTO {tbl} (id, tag) VALUES (1, 'a')")
            conn.execute(f"INSERT INTO {tbl} (id, tag) VALUES (2, 'a')")
            conn.execute(f"INSERT INTO {tbl} (id, tag) VALUES (3, 'c')")

            upd_2 = conn.execute(f"UPDATE {tbl} SET tag = 'b' WHERE tag = ?", ("a",))
            assert upd_2.rowcount == 2

            upd_0 = conn.execute(f"UPDATE {tbl} SET tag = 'z' WHERE tag = ?", ("missing",))
            assert upd_0.rowcount == 0

            del_1 = conn.execute(f"DELETE FROM {tbl} WHERE id = ?", (3,))
            assert del_1.rowcount == 1

            del_0 = conn.execute(f"DELETE FROM {tbl} WHERE id = ?", (999,))
            assert del_0.rowcount == 0

            del_2 = conn.execute(f"DELETE FROM {tbl} WHERE tag = ?", ("b",))
            assert del_2.rowcount == 2

            remaining = conn.execute(f"SELECT COUNT(*) AS cnt FROM {tbl}").fetchone()["cnt"]
            assert remaining == 0


@_live_staging_test
def test_live_staging_07_executemany_positional_chunking_and_rollback(staging_scope: _StagingScope):
    """
    Capability 7: Positional executemany() >100 rows pipelines via /v3/pipeline chunks;
    also empirically tests whether chunk-2 constraint failure rolls back chunk-1 under ManagedConnection.
    """
    assert db.BATCH_CHUNK_SIZE == 100
    with staging_scope:
        tbl_ok = staging_scope.table("batch_pos_ok")
        tbl_err = staging_scope.table("batch_pos_err")

        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            conn.execute(f"CREATE TABLE {tbl_ok} (seq_num INTEGER PRIMARY KEY, val TEXT NOT NULL)")
            conn.execute(f"CREATE TABLE {tbl_err} (seq_num INTEGER PRIMARY KEY, val TEXT NOT NULL)")

        # 1. >100 rows (250 across 3 chunks: 100 + 100 + 50)
        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            empty_cur = conn.executemany(f"INSERT INTO {tbl_ok} (seq_num, val) VALUES (?, ?)", [])
            assert empty_cur.rowcount in (-1, 0)

            rows = [(i, f"row-{i}") for i in range(1, 251)]
            cur = conn.executemany(f"INSERT INTO {tbl_ok} (seq_num, val) VALUES (?, ?)", rows)
            assert cur.rowcount == 250

        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            assert conn.execute(f"SELECT COUNT(*) AS cnt FROM {tbl_ok}").fetchone()["cnt"] == 250

        # 2. Failure in chunk 2 (row 120 duplicates row 10 from chunk 1): test multi-chunk atomicity directly
        failing_rows = [(i, f"row-{i}") for i in range(1, 151)]
        failing_rows[119] = (10, "duplicate-in-chunk-2")
        with pytest.raises(turso_serverless.IntegrityError):
            with _open_remote_conn() as conn:
                staging_scope.attach_connection(conn)
                conn.executemany(f"INSERT INTO {tbl_err} (seq_num, val) VALUES (?, ?)", failing_rows)

        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            persisted = conn.execute(f"SELECT COUNT(*) AS cnt FROM {tbl_err}").fetchone()["cnt"]
            assert persisted == 0


@_live_staging_test
def test_live_staging_08_executemany_named_parameters(staging_scope: _StagingScope):
    """Capability 8: Named ':param' dict executemany() >100 rows matches pipeline_run_errors usage."""
    with staging_scope:
        tbl = staging_scope.table("batch_named")
        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            conn.execute(
                f"""
                CREATE TABLE {tbl} (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    row_number INTEGER NOT NULL,
                    field_name TEXT,
                    error_reason TEXT NOT NULL
                )
                """
            )

        payload = [
            {
                "run_id": "run_stage_1",
                "row_number": i,
                "field_name": None if i % 5 == 0 else "steps",
                "error_reason": f"Synthetic validation error {i}",
            }
            for i in range(1, 126)
        ]

        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            cur = conn.executemany(
                f"""
                INSERT INTO {tbl} (run_id, row_number, field_name, error_reason)
                VALUES (:run_id, :row_number, :field_name, :error_reason)
                """,
                payload,
            )
            assert cur.rowcount == 125

        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            cnt = conn.execute(f"SELECT COUNT(*) AS cnt FROM {tbl}").fetchone()["cnt"]
            assert cnt == 125
            sample_null = conn.execute(
                f"SELECT field_name, error_reason FROM {tbl} WHERE row_number = 5"
            ).fetchone()
            assert dict(sample_null) == {
                "field_name": None,
                "error_reason": "Synthetic validation error 5",
            }


@_live_staging_test
def test_live_staging_09_transaction_commit_visibility(staging_scope: _StagingScope):
    """Capability 9: Uncommitted writes stay invisible to another connection until COMMIT."""
    with staging_scope:
        tbl = staging_scope.table("tx_commit")
        with _open_remote_conn() as setup_conn:
            staging_scope.attach_connection(setup_conn)
            setup_conn.execute(f"CREATE TABLE {tbl} (id INTEGER PRIMARY KEY, label TEXT NOT NULL)")

        with _open_remote_conn() as writer_conn:
            staging_scope.attach_connection(writer_conn)
            assert not writer_conn.in_transaction
            writer_conn.execute(f"INSERT INTO {tbl} (id, label) VALUES (?, ?)", (1, "committed-1"))
            writer_conn.execute(f"INSERT INTO {tbl} (id, label) VALUES (?, ?)", (2, "committed-2"))
            assert writer_conn.in_transaction

            with _open_remote_conn() as reader_conn:
                pre_commit = reader_conn.execute(f"SELECT COUNT(*) AS cnt FROM {tbl}").fetchone()["cnt"]
                assert pre_commit == 0

        assert writer_conn.closed
        with _open_remote_conn() as verify_conn:
            staging_scope.attach_connection(verify_conn)
            labels = [
                r["label"]
                for r in verify_conn.execute(f"SELECT label FROM {tbl} ORDER BY id ASC").fetchall()
            ]
            assert labels == ["committed-1", "committed-2"]


@_live_staging_test
def test_live_staging_10_transaction_rollback_exception_and_explicit(staging_scope: _StagingScope):
    """Capability 10: Both unhandled exceptions and explicit conn.rollback() discard uncommitted DML."""
    with staging_scope:
        tbl = staging_scope.table("tx_rollback")
        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            conn.execute(f"CREATE TABLE {tbl} (id INTEGER PRIMARY KEY, label TEXT NOT NULL)")
            conn.execute(f"INSERT INTO {tbl} (id, label) VALUES (1, 'baseline')")

        # 1. Exception-triggered rollback
        with pytest.raises(RuntimeError, match="abort tx"):
            with _open_remote_conn() as err_conn:
                staging_scope.attach_connection(err_conn)
                err_conn.execute(f"INSERT INTO {tbl} (id, label) VALUES (2, 'rolled-back-exc')")
                assert err_conn.in_transaction
                raise RuntimeError("abort tx")
        assert err_conn.closed

        # 2. Explicit conn.rollback() mid-context (mirrors rate-limiter breach pattern)
        with _open_remote_conn() as explicit_conn:
            staging_scope.attach_connection(explicit_conn)
            explicit_conn.execute(f"INSERT INTO {tbl} (id, label) VALUES (3, 'rolled-back-explicit')")
            in_tx_cnt = explicit_conn.execute(f"SELECT COUNT(*) AS cnt FROM {tbl}").fetchone()["cnt"]
            assert in_tx_cnt == 2
            explicit_conn.rollback()
            assert not explicit_conn.in_transaction
        assert explicit_conn.closed

        with _open_remote_conn() as check_conn:
            staging_scope.attach_connection(check_conn)
            rows = check_conn.execute(f"SELECT id, label FROM {tbl} ORDER BY id ASC").fetchall()
            assert [dict(r) for r in rows] == [{"id": 1, "label": "baseline"}]


@_live_staging_test
def test_live_staging_11_executescript_table_info_and_alter_columns(staging_scope: _StagingScope):
    """Capability 11: Multi-statement executescript(), index creation, PRAGMA table_info, and multi-ALTER."""
    with staging_scope:
        tbl = staging_scope.table("ddl_script")
        idx = staging_scope.index("ddl_script_key")

        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            conn.executescript(
                f"""
                CREATE TABLE IF NOT EXISTS {tbl} (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    key TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (datetime('now'))
                );
                CREATE INDEX IF NOT EXISTS {idx} ON {tbl}(key);
                """
            )

            cols_before = {
                row["name"]
                for row in conn.execute(f"PRAGMA table_info({tbl});").fetchall()
            }
            assert cols_before == {"id", "key", "created_at"}

            conn.executescript(
                "\n".join([
                    f"ALTER TABLE {tbl} ADD COLUMN trigger_type TEXT DEFAULT 'csv_import';",
                    f"ALTER TABLE {tbl} ADD COLUMN duration_ms INTEGER DEFAULT 0;",
                    f"ALTER TABLE {tbl} ADD COLUMN quality_score REAL DEFAULT 100.0;",
                ])
            )

        with _open_remote_conn() as verify_conn:
            staging_scope.attach_connection(verify_conn)
            cols_after = {
                row["name"]
                for row in verify_conn.execute(f"PRAGMA table_info({tbl});").fetchall()
            }
            assert cols_after == {
                "id",
                "key",
                "created_at",
                "trigger_type",
                "duration_ms",
                "quality_score",
            }
            verify_conn.execute(f"INSERT INTO {tbl} (key) VALUES (?)", ("probe",))
            row = verify_conn.execute(
                f"SELECT key, created_at, trigger_type, duration_ms, quality_score FROM {tbl} WHERE key = ?",
                ("probe",),
            ).fetchone()
            assert row["key"] == "probe"
            assert bool(row["created_at"])
            assert row["trigger_type"] == "csv_import"
            assert row["duration_ms"] == 0
            assert row["quality_score"] == 100.0


@_live_staging_test
def test_live_staging_12_foreign_keys_and_stream_reset(staging_scope: _StagingScope):
    """Capability 12: PRAGMA foreign_keys = ON stays enforced initially and after clean stream renewal."""
    with staging_scope:
        parent = staging_scope.table("fk_parent")
        child = staging_scope.table("fk_child")

        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            fk_val = conn.execute("PRAGMA foreign_keys;").fetchone()
            assert fk_val[0] == 1

            conn.execute(f"CREATE TABLE {parent} (id INTEGER PRIMARY KEY)")
            conn.execute(
                f"CREATE TABLE {child} (id INTEGER PRIMARY KEY, parent_id INTEGER NOT NULL REFERENCES {parent}(id) ON DELETE RESTRICT)"
            )
            conn.execute(f"INSERT INTO {parent} (id) VALUES (1)")
            assert conn.in_transaction

            raw_session = getattr(conn.raw_connection, "_session", None)
            assert raw_session is not None
            assert raw_session.autocommit is False

            with pytest.raises(turso_serverless.IntegrityError):
                conn.execute(f"INSERT INTO {child} (id, parent_id) VALUES (10, 9999)")

            # End the write transaction cleanly before closing/resetting the remote stream
            conn.commit()
            assert not conn.in_transaction
            assert raw_session.autocommit is True
            assert raw_session._baton is not None

            # Session.close() sends the server stream close and resets _baton/_autocommit
            # without marking the Python Session or ManagedConnection non-reusable.
            raw_session.close()
            assert raw_session._baton is None
            assert raw_session.autocommit is True
            assert not conn.in_transaction
            assert not conn.closed

            # Trigger non-PRAGMA SQL so ManagedConnection._ensure_pragmas() re-applies PRAGMA on the new stream
            parent_row = conn.execute(f"SELECT id FROM {parent} WHERE id = 1").fetchone()
            assert parent_row is not None and parent_row[0] == 1
            assert raw_session._baton is not None

            reapplied_fk = conn.execute("PRAGMA foreign_keys;").fetchone()
            assert reapplied_fk[0] == 1

            with pytest.raises(turso_serverless.IntegrityError):
                conn.execute(f"INSERT INTO {child} (id, parent_id) VALUES (11, 8888)")

            if conn.in_transaction:
                conn.rollback()
                assert not conn.in_transaction


@_live_staging_test
def test_live_staging_13_on_delete_cascade(staging_scope: _StagingScope):
    """Capability 13: Deleting parent automatically cascades to child rows on fresh connections."""
    with staging_scope:
        parent = staging_scope.table("cascade_parent")
        child = staging_scope.table("cascade_child")

        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            conn.execute(f"CREATE TABLE {parent} (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
            conn.execute(
                f"""
                CREATE TABLE {child} (
                    id INTEGER PRIMARY KEY,
                    parent_id INTEGER NOT NULL REFERENCES {parent}(id) ON DELETE CASCADE,
                    note TEXT NOT NULL
                )
                """
            )
            conn.execute(f"INSERT INTO {parent} (id, name) VALUES (1, 'Owner')")
            conn.execute(f"INSERT INTO {child} (id, parent_id, note) VALUES (101, 1, 'C1')")
            conn.execute(f"INSERT INTO {child} (id, parent_id, note) VALUES (102, 1, 'C2')")

        with _open_remote_conn() as del_conn:
            staging_scope.attach_connection(del_conn)
            cur = del_conn.execute(f"DELETE FROM {parent} WHERE id = ?", (1,))
            assert cur.rowcount == 1

        with _open_remote_conn() as check_conn:
            staging_scope.attach_connection(check_conn)
            remaining = check_conn.execute(f"SELECT COUNT(*) AS cnt FROM {child}").fetchone()["cnt"]
            assert remaining == 0


@_live_staging_test
def test_live_staging_14_on_conflict_and_insert_or_ignore(staging_scope: _StagingScope):
    """Capability 14: Rate-limit conditional ON CONFLICT DO UPDATE and INSERT OR IGNORE match SQLite."""
    with staging_scope:
        rl_tbl = staging_scope.table("rl_upsert")
        rec_tbl = staging_scope.table("rec_upsert")

        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            conn.execute(
                f"""
                CREATE TABLE {rl_tbl} (
                    bucket_key TEXT PRIMARY KEY,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    window_start REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                f"""
                CREATE TABLE {rec_tbl} (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    record_date TEXT NOT NULL,
                    steps INTEGER NOT NULL,
                    UNIQUE(user_id, record_date)
                )
                """
            )

            upsert_sql = f"""
                INSERT INTO {rl_tbl} (bucket_key, attempt_count, window_start, expires_at, updated_at)
                VALUES (?, 1, ?, ?, ?)
                ON CONFLICT(bucket_key) DO UPDATE SET
                    attempt_count = CASE
                        WHEN {rl_tbl}.expires_at <= excluded.updated_at THEN 1
                        ELSE {rl_tbl}.attempt_count + 1
                    END,
                    window_start = CASE
                        WHEN {rl_tbl}.expires_at <= excluded.updated_at THEN excluded.window_start
                        ELSE {rl_tbl}.window_start
                    END,
                    expires_at = CASE
                        WHEN {rl_tbl}.expires_at <= excluded.updated_at THEN excluded.expires_at
                        ELSE {rl_tbl}.expires_at
                    END,
                    updated_at = excluded.updated_at
            """
            conn.execute(upsert_sql, ("ip:198.51.100.1", 1000.0, 1060.0, 1000.0))
            conn.execute(upsert_sql, ("ip:198.51.100.1", 1010.0, 1070.0, 1010.0))
            r1 = conn.execute(
                f"SELECT attempt_count, window_start, expires_at FROM {rl_tbl} WHERE bucket_key = ?",
                ("ip:198.51.100.1",),
            ).fetchone()
            assert dict(r1) == {"attempt_count": 2, "window_start": 1000.0, "expires_at": 1060.0}

            conn.execute(upsert_sql, ("ip:198.51.100.1", 1065.0, 1125.0, 1065.0))
            r2 = conn.execute(
                f"SELECT attempt_count, window_start, expires_at FROM {rl_tbl} WHERE bucket_key = ?",
                ("ip:198.51.100.1",),
            ).fetchone()
            assert dict(r2) == {"attempt_count": 1, "window_start": 1065.0, "expires_at": 1125.0}

            ins_first = conn.execute(
                f"INSERT OR IGNORE INTO {rec_tbl} (user_id, record_date, steps) VALUES (?, ?, ?)",
                (1, "2026-12-01", 8000),
            )
            ins_dup = conn.execute(
                f"INSERT OR IGNORE INTO {rec_tbl} (user_id, record_date, steps) VALUES (?, ?, ?)",
                (1, "2026-12-01", 9999),
            )
            assert ins_first.rowcount == 1
            assert ins_dup.rowcount == 0

            conn.execute(
                f"""
                INSERT INTO {rec_tbl} (user_id, record_date, steps)
                VALUES (?, ?, ?)
                ON CONFLICT(user_id, record_date) DO UPDATE SET steps = excluded.steps
                """,
                (1, "2026-12-01", 10500),
            )
            steps_val = conn.execute(
                f"SELECT steps FROM {rec_tbl} WHERE user_id = 1 AND record_date = '2026-12-01'"
            ).fetchone()["steps"]
            assert steps_val == 10500


@_live_staging_test
def test_live_staging_15_strftime_and_collate_nocase(staging_scope: _StagingScope):
    """Capability 15: STRFTIME weekly/monthly grouping and COLLATE NOCASE match FitFlow queries."""
    with staging_scope:
        metrics_tbl = staging_scope.table("analytics")
        users_tbl = staging_scope.table("nocase_users")
        idx = staging_scope.index("nocase_email")

        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            conn.execute(f"CREATE TABLE {metrics_tbl} (record_date TEXT NOT NULL, steps INTEGER NOT NULL)")
            conn.executemany(
                f"INSERT INTO {metrics_tbl} (record_date, steps) VALUES (?, ?)",
                [
                    ("2026-11-30", 5000),
                    ("2026-12-01", 7000),
                    ("2026-12-08", 9000),
                ],
            )

            weekly = conn.execute(
                f"""
                SELECT
                    STRFTIME('%Y-W%W', record_date) AS bucket,
                    SUM(steps) AS total_steps,
                    COUNT(*) AS active_days
                FROM {metrics_tbl}
                GROUP BY bucket
                ORDER BY bucket ASC
                """
            ).fetchall()
            expected_w1 = datetime.strptime("2026-11-30", "%Y-%m-%d").strftime("%Y-W%W")
            expected_w2 = datetime.strptime("2026-12-08", "%Y-%m-%d").strftime("%Y-W%W")
            assert [dict(r) for r in weekly] == [
                {"bucket": expected_w1, "total_steps": 12000, "active_days": 2},
                {"bucket": expected_w2, "total_steps": 9000, "active_days": 1},
            ]

            monthly = conn.execute(
                f"""
                SELECT
                    STRFTIME('%Y-%m', record_date) AS bucket,
                    SUM(steps) AS total_steps
                FROM {metrics_tbl}
                GROUP BY bucket
                ORDER BY bucket DESC
                LIMIT 2
                """
            ).fetchall()
            assert [dict(r) for r in monthly] == [
                {"bucket": "2026-12", "total_steps": 16000},
                {"bucket": "2026-11", "total_steps": 5000},
            ]

            conn.execute(
                f"CREATE TABLE {users_tbl} (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE COLLATE NOCASE)"
            )
            conn.execute(f"CREATE INDEX {idx} ON {users_tbl}(email)")
            conn.execute(f"INSERT INTO {users_tbl} (email) VALUES (?)", ("Alice@Example.com",))

            found = conn.execute(
                f"SELECT email FROM {users_tbl} WHERE email = ? COLLATE NOCASE",
                ("alice@example.com",),
            ).fetchone()
            assert found is not None
            assert found["email"] == "Alice@Example.com"

            with pytest.raises(turso_serverless.IntegrityError):
                conn.execute(f"INSERT INTO {users_tbl} (email) VALUES (?)", ("ALICE@example.com",))


@_live_staging_test
def test_live_staging_16_conditional_scheduler_cas_and_concurrency(staging_scope: _StagingScope):
    """
    Capability 16: Conditional CAS scheduler updates reject stale tokens, support DESC indexes,
    and allow at most one concurrent winner to claim a pending occurrence slot.
    """
    with staging_scope:
        sched_tbl = staging_scope.table("sched_jobs")
        desc_idx = staging_scope.index("sched_jobs_user_desc")
        occurrence = "2026-12-12T12:00:00+00:00"

        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            conn.execute(
                f"""
                CREATE TABLE {sched_tbl} (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    scheduled_occurrence TEXT NOT NULL,
                    status TEXT NOT NULL,
                    claim_token TEXT,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(user_id, scheduled_occurrence)
                )
                """
            )
            conn.execute(f"CREATE INDEX {desc_idx} ON {sched_tbl}(user_id, id DESC)")

            ins1 = conn.execute(
                f"INSERT OR IGNORE INTO {sched_tbl} (user_id, scheduled_occurrence, status, attempts) VALUES (?, ?, 'pending', 0)",
                (1, occurrence),
            )
            ins2 = conn.execute(
                f"INSERT OR IGNORE INTO {sched_tbl} (user_id, scheduled_occurrence, status, attempts) VALUES (?, ?, 'pending', 0)",
                (1, occurrence),
            )
            assert ins1.rowcount == 1
            assert ins2.rowcount == 0

        barrier = threading.Barrier(2)
        results: list[tuple[str, str, int | str]] = []
        res_lock = threading.Lock()

        def _claim_worker(token_label: str) -> None:
            try:
                with _open_remote_conn() as w_conn:
                    barrier.wait(timeout=15.0)
                    cur = w_conn.execute(
                        f"""
                        UPDATE {sched_tbl}
                        SET status = 'running',
                            claim_token = ?,
                            attempts = attempts + 1
                        WHERE user_id = ? AND scheduled_occurrence = ? AND status = 'pending'
                        """,
                        (token_label, 1, occurrence),
                    )
                    with res_lock:
                        results.append((token_label, "ok", cur.rowcount))
            except (turso_serverless.OperationalError, threading.BrokenBarrierError) as exc:
                with res_lock:
                    results.append((token_label, "error", type(exc).__name__))

        t1 = threading.Thread(target=_claim_worker, args=("token-worker-1",))
        t2 = threading.Thread(target=_claim_worker, args=("token-worker-2",))
        t1.start()
        t2.start()
        t1.join(timeout=30.0)
        t2.join(timeout=30.0)
        assert not t1.is_alive() and not t2.is_alive()

        winners = [tok for tok, kind, val in results if kind == "ok" and val == 1]
        assert len(winners) == 1, f"Expected exact 1 CAS winner, got results={results!r}"
        winning_token = winners[0]
        losers = [(tok, kind, val) for tok, kind, val in results if tok != winning_token]
        assert len(losers) == 1
        assert losers[0][1] == "error" or (losers[0][1] == "ok" and losers[0][2] == 0)

        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            stale_cur = conn.execute(
                f"""
                UPDATE {sched_tbl}
                SET status = 'completed', claim_token = NULL
                WHERE user_id = ? AND scheduled_occurrence = ? AND claim_token = ? AND status = 'running'
                """,
                (1, occurrence, "wrong-stale-token"),
            )
            assert stale_cur.rowcount == 0

            valid_cur = conn.execute(
                f"""
                UPDATE {sched_tbl}
                SET status = 'completed', claim_token = NULL
                WHERE user_id = ? AND scheduled_occurrence = ? AND claim_token = ? AND status = 'running'
                """,
                (1, occurrence, winning_token),
            )
            assert valid_cur.rowcount == 1

            final_row = conn.execute(
                f"SELECT status, claim_token, attempts FROM {sched_tbl} WHERE user_id = 1 ORDER BY id DESC LIMIT 1"
            ).fetchone()
            assert dict(final_row) == {"status": "completed", "claim_token": None, "attempts": 1}


@_live_staging_test
def test_live_staging_17_error_handling_closed_connection_and_redaction(staging_scope: _StagingScope):
    """Capability 17: SQL errors clean up streams, closed connections fail fast, and dummy secrets redact."""
    with staging_scope:
        tbl = staging_scope.table("err_unique")

        # 1. Invalid SQL raises OperationalError and closes connection cleanly
        with pytest.raises(turso_serverless.OperationalError):
            with _open_remote_conn() as bad_conn:
                bad_conn.execute(f"SELECT * FROM {staging_scope.prefix}does_not_exist_xyz")
        assert bad_conn.closed
        with pytest.raises(db.DatabaseAdapterError):
            bad_conn.execute("SELECT 1")
        with pytest.raises(db.DatabaseAdapterError):
            bad_conn.commit()
        with pytest.raises(db.DatabaseAdapterError):
            bad_conn.rollback()

        # 2. IntegrityError triggers clean rollback + closure
        with _open_remote_conn() as conn:
            staging_scope.attach_connection(conn)
            conn.execute(f"CREATE TABLE {tbl} (id INTEGER PRIMARY KEY)")
            conn.execute(f"INSERT INTO {tbl} (id) VALUES (1)")

        with pytest.raises(turso_serverless.IntegrityError):
            with _open_remote_conn() as dup_conn:
                staging_scope.attach_connection(dup_conn)
                dup_conn.execute(f"INSERT INTO {tbl} (id) VALUES (1)")
        assert dup_conn.closed

        # 3. Dummy secret redaction in adapter exception wrapper & DatabaseConfig repr (no real secrets used)
        dummy_secret = "dummy-redaction-probe-token-only"

        class _DummyRawConn:
            row_factory = None
            in_transaction = False

            def close(self) -> None:
                pass

        adapter_conn = db.ManagedConnection(_DummyRawConn(), backend="turso", secret=dummy_secret)
        try:
            with pytest.raises(turso_serverless.OperationalError) as exc_info:
                adapter_conn._handle_driver_exception(
                    turso_serverless.OperationalError(f"simulated driver failure using {dummy_secret}")
                )
            assert dummy_secret not in str(exc_info.value)
            assert "[REDACTED]" in str(exc_info.value)
        finally:
            adapter_conn.close()

        dummy_cfg = db.DatabaseConfig(
            backend="turso",
            url="libsql://dummy-staging-check.turso.io",
            auth_token=dummy_secret,
        )
        assert dummy_secret not in repr(dummy_cfg)
        assert "***" in repr(dummy_cfg)
