#test_db_adapter
"""
FitFlow — Phase 1 Deployment Preparation Tests
Tests dual-database adapter selection, lifecycle startup migrations, connection
cleanup, Turso row-factory compatibility, PRAGMA reapplication, pipelined
executemany batching, error handling, and optional live Turso integration.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
import uuid

import pytest
from starlette.testclient import TestClient
import turso_serverless
from turso_serverless.connection import Connection as TursoConnection
from turso_serverless.session import Session as TursoSession

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

import db  # noqa: E402
import main  # noqa: E402
from test_libsql_staging_validation import (  # noqa: E402
    STAGING_EXPECTED_HOST_ENV,
    StagingTargetError,
    is_staging_validation_enabled,
    open_verified_staging_connection,
    verify_staging_target,
)


# ---------------------------------------------------------------------------
# Helpers & Fixtures
# ---------------------------------------------------------------------------

def _has_live_turso_creds() -> bool:
    return is_staging_validation_enabled()


@pytest.fixture
def isolated_sqlite_env(monkeypatch, tmp_path):
    """Point main.DB_NAME at an isolated temp SQLite DB with Turso env cleared."""
    monkeypatch.delenv("TURSO_DATABASE_URL", raising=False)
    monkeypatch.delenv("TURSO_AUTH_TOKEN", raising=False)
    test_db = str(tmp_path / "adapter_test.db")
    monkeypatch.setattr(main, "DB_NAME", test_db)
    return test_db


# ---------------------------------------------------------------------------
# 1. Import-Time Isolation & Lifecycle Startup
# ---------------------------------------------------------------------------

def test_import_main_does_not_create_fitflow_db(tmp_path):
    """Importing main.py must not create or touch fitflow.db on disk."""
    shutil.copyfile(os.path.join(CURRENT_DIR, "db.py"), tmp_path / "db.py")
    shutil.copyfile(os.path.join(CURRENT_DIR, "main.py"), tmp_path / "main.py")

    env = os.environ.copy()
    env.pop("TURSO_DATABASE_URL", None)
    env.pop("TURSO_AUTH_TOKEN", None)

    proc = subprocess.run(
        [sys.executable, "-c", "import main; print(main.DB_NAME)"],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "fitflow.db" in proc.stdout
    assert not (tmp_path / "fitflow.db").exists()


def test_repeated_startup_migrations_are_idempotent(isolated_sqlite_env):
    """Repeated init_and_migrate_database() and TestClient lifespans preserve data safely."""
    main.init_and_migrate_database()
    main.init_and_migrate_database()

    with TestClient(main.app) as client:
        res = client.post(
            "/auth/register",
            json={
                "full_name": "Migration Tester",
                "email": "migrate@fitflow.io",
                "password": "Password123!",
                "confirm_password": "Password123!",
            },
        )
        assert res.status_code == 201

    # Second startup lifespan must succeed without altering existing user data
    main.init_and_migrate_database()
    with TestClient(main.app) as client2:
        login_res = client2.post(
            "/auth/login",
            json={"email": "migrate@fitflow.io", "password": "Password123!"},
        )
        assert login_res.status_code == 200
        assert login_res.json()["user"]["email"] == "migrate@fitflow.io"


_EXPECTED_PIPELINE_RUNS_SCHEMA = [
    ("id", "INTEGER", 0, None, 1),
    ("run_id", "TEXT", 1, None, 0),
    ("user_id", "INTEGER", 1, None, 0),
    ("filename", "TEXT", 1, None, 0),
    ("file_size_bytes", "INTEGER", 1, "0", 0),
    ("total_rows", "INTEGER", 1, "0", 0),
    ("successful_rows", "INTEGER", 1, "0", 0),
    ("rejected_rows", "INTEGER", 1, "0", 0),
    ("duplicate_rows", "INTEGER", 1, "0", 0),
    ("duplicate_policy", "TEXT", 1, "'skip'", 0),
    ("status", "TEXT", 1, "'completed'", 0),
    ("error_summary", "TEXT", 0, None, 0),
    ("started_at", "TEXT", 1, None, 0),
    ("completed_at", "TEXT", 1, None, 0),
    ("trigger_type", "TEXT", 0, "'csv_import'", 0),
    ("duration_ms", "INTEGER", 0, "0", 0),
    ("quality_score", "REAL", 0, "100.0", 0),
    ("warning_count", "INTEGER", 0, "0", 0),
    ("records_examined", "INTEGER", 0, "0", 0),
    ("records_valid", "INTEGER", 0, "0", 0),
    ("records_invalid", "INTEGER", 0, "0", 0),
    ("records_inserted", "INTEGER", 0, "0", 0),
    ("records_updated", "INTEGER", 0, "0", 0),
    ("records_skipped", "INTEGER", 0, "0", 0),
]


def _read_table_schema(db_path: str, table_name: str) -> list[tuple]:
    with sqlite3.connect(db_path) as conn:
        return [
            (row[1], row[2], row[3], row[4], row[5])
            for row in conn.execute(f"PRAGMA table_info({table_name});").fetchall()
        ]


def test_fresh_pipeline_runs_schema_has_all_columns_without_alter(isolated_sqlite_env, monkeypatch):
    """Fresh init creates all 24 pipeline_runs columns directly with zero ALTER TABLE DDL."""
    executed_scripts: list[str] = []
    orig_executescript = db.ManagedConnection.executescript

    def _spy_executescript(self, sql_script: str):
        executed_scripts.append(sql_script)
        return orig_executescript(self, sql_script)

    monkeypatch.setattr(db.ManagedConnection, "executescript", _spy_executescript)

    main.init_and_migrate_database()

    assert not any(
        "ALTER TABLE pipeline_runs ADD COLUMN" in script for script in executed_scripts
    ), "Fresh database should not execute ALTER TABLE pipeline_runs ADD COLUMN statements"
    assert _read_table_schema(isolated_sqlite_env, "pipeline_runs") == _EXPECTED_PIPELINE_RUNS_SCHEMA

    # Verify default values apply when inserting only the 14 base columns, and repeats are no-ops
    with main.get_connection() as conn:
        cur = conn.execute(
            "INSERT INTO users (full_name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            ("Schema Tester", "schema@fitflow.io", "hash", "2026-12-01T00:00:00Z"),
        )
        uid = cur.lastrowid
        conn.execute(
            """
            INSERT INTO pipeline_runs (
                run_id, user_id, filename, started_at, completed_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            ("fresh_run_1", uid, "fresh.csv", "2026-12-01T00:00:00Z", "2026-12-01T00:00:02Z"),
        )

    executed_scripts.clear()
    main.init_and_migrate_database()
    main.init_and_migrate_database()
    assert not any(
        "ALTER TABLE pipeline_runs ADD COLUMN" in script for script in executed_scripts
    )
    assert _read_table_schema(isolated_sqlite_env, "pipeline_runs") == _EXPECTED_PIPELINE_RUNS_SCHEMA

    with main.get_connection() as conn:
        row = conn.execute("SELECT * FROM pipeline_runs WHERE run_id = ?", ("fresh_run_1",)).fetchone()
        assert row["trigger_type"] == "csv_import"
        assert row["duration_ms"] == 0
        assert row["quality_score"] == 100.0
        assert row["records_examined"] == 0


def test_legacy_14_column_pipeline_runs_upgrades_and_preserves_data(isolated_sqlite_env):
    """Older 14-column pipeline_runs tables receive all 10 telemetry columns while keeping rows intact."""
    with sqlite3.connect(isolated_sqlite_env) as conn:
        conn.executescript(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE pipeline_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL UNIQUE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                filename TEXT NOT NULL,
                file_size_bytes INTEGER NOT NULL DEFAULT 0,
                total_rows INTEGER NOT NULL DEFAULT 0,
                successful_rows INTEGER NOT NULL DEFAULT 0,
                rejected_rows INTEGER NOT NULL DEFAULT 0,
                duplicate_rows INTEGER NOT NULL DEFAULT 0,
                duplicate_policy TEXT NOT NULL DEFAULT 'skip',
                status TEXT NOT NULL DEFAULT 'completed',
                error_summary TEXT,
                started_at TEXT NOT NULL,
                completed_at TEXT NOT NULL
            );
            INSERT INTO users (id, full_name, email, password_hash, created_at)
            VALUES (7, 'Legacy Owner', 'legacy@fitflow.io', 'hash', '2026-12-01T00:00:00Z');
            INSERT INTO pipeline_runs (
                run_id, user_id, filename, file_size_bytes, total_rows,
                successful_rows, rejected_rows, duplicate_rows, duplicate_policy,
                status, error_summary, started_at, completed_at
            ) VALUES (
                'legacy_14_run', 7, 'legacy.csv', 512, 10, 9, 1, 0, 'upsert',
                'completed_with_errors', '1 invalid row', '2026-12-01T01:00:00Z', '2026-12-01T01:00:05Z'
            );
            """
        )

    main.init_and_migrate_database()
    # Second run must remain idempotent without duplicate-column errors
    main.init_and_migrate_database()

    assert _read_table_schema(isolated_sqlite_env, "pipeline_runs") == _EXPECTED_PIPELINE_RUNS_SCHEMA
    with main.get_connection() as conn:
        row = conn.execute("SELECT * FROM pipeline_runs WHERE run_id = ?", ("legacy_14_run",)).fetchone()
        assert row["user_id"] == 7
        assert row["filename"] == "legacy.csv"
        assert row["file_size_bytes"] == 512
        assert row["successful_rows"] == 9
        assert row["duplicate_policy"] == "upsert"
        assert row["error_summary"] == "1 invalid row"
        assert row["trigger_type"] == "csv_import"
        assert row["duration_ms"] == 0
        assert row["quality_score"] == 100.0
        assert row["records_skipped"] == 0


def test_partial_pipeline_runs_upgrade_adds_only_missing_columns(isolated_sqlite_env, monkeypatch):
    """Partially upgraded pipeline_runs tables add only missing telemetry columns idempotently."""
    with sqlite3.connect(isolated_sqlite_env) as conn:
        conn.executescript(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE pipeline_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL UNIQUE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                filename TEXT NOT NULL,
                file_size_bytes INTEGER NOT NULL DEFAULT 0,
                total_rows INTEGER NOT NULL DEFAULT 0,
                successful_rows INTEGER NOT NULL DEFAULT 0,
                rejected_rows INTEGER NOT NULL DEFAULT 0,
                duplicate_rows INTEGER NOT NULL DEFAULT 0,
                duplicate_policy TEXT NOT NULL DEFAULT 'skip',
                status TEXT NOT NULL DEFAULT 'completed',
                error_summary TEXT,
                started_at TEXT NOT NULL,
                completed_at TEXT NOT NULL,
                trigger_type TEXT DEFAULT 'csv_import',
                duration_ms INTEGER DEFAULT 0,
                quality_score REAL DEFAULT 100.0
            );
            INSERT INTO users (id, full_name, email, password_hash, created_at)
            VALUES (3, 'Partial Owner', 'partial@fitflow.io', 'hash', '2026-12-01T00:00:00Z');
            INSERT INTO pipeline_runs (
                run_id, user_id, filename, started_at, completed_at,
                trigger_type, duration_ms, quality_score
            ) VALUES (
                'partial_run_1', 3, 'partial.csv', '2026-12-01T02:00:00Z', '2026-12-01T02:00:03Z',
                'manual', 42, 95.5
            );
            """
        )

    executed_scripts: list[str] = []
    orig_executescript = db.ManagedConnection.executescript

    def _spy_executescript(self, sql_script: str):
        executed_scripts.append(sql_script)
        return orig_executescript(self, sql_script)

    monkeypatch.setattr(db.ManagedConnection, "executescript", _spy_executescript)

    main.init_and_migrate_database()

    alter_scripts = [s for s in executed_scripts if "ALTER TABLE pipeline_runs ADD COLUMN" in s]
    assert len(alter_scripts) == 1
    alter_sql = alter_scripts[0]
    for already_present in ("trigger_type", "duration_ms", "quality_score"):
        assert f"ADD COLUMN {already_present}" not in alter_sql
    for expected_missing in (
        "warning_count",
        "records_examined",
        "records_valid",
        "records_invalid",
        "records_inserted",
        "records_updated",
        "records_skipped",
    ):
        assert f"ADD COLUMN {expected_missing}" in alter_sql

    # Repeat run must emit zero ALTER TABLE statements and keep existing values intact
    executed_scripts.clear()
    main.init_and_migrate_database()
    assert not any("ALTER TABLE pipeline_runs ADD COLUMN" in s for s in executed_scripts)
    assert _read_table_schema(isolated_sqlite_env, "pipeline_runs") == _EXPECTED_PIPELINE_RUNS_SCHEMA

    with main.get_connection() as conn:
        row = conn.execute("SELECT * FROM pipeline_runs WHERE run_id = ?", ("partial_run_1",)).fetchone()
        assert row["trigger_type"] == "manual"
        assert row["duration_ms"] == 42
        assert row["quality_score"] == 95.5
        assert row["warning_count"] == 0
        assert row["records_skipped"] == 0


# ---------------------------------------------------------------------------
# 2. Local SQLite Behavior & Connection Closure
# ---------------------------------------------------------------------------

def test_local_sqlite_connection_behavior(isolated_sqlite_env):
    """Local SQLite enables foreign_keys, supports row['col'] and dict(row), and cascades deletes."""
    main.init_and_migrate_database()

    with main.get_connection() as conn:
        assert conn.backend == "sqlite"
        fk_row = conn.execute("PRAGMA foreign_keys;").fetchone()
        assert fk_row[0] == 1

        cur = conn.execute(
            "INSERT INTO users (full_name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            ("SQLite User", "sqlite_user@fitflow.io", "hash", "2026-12-01T00:00:00Z"),
        )
        user_id = cur.lastrowid
        conn.execute(
            "INSERT INTO sessions (session_id, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
            ("sess_1", user_id, "2026-12-01T00:00:00Z", "2026-12-08T00:00:00Z"),
        )

    with main.get_connection() as conn:
        row = conn.execute("SELECT id, full_name, email FROM users WHERE id = ?", (user_id,)).fetchone()
        assert row["full_name"] == "SQLite User"
        assert dict(row) == {
            "id": user_id,
            "full_name": "SQLite User",
            "email": "sqlite_user@fitflow.io",
        }
        # Delete parent user and verify ON DELETE CASCADE removes child session
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))

    with main.get_connection() as conn:
        child = conn.execute("SELECT * FROM sessions WHERE session_id = ?", ("sess_1",)).fetchone()
        assert child is None


def test_connection_closure_on_normal_and_error_exit(isolated_sqlite_env):
    """Context manager reliably closes underlying connection on both commit and exception."""
    main.init_and_migrate_database()

    with main.get_connection() as conn:
        raw_conn = conn.raw_connection
        assert not conn.closed
        conn.execute("SELECT 1").fetchone()

    assert conn.closed
    with pytest.raises(sqlite3.ProgrammingError):
        raw_conn.execute("SELECT 1")

    # Error exit must rollback uncommitted work AND still close connection
    with pytest.raises(RuntimeError, match="boom"):
        with main.get_connection() as err_conn:
            raw_err = err_conn.raw_connection
            err_conn.execute(
                "INSERT INTO users (full_name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                ("Rolled Back", "rollback@fitflow.io", "hash", "2026-12-01T00:00:00Z"),
            )
            raise RuntimeError("boom")

    assert err_conn.closed
    with pytest.raises(sqlite3.ProgrammingError):
        raw_err.execute("SELECT 1")

    with main.get_connection() as check_conn:
        assert check_conn.execute(
            "SELECT id FROM users WHERE email = ?", ("rollback@fitflow.io",)
        ).fetchone() is None


# ---------------------------------------------------------------------------
# 3. Missing / Partial Remote Environment Configuration
# ---------------------------------------------------------------------------

def test_database_config_selection_and_partial_env_validation(monkeypatch):
    """Validate SQLite fallback, remote Turso selection, and strict partial-env errors."""
    monkeypatch.delenv("TURSO_DATABASE_URL", raising=False)
    monkeypatch.delenv("TURSO_AUTH_TOKEN", raising=False)
    local_cfg = db.resolve_database_config("custom.db")
    assert local_cfg.backend == "sqlite"
    assert local_cfg.db_name == "custom.db"

    # Partial: URL without token
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://fitflow-test.turso.io")
    with pytest.raises(db.DatabaseConfigError, match="TURSO_AUTH_TOKEN"):
        db.resolve_database_config()

    # Partial: token without URL (secret must never leak in error or repr)
    secret = "super-secret-jwt-token-xyz"
    monkeypatch.delenv("TURSO_DATABASE_URL", raising=False)
    monkeypatch.setenv("TURSO_AUTH_TOKEN", secret)
    with pytest.raises(db.DatabaseConfigError) as exc_info:
        db.resolve_database_config()
    assert "TURSO_DATABASE_URL" in str(exc_info.value)
    assert secret not in str(exc_info.value)

    # Malformed scheme
    monkeypatch.setenv("TURSO_DATABASE_URL", "ftp://invalid.example.com")
    with pytest.raises(db.DatabaseConfigError) as bad_url_exc:
        db.resolve_database_config()
    assert secret not in str(bad_url_exc.value)

    # Valid dual remote configuration
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://fitflow-test.turso.io")
    remote_cfg = db.resolve_database_config()
    assert remote_cfg.backend == "turso"
    assert remote_cfg.url == "libsql://fitflow-test.turso.io"
    assert remote_cfg.auth_token == secret
    assert secret not in repr(remote_cfg)


def test_startup_fails_loudly_on_partial_turso_config(monkeypatch):
    """FastAPI startup lifespan must reject partial Turso env config instead of silently using SQLite."""
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://fitflow-test.turso.io")
    monkeypatch.delenv("TURSO_AUTH_TOKEN", raising=False)
    with pytest.raises(db.DatabaseConfigError):
        with TestClient(main.app):
            pass


# ---------------------------------------------------------------------------
# 4. Remote Row-Factory, Transaction, PRAGMA Reapplication & Error Handling
# ---------------------------------------------------------------------------

def test_turso_row_factory_compatibility():
    """Verify sqlite3.Row fails on turso_serverless while db.turso_row_factory works."""
    session = TursoSession("http://localhost:0", auth_token="dummy")
    raw_conn = TursoConnection(session)
    cur = raw_conn.cursor()
    cur._description = (
        ("id", None, None, None, None, None, None),
        ("email", None, None, None, None, None, None),
    )
    cur._rows = [(7, "turso@fitflow.io")]

    # Confirm sqlite3.Row is incompatible with turso_serverless.Cursor
    cur.row_factory = sqlite3.Row
    with pytest.raises(TypeError):
        cur.fetchone()

    # Confirm db.turso_row_factory produces turso_serverless.Row supporting indexing & dict()
    cur._row_index = 0
    cur.row_factory = db.turso_row_factory
    row = cur.fetchone()
    assert isinstance(row, turso_serverless.Row)
    assert row["id"] == 7
    assert row["email"] == "turso@fitflow.io"
    assert row[0] == 7
    assert row.keys() == ["id", "email"]
    assert dict(row) == {"id": 7, "email": "turso@fitflow.io"}


class _FakeTursoSession:
    """In-memory mock of turso_serverless.session.Session for adapter unit tests."""

    def __init__(self, fail_on_execute: Exception | None = None):
        self._baton: str | None = None
        self._autocommit = True
        self.executed: list[tuple[str, Any, Any]] = []
        self.pipeline_calls: list[list[dict]] = []
        self.closed = False
        self.fail_on_execute = fail_on_execute
        self.batch_error_at: int | None = None

    @property
    def autocommit(self) -> bool:
        return self._autocommit

    def execute_stmt(self, sql: str, args=None, named_args=None, want_rows: bool = True):
        from turso_serverless.session import StmtResult

        self.executed.append((sql, args, named_args))
        upper = sql.strip().upper()
        if self.fail_on_execute and not upper.startswith("PRAGMA"):
            self._baton = None
            self._autocommit = True
            raise self.fail_on_execute

        if self._baton is None:
            self._baton = "baton-1"

        if upper.startswith("BEGIN"):
            self._autocommit = False
        elif upper in ("COMMIT", "ROLLBACK"):
            self._autocommit = True

        return StmtResult(columns=[], rows=[], affected_rows=1, last_insert_rowid=1)

    def execute_pipeline(self, requests: list[dict], track_autocommit: bool = True) -> list[dict]:
        self.pipeline_calls.append(requests)
        out = []
        for req in requests:
            if req.get("type") == "batch":
                steps = req["batch"]["steps"]
                step_results = []
                step_errors = []
                for idx, _step in enumerate(steps):
                    if self.batch_error_at is not None and idx == self.batch_error_at:
                        step_results.append(None)
                        step_errors.append(
                            {
                                "message": "UNIQUE constraint failed: fitness_records.record_date",
                                "code": "SQLITE_CONSTRAINT_UNIQUE",
                            }
                        )
                        # Remaining steps skipped
                        for _ in range(idx + 1, len(steps)):
                            step_results.append(None)
                            step_errors.append(None)
                        break
                    step_results.append({"affected_row_count": 1, "last_insert_rowid": None})
                    step_errors.append(None)
                out.append(
                    {
                        "type": "ok",
                        "response": {
                            "type": "batch",
                            "result": {
                                "step_results": step_results,
                                "step_errors": step_errors,
                            },
                        },
                    }
                )
            else:
                out.append({"type": "ok", "response": {"type": req.get("type", "ok")}})
        return out

    def close(self) -> None:
        self.closed = True
        self._baton = None
        self._autocommit = True


def test_remote_adapter_pragma_reapplication_transactions_and_close(monkeypatch):
    """Verify Turso adapter applies/reapplies PRAGMA foreign_keys, commits/rolls back, and closes."""
    fake_session = _FakeTursoSession()
    raw_conn = TursoConnection(fake_session)
    raw_conn.row_factory = db.turso_row_factory

    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://mock.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "secret-tok-123")
    monkeypatch.setattr(turso_serverless, "connect", lambda url, auth_token=None: raw_conn)

    # 1. Normal transaction commits and closes remote session
    with db.open_connection() as conn:
        assert conn.backend == "turso"
        assert conn.row_factory is db.turso_row_factory
        conn.execute("INSERT INTO users (full_name) VALUES (?)", ("Alice",))
        assert conn.in_transaction

    assert conn.closed
    assert fake_session.closed
    executed_sqls = [item[0] for item in fake_session.executed]
    assert executed_sqls[0] == "PRAGMA foreign_keys = ON;"
    assert "BEGIN DEFERRED" in executed_sqls
    assert "COMMIT" in executed_sqls

    # 2. Stream loss (_baton reset to None) triggers PRAGMA reapplication before next query
    fake_session2 = _FakeTursoSession()
    raw_conn2 = TursoConnection(fake_session2)
    conn2 = db.ManagedConnection(raw_conn2, backend="turso", secret="secret-tok-123")
    conn2._apply_pragmas()
    assert fake_session2._baton == "baton-1"

    # Simulate remote stream reset
    fake_session2._baton = None
    conn2.execute("SELECT 1")
    pragma_count = sum(1 for sql, _, _ in fake_session2.executed if sql == "PRAGMA foreign_keys = ON;")
    assert pragma_count == 2
    conn2.close()

    # 3. Exception inside context rolls back and closes even if rollback fails
    fake_session3 = _FakeTursoSession()
    raw_conn3 = TursoConnection(fake_session3)
    conn3 = db.ManagedConnection(raw_conn3, backend="turso", secret="secret-tok-123")
    conn3._apply_pragmas()
    with pytest.raises(ValueError, match="app error"):
        with conn3:
            conn3.execute("INSERT INTO users (full_name) VALUES (?)", ("Bob",))
            raise ValueError("app error")

    assert conn3.closed
    assert fake_session3.closed
    assert "ROLLBACK" in [sql for sql, _, _ in fake_session3.executed]


def test_remote_adapter_error_redaction_and_pipelined_executemany():
    """Verify secret redaction on driver exceptions and chunked /v3/pipeline batching."""
    secret = "tok-very-secret-999"
    # 1. Error redaction when a driver exception includes the token
    failing_session = _FakeTursoSession(
        fail_on_execute=turso_serverless.OperationalError(f"auth error with {secret}")
    )
    failing_conn = db.ManagedConnection(
        TursoConnection(failing_session), backend="turso", secret=secret
    )
    failing_conn._apply_pragmas()

    with pytest.raises(turso_serverless.OperationalError) as exc_info:
        failing_conn.execute("SELECT 1")
    assert secret not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)
    failing_conn.close()

    # 2. Pipelined executemany chunks 250 statements into 3 pipeline calls (100 + 100 + 50)
    batch_session = _FakeTursoSession()
    batch_conn = db.ManagedConnection(
        TursoConnection(batch_session), backend="turso", secret=secret
    )
    batch_conn._apply_pragmas()

    params = [
        {"run_id": "run_1", "user_id": 1, "row_number": i}
        for i in range(250)
    ]
    cur = batch_conn.executemany(
        "INSERT INTO pipeline_run_errors (run_id, user_id, row_number) VALUES (:run_id, :user_id, :row_number)",
        params,
    )
    assert cur.rowcount == 250
    assert len(batch_session.pipeline_calls) == 3
    assert [len(call[0]["batch"]["steps"]) for call in batch_session.pipeline_calls] == [100, 100, 50]
    # Verify named parameters were encoded cleanly for Hrana
    first_step = batch_session.pipeline_calls[0][0]["batch"]["steps"][0]
    assert first_step["stmt"]["named_args"][0]["name"] == ":run_id"
    # Verify step chaining condition stops on failure
    second_step = batch_session.pipeline_calls[0][0]["batch"]["steps"][1]
    assert second_step["condition"] == {"type": "ok", "step": 0}
    batch_conn.close()

    # 3. Constraint error inside batch maps to IntegrityError
    err_session = _FakeTursoSession()
    err_session.batch_error_at = 1
    err_conn = db.ManagedConnection(
        TursoConnection(err_session), backend="turso", secret=secret
    )
    err_conn._apply_pragmas()
    with pytest.raises(turso_serverless.IntegrityError, match="UNIQUE constraint"):
        err_conn.executemany(
            "INSERT INTO fitness_records (user_id, record_date) VALUES (?, ?)",
            [(1, "2026-10-01"), (1, "2026-10-01")],
        )
    err_conn.close()

    # 4. Non-DML rejected by Turso executemany
    non_dml_conn = db.ManagedConnection(TursoConnection(_FakeTursoSession()), backend="turso")
    non_dml_conn._apply_pragmas()
    with pytest.raises(turso_serverless.ProgrammingError):
        non_dml_conn.executemany("SELECT ?", [(1,)])
    non_dml_conn.close()


def _append_autocommit_probe(lines: list[str], in_transaction: bool) -> bytes:
    """Append trailing Hrana /v3/cursor autocommit probe entry when not in transaction."""
    if not in_transaction:
        lines.extend([
            json.dumps({"type": "step_begin", "step": 1, "cols": []}),
            json.dumps({"type": "step_end", "step": 1, "affected_row_count": 0}),
        ])
    return ("\n".join(lines) + "\n").encode("utf-8")


def _cursor_ndjson_ok(
    *,
    baton: str | None,
    in_transaction: bool = False,
) -> bytes:
    """Build valid Hrana /v3/cursor NDJSON response for loopback tests."""
    lines = [
        json.dumps({"baton": baton, "base_url": None}),
        json.dumps({"type": "step_begin", "step": 0, "cols": []}),
        json.dumps({"type": "step_end", "step": 0, "affected_row_count": 0, "last_insert_rowid": None}),
    ]
    return _append_autocommit_probe(lines, in_transaction)


def _cursor_ndjson_scalar(
    *,
    baton: str | None,
    col_name: str,
    value: int,
    in_transaction: bool = False,
) -> bytes:
    """Build valid single-row scalar integer Hrana /v3/cursor NDJSON response."""
    lines = [
        json.dumps({"baton": baton, "base_url": None}),
        json.dumps({"type": "step_begin", "step": 0, "cols": [{"name": col_name}]}),
        json.dumps({"type": "row", "row": [{"type": "integer", "value": str(value)}]}),
        json.dumps({"type": "step_end", "step": 0, "affected_row_count": 0, "last_insert_rowid": None}),
    ]
    return _append_autocommit_probe(lines, in_transaction)


def _cursor_ndjson_fk_error(
    *,
    baton: str | None,
    in_transaction: bool = True,
) -> bytes:
    """Build Hrana /v3/cursor step_error payload for a foreign-key constraint failure."""
    lines = [
        json.dumps({"baton": baton, "base_url": None}),
        json.dumps({
            "type": "step_error",
            "step": 0,
            "error": {
                "message": "FOREIGN KEY constraint failed",
                "code": "SQLITE_CONSTRAINT_FOREIGNKEY",
            },
        }),
    ]
    return _append_autocommit_probe(lines, in_transaction)


def test_turso_http_timeout_configuration_validation(monkeypatch):
    """Verify default 15s timeout, positive finite overrides, and invalid-value rejection."""
    assert db.DEFAULT_TURSO_HTTP_TIMEOUT_SECONDS == 15.0

    monkeypatch.delenv("TURSO_HTTP_TIMEOUT_SECONDS", raising=False)
    monkeypatch.delenv("TURSO_DATABASE_URL", raising=False)
    monkeypatch.delenv("TURSO_AUTH_TOKEN", raising=False)
    assert db.resolve_turso_http_timeout() == 15.0
    assert db.resolve_database_config().http_timeout_seconds == 15.0

    monkeypatch.setenv("TURSO_HTTP_TIMEOUT_SECONDS", "   ")
    assert db.resolve_turso_http_timeout() == 15.0

    for raw_valid, expected in (("7.5", 7.5), (" 12 ", 12.0), ("0.25", 0.25)):
        monkeypatch.setenv("TURSO_HTTP_TIMEOUT_SECONDS", raw_valid)
        assert db.resolve_turso_http_timeout() == expected

    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://fitflow-timeout.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "dummy-timeout-token")
    monkeypatch.setenv("TURSO_HTTP_TIMEOUT_SECONDS", "9.5")
    cfg = db.resolve_database_config()
    assert cfg.http_timeout_seconds == 9.5

    for invalid_val in ("0", "-0.0", "-5", "nan", "NaN", "inf", "-inf", "Infinity", "not-a-number"):
        monkeypatch.setenv("TURSO_HTTP_TIMEOUT_SECONDS", invalid_val)
        with pytest.raises(db.DatabaseConfigError, match="TURSO_HTTP_TIMEOUT_SECONDS"):
            db.resolve_turso_http_timeout()
        with pytest.raises(db.DatabaseConfigError, match="TURSO_HTTP_TIMEOUT_SECONDS"):
            db.resolve_database_config()


def test_turso_urlopen_receives_configured_timeout_without_global_socket_mutation(monkeypatch):
    """Verify urlopen receives the resolved per-session timeout and redacts secrets on URLError."""
    seen_timeouts: list[float | None] = []
    secret_tok = "tok-urlerr-secret-999"
    before_global_timeout = socket.getdefaulttimeout()

    class _FakeHttpResponse:
        def __init__(self, body: bytes):
            self._body = body

        def read(self) -> bytes:
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    def _mock_urlopen(req, timeout=None):
        seen_timeouts.append(timeout)
        body = json.loads(req.data.decode("utf-8"))
        if req.full_url.endswith("/v3/pipeline"):
            reqs = body.get("requests") or []
            if reqs and reqs[0].get("type") == "close":
                return _FakeHttpResponse(json.dumps({"baton": None, "results": [{"type": "ok"}]}).encode("utf-8"))
            return _FakeHttpResponse(json.dumps({"baton": "b1", "results": [{"type": "ok"}]}).encode("utf-8"))
        return _FakeHttpResponse(_cursor_ndjson_ok(baton="b1", in_transaction=False))

    monkeypatch.setattr(urllib.request, "urlopen", _mock_urlopen)
    monkeypatch.setenv("TURSO_DATABASE_URL", "https://mock-timeout.example.invalid")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", secret_tok)
    monkeypatch.delenv("TURSO_HTTP_TIMEOUT_SECONDS", raising=False)

    with db.open_connection() as conn:
        assert isinstance(conn.raw_connection._session, db._BoundedTimeoutTursoSession)
        conn.execute("SELECT 1")
    assert seen_timeouts == [15.0, 15.0, 15.0]
    assert socket.getdefaulttimeout() == before_global_timeout

    seen_timeouts.clear()
    monkeypatch.setenv("TURSO_HTTP_TIMEOUT_SECONDS", "6.25")
    with db.open_connection() as conn2:
        conn2.execute("SELECT 1")
    assert seen_timeouts == [6.25, 6.25, 6.25]

    # Verify URLError/timeout containing auth token is scrubbed and resets stream state
    def _timeout_urlopen(req, timeout=None):
        raise urllib.error.URLError(TimeoutError(f"timed out using {secret_tok}"))

    monkeypatch.setattr(urllib.request, "urlopen", _timeout_urlopen)
    with pytest.raises(turso_serverless.OperationalError) as exc_info:
        db.open_connection()
    assert secret_tok not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)


def test_turso_loopback_stall_timeout_resets_stream_without_retry_or_close_hang(monkeypatch):
    """
    A stalling local loopback HTTP server triggers a bounded timeout cleanly, resets
    _baton and PRAGMA state, skips close/rollback HTTP retries on exit, and fails
    DatabaseAuthRateLimiter closed with HTTP 503.
    """
    secret_tok = "tok-loopback-secret-42"
    request_paths: list[str] = []
    release_stall = threading.Event()
    stall_reached = threading.Event()
    req_lock = threading.Lock()

    class _StallingTursoHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return None

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            if length > 0:
                self.rfile.read(length)
            with req_lock:
                request_paths.append(self.path)
                req_num = len(request_paths)

            if req_num == 1:
                # Response 1: PRAGMA foreign_keys = ON;
                payload = _cursor_ndjson_ok(baton="loop-baton-1", in_transaction=False)
            elif req_num == 2:
                # Response 2: BEGIN DEFERRED -> enter open transaction (autocommit=False)
                payload = _cursor_ndjson_ok(baton="loop-baton-1", in_transaction=True)
            else:
                # Request 3 (DML/query inside tx) stalls deliberately until released on teardown
                stall_reached.set()
                release_stall.wait(timeout=3.0)
                return

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _StallingTursoHandler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        monkeypatch.setenv("TURSO_DATABASE_URL", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("TURSO_AUTH_TOKEN", secret_tok)
        monkeypatch.setenv("TURSO_HTTP_TIMEOUT_SECONDS", "0.15")

        captured_conn: db.ManagedConnection | None = None
        with pytest.raises(turso_serverless.OperationalError):
            with db.open_connection() as conn:
                captured_conn = conn
                assert conn.backend == "turso"
                assert conn._pragmas_applied is True
                assert conn.raw_connection._session._baton == "loop-baton-1"

                # Open explicit transaction before the stalling statement
                conn.execute("BEGIN DEFERRED")
                assert conn.in_transaction is True

                # Request 3 stalls past 0.15s and must raise OperationalError promptly
                conn.execute("INSERT INTO users (full_name) VALUES (?)", ("Timeout Victim",))

        assert stall_reached.is_set()
        assert captured_conn is not None
        assert captured_conn.closed is True
        assert captured_conn.in_transaction is False
        assert captured_conn._pragmas_applied is False
        assert captured_conn.raw_connection._session._baton is None
        # Exactly 3 requests: PRAGMA, BEGIN, and 1 timed-out INSERT (zero retries, zero exit close/rollback calls)
        assert request_paths == ["/v3/cursor", "/v3/cursor", "/v3/cursor"]

        # Connect-time PRAGMA timeout also cleans up without leaking secrets or retrying.
        # Reset paths to 2 prefilled entries so the next /v3/cursor POST immediately hits req_num >= 3 (stall).
        request_paths.clear()
        release_stall.clear()
        stall_reached.clear()
        with req_lock:
            request_paths.extend(["prefilled-1", "prefilled-2"])

        from fastapi import HTTPException
        with pytest.raises(HTTPException) as rl_exc:
            main.auth_rate_limiter.check_many([("login:ip:127.0.0.1", 60, 300)])
        assert rl_exc.value.status_code == 503
        assert secret_tok not in str(rl_exc.value.detail)
        assert request_paths == ["prefilled-1", "prefilled-2", "/v3/cursor"]
    finally:
        release_stall.set()
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=2.0)


def test_turso_pipelined_executemany_timeout_resets_stream_without_retry(monkeypatch):
    """A stalling /v3/pipeline executemany request surfaces OperationalError, resets _baton, and exits cleanly."""
    secret_tok = "tok-pipeline-stall-secret"
    request_paths: list[str] = []
    release_stall = threading.Event()
    stall_reached = threading.Event()
    req_lock = threading.Lock()

    class _PipelineStallHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return None

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            if length > 0:
                self.rfile.read(length)
            with req_lock:
                request_paths.append(self.path)

            if self.path == "/v3/cursor":
                payload = _cursor_ndjson_ok(baton="pipe-baton-1", in_transaction=False)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            stall_reached.set()
            release_stall.wait(timeout=3.0)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _PipelineStallHandler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        monkeypatch.setenv("TURSO_DATABASE_URL", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("TURSO_AUTH_TOKEN", secret_tok)
        monkeypatch.setenv("TURSO_HTTP_TIMEOUT_SECONDS", "0.15")

        captured_conn: db.ManagedConnection | None = None
        with pytest.raises(turso_serverless.OperationalError) as exc_info:
            with db.open_connection() as conn:
                captured_conn = conn
                conn.executemany(
                    "INSERT INTO fitness_records (user_id, record_date) VALUES (?, ?)",
                    [(1, "2026-12-01"), (1, "2026-12-02")],
                )

        assert stall_reached.is_set()
        assert secret_tok not in str(exc_info.value)
        assert captured_conn is not None
        assert captured_conn.closed is True
        assert captured_conn._pragmas_applied is False
        assert captured_conn.raw_connection._session._baton is None
        # PRAGMA (/v3/cursor), implicit BEGIN (/v3/cursor), stalled batch (/v3/pipeline); no retries or exit close call
        assert request_paths == ["/v3/cursor", "/v3/cursor", "/v3/pipeline"]
    finally:
        release_stall.set()
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=2.0)


def test_remote_adapter_clean_commit_and_reset_preserves_transaction_invariants():
    """Verify commit/rollback, _baton, _autocommit, in_transaction, and PRAGMA reapplication invariants."""
    fake_session = _FakeTursoSession()
    raw_conn = TursoConnection(fake_session)
    conn = db.ManagedConnection(raw_conn, backend="turso", secret="secret-tok-state")
    conn._apply_pragmas()

    assert fake_session._baton == "baton-1"
    assert fake_session.autocommit is True
    assert conn.in_transaction is False

    # DML initiates an implicit transaction
    conn.execute("INSERT INTO parent (id) VALUES (?)", (1,))
    assert conn.in_transaction is True
    assert fake_session.autocommit is False

    # Commit cleanly ends transaction before stream reset
    conn.commit()
    assert conn.in_transaction is False
    assert fake_session.autocommit is True

    # Reset stream and confirm consistent client state
    fake_session.close()
    assert fake_session._baton is None
    assert fake_session.autocommit is True
    assert conn.in_transaction is False
    assert conn.closed is False

    # Non-PRAGMA SQL re-applies PRAGMA foreign_keys = ON before running query
    conn.execute("SELECT 1")
    pragma_count = sum(1 for sql, _, _ in fake_session.executed if sql == "PRAGMA foreign_keys = ON;")
    assert pragma_count == 2
    assert conn._pragmas_applied is True
    assert conn.in_transaction is False

    # Explicit rollback also restores autocommit / clears in_transaction
    conn.execute("INSERT INTO child (id) VALUES (?)", (2,))
    assert conn.in_transaction is True
    assert fake_session.autocommit is False
    conn.rollback()
    assert conn.in_transaction is False
    assert fake_session.autocommit is True

    conn.close()
    assert conn.closed is True


def test_turso_loopback_clean_stream_renewal_and_lock_contention_regression(monkeypatch):
    """
    Verify offline against a stateful lock-tracking loopback Hrana server:
    1. Ending a write transaction cleanly (commit) + Session.close() renews the stream cleanly,
       re-applies PRAGMA foreign_keys = ON on the new stream, and enforces FK constraints.
    2. Leaving a write lock uncommitted across streams triggers the bounded timeout (no retry/hang)
       and preserves clean adapter cleanup.
    """
    secret_tok = "tok-stream-renewal-secret"
    state_lock = threading.Lock()
    baton_seq = 0
    open_batons: set[str] = set()
    baton_tx: dict[str, bool] = {}
    baton_fk: dict[str, int] = {}
    write_lock_owner: str | None = None
    closed_batons: list[str] = []
    events: list[tuple[str, str | None, str]] = []
    stall_reached = threading.Event()
    release_stall = threading.Event()

    class _StatefulLockHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return None

        def do_POST(self):  # noqa: N802
            nonlocal baton_seq, write_lock_owner
            length = int(self.headers.get("Content-Length") or "0")
            raw_body = json.loads(self.rfile.read(length).decode("utf-8"))
            incoming_baton = raw_body.get("baton")

            if self.path == "/v3/pipeline":
                reqs = raw_body.get("requests") or []
                req_types = ",".join(r.get("type", "?") for r in reqs)
                with state_lock:
                    events.append(("/v3/pipeline", incoming_baton, req_types))
                    results = []
                    for r in reqs:
                        rtype = r.get("type")
                        if rtype == "close" and incoming_baton in open_batons:
                            open_batons.remove(incoming_baton)
                            baton_tx.pop(incoming_baton, None)
                            baton_fk.pop(incoming_baton, None)
                            if write_lock_owner == incoming_baton:
                                write_lock_owner = None
                            closed_batons.append(incoming_baton)
                            results.append({"type": "ok", "response": {"type": "close"}})
                        elif rtype == "get_autocommit":
                            in_tx = baton_tx.get(incoming_baton, False)
                            results.append({
                                "type": "ok",
                                "response": {"type": "get_autocommit", "is_autocommit": not in_tx},
                            })
                        else:
                            results.append({"type": "ok", "response": {"type": rtype or "ok"}})
                    resp_baton = None if any(r.get("type") == "close" for r in reqs) else incoming_baton
                payload = json.dumps({"baton": resp_baton, "results": results}).encode("utf-8")
                self._write_json(payload)
                return

            stmt = raw_body["batch"]["steps"][0]["stmt"]
            upper = stmt["sql"].strip().upper()
            should_stall = False

            with state_lock:
                if incoming_baton is None:
                    baton_seq += 1
                    baton = f"stream-{baton_seq}"
                    open_batons.add(baton)
                    baton_tx[baton] = False
                    baton_fk[baton] = 0
                else:
                    baton = incoming_baton

                events.append(("/v3/cursor", incoming_baton, upper))

                if upper.startswith("PRAGMA FOREIGN_KEYS = ON"):
                    baton_fk[baton] = 1
                    payload = _cursor_ndjson_ok(baton=baton, in_transaction=baton_tx[baton])
                elif upper.startswith("PRAGMA FOREIGN_KEYS"):
                    payload = _cursor_ndjson_scalar(
                        baton=baton,
                        col_name="foreign_keys",
                        value=baton_fk[baton],
                        in_transaction=baton_tx[baton],
                    )
                elif upper.startswith("BEGIN"):
                    baton_tx[baton] = True
                    payload = _cursor_ndjson_ok(baton=baton, in_transaction=True)
                elif upper in ("COMMIT", "ROLLBACK"):
                    baton_tx[baton] = False
                    if write_lock_owner == baton:
                        write_lock_owner = None
                    payload = _cursor_ndjson_ok(baton=baton, in_transaction=False)
                elif upper.startswith(("INSERT", "CREATE")):
                    if write_lock_owner is not None and write_lock_owner != baton:
                        should_stall = True
                    else:
                        if baton_tx[baton]:
                            write_lock_owner = baton
                        if baton_fk[baton] == 1 and ("9999" in upper or "8888" in upper):
                            payload = _cursor_ndjson_fk_error(baton=baton, in_transaction=baton_tx[baton])
                        else:
                            payload = _cursor_ndjson_ok(baton=baton, in_transaction=baton_tx[baton])
                else:
                    payload = _cursor_ndjson_scalar(
                        baton=baton,
                        col_name="id",
                        value=1,
                        in_transaction=baton_tx[baton],
                    )

            if should_stall:
                stall_reached.set()
                release_stall.wait(timeout=3.0)
                return

            self._write_json(payload)

        def _write_json(self, payload: bytes) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _StatefulLockHandler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        monkeypatch.setenv("TURSO_DATABASE_URL", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("TURSO_AUTH_TOKEN", secret_tok)
        monkeypatch.setenv("TURSO_HTTP_TIMEOUT_SECONDS", "0.15")

        # 1. Clean commit + Session.close() stream renewal preserves FK enforcement without lock stall
        with db.open_connection() as conn:
            raw_session = conn.raw_connection._session
            assert isinstance(raw_session, db._BoundedTimeoutTursoSession)
            assert raw_session._baton == "stream-1"
            assert conn.in_transaction is False
            assert raw_session.autocommit is True
            assert conn.execute("PRAGMA foreign_keys;").fetchone()[0] == 1

            conn.execute("INSERT INTO fk_parent (id) VALUES (1)")
            assert conn.in_transaction is True
            assert raw_session.autocommit is False
            assert write_lock_owner == "stream-1"

            with pytest.raises(turso_serverless.IntegrityError):
                conn.execute("INSERT INTO fk_child (id, parent_id) VALUES (10, 9999)")
            assert conn.in_transaction is True

            conn.commit()
            assert conn.in_transaction is False
            assert raw_session.autocommit is True
            assert write_lock_owner is None

            raw_session.close()
            assert closed_batons == ["stream-1"]
            assert raw_session._baton is None
            assert raw_session.autocommit is True
            assert conn.in_transaction is False
            assert conn.closed is False

            assert conn.execute("SELECT id FROM fk_parent WHERE id = 1").fetchone()[0] == 1
            assert raw_session._baton == "stream-2"
            assert conn._pragmas_applied is True
            assert conn.execute("PRAGMA foreign_keys;").fetchone()[0] == 1

            with pytest.raises(turso_serverless.IntegrityError):
                conn.execute("INSERT INTO fk_child (id, parent_id) VALUES (11, 8888)")
            conn.rollback()
            assert conn.in_transaction is False

        assert conn.closed is True
        assert closed_batons == ["stream-1", "stream-2"]
        assert write_lock_owner is None
        assert not stall_reached.is_set()

        # 2. Uncommitted write lock on stream-3 stalls a second stream onto the bounded timeout cleanly
        events.clear()
        closed_batons.clear()

        with db.open_connection() as conn_a:
            sess_a = conn_a.raw_connection._session
            conn_a.execute("INSERT INTO fk_parent (id) VALUES (2)")
            assert conn_a.in_transaction is True
            assert sess_a.autocommit is False
            assert write_lock_owner == "stream-3"

            before_b_idx = len(events)
            captured_conn_b: db.ManagedConnection | None = None
            with pytest.raises(turso_serverless.OperationalError) as err_info:
                with db.open_connection() as conn_b:
                    captured_conn_b = conn_b
                    assert conn_b.raw_connection._session._baton == "stream-4"
                    assert conn_b._pragmas_applied is True
                    conn_b.execute("INSERT INTO fk_child (id, parent_id) VALUES (12, 1)")

            assert stall_reached.is_set()
            assert secret_tok not in str(err_info.value)
            assert captured_conn_b is not None
            assert captured_conn_b.closed is True
            assert captured_conn_b.in_transaction is False
            assert captured_conn_b._pragmas_applied is False
            assert captured_conn_b.raw_connection._session._baton is None
            assert events[before_b_idx:] == [
                ("/v3/cursor", None, "PRAGMA FOREIGN_KEYS = ON;"),
                ("/v3/cursor", "stream-4", "BEGIN DEFERRED"),
                ("/v3/cursor", "stream-4", "INSERT INTO FK_CHILD (ID, PARENT_ID) VALUES (12, 1)"),
            ]

        assert conn_a.closed is True
        assert write_lock_owner is None
        assert "stream-3" in closed_batons
    finally:
        release_stall.set()
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
# 5. Performance / Async Threadpool & Per-Request Date Checks
# ---------------------------------------------------------------------------

def test_large_csv_import_and_dynamic_get_fitness_date(isolated_sqlite_env):
    """Verify batched CSV import (250 rows) and dynamic default date in GET /fitness."""
    main.init_and_migrate_database()

    with TestClient(main.app) as client:
        reg = client.post(
            "/auth/register",
            json={
                "full_name": "Batch CSV User",
                "email": "batch@fitflow.io",
                "password": "Password123!",
                "confirm_password": "Password123!",
            },
        )
        assert reg.status_code == 201

        # Build 220 valid rows across 2025 + 15 invalid rows to exercise multi-chunk batching
        from datetime import date, timedelta

        start_d = date(2025, 1, 1)
        lines = ["date,steps,calories,protein,water"]
        for i in range(220):
            d = (start_d + timedelta(days=i)).isoformat()
            lines.append(f"{d},{5000 + i},2100,95.5,2500")
        for j in range(15):
            lines.append(f"bad-date-{j},-10,2000,80,2000")

        import json as _json
        imp = client.post(
            "/pipeline/import",
            files={"file": ("bulk.csv", ("\n".join(lines)).encode("utf-8"), "text/csv")},
            data={
                "filename": "bulk.csv",
                "column_mapping": _json.dumps({
                    "date": "record_date",
                    "steps": "steps",
                    "calories": "calories",
                    "protein": "protein",
                    "water": "water",
                }),
                "duplicate_policy": "skip",
            },
        )
        assert imp.status_code == 200
        data = imp.json()
        assert data["successful_rows"] == 220
        assert data["rejected_rows"] == 15
        assert data["status"] == "completed_with_errors"

        # Verify GET /fitness default date works dynamically
        f_res = client.get("/fitness")
        assert f_res.status_code == 200
        assert f_res.json()["record_date"] == date.today().isoformat()


# ---------------------------------------------------------------------------
# 6. Optional Live Remote Turso Integration Tests
# ---------------------------------------------------------------------------

def test_live_turso_guard_requires_explicit_staging_opt_in(monkeypatch):
    """Live Turso tests stay disabled unless URL, token, FITFLOW_STAGING_VALIDATION='1', and expected host are set."""
    monkeypatch.delenv("TURSO_DATABASE_URL", raising=False)
    monkeypatch.delenv("TURSO_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("FITFLOW_STAGING_VALIDATION", raising=False)
    monkeypatch.delenv(STAGING_EXPECTED_HOST_ENV, raising=False)
    assert _has_live_turso_creds() is False

    # Credentials alone without explicit staging opt-in remain disabled
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://fitflow-guard.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "dummy-guard-token")
    monkeypatch.setenv(STAGING_EXPECTED_HOST_ENV, "fitflow-guard.turso.io")
    assert _has_live_turso_creds() is False

    # Non-'1' opt-in values do not unlock live execution
    for non_exact in ("true", "yes", "1 ", "0"):
        monkeypatch.setenv("FITFLOW_STAGING_VALIDATION", non_exact)
        assert _has_live_turso_creds() is False

    # Missing expected host stays disabled even when URL, token, and FITFLOW_STAGING_VALIDATION == '1'
    monkeypatch.setenv("FITFLOW_STAGING_VALIDATION", "1")
    monkeypatch.delenv(STAGING_EXPECTED_HOST_ENV, raising=False)
    assert _has_live_turso_creds() is False
    monkeypatch.setenv(STAGING_EXPECTED_HOST_ENV, "   ")
    assert _has_live_turso_creds() is False

    # All four variables present unlocks the pytest skip gate
    monkeypatch.setenv(STAGING_EXPECTED_HOST_ENV, "fitflow-guard.turso.io")
    assert _has_live_turso_creds() is True

    monkeypatch.setenv("TURSO_AUTH_TOKEN", "   ")
    assert _has_live_turso_creds() is False

    monkeypatch.setenv("TURSO_AUTH_TOKEN", "dummy-guard-token")
    monkeypatch.setenv("TURSO_DATABASE_URL", "")
    assert _has_live_turso_creds() is False


def test_live_turso_guard_blocks_unverified_host_before_connect(monkeypatch):
    """test_live_turso_remote_integration must fail closed before connecting if expected host is missing or mismatched."""
    open_calls = 0

    def _forbid_open(*args, **kwargs):
        nonlocal open_calls
        open_calls += 1
        raise AssertionError("db.open_connection must not be called when staging host fails verification")

    monkeypatch.setattr(db, "open_connection", _forbid_open)
    monkeypatch.setattr(turso_serverless, "connect", _forbid_open)
    monkeypatch.setenv("FITFLOW_STAGING_VALIDATION", "1")
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://fitflow-prod-wrong.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "dummy-token")

    monkeypatch.delenv(STAGING_EXPECTED_HOST_ENV, raising=False)
    with pytest.raises(StagingTargetError, match="Missing FITFLOW_STAGING_EXPECTED_HOST"):
        test_live_turso_remote_integration()
    assert open_calls == 0

    monkeypatch.setenv(STAGING_EXPECTED_HOST_ENV, "fitflow-validation-org.turso.io")
    with pytest.raises(StagingTargetError, match="Staging target mismatch"):
        test_live_turso_remote_integration()
    assert open_calls == 0


@pytest.mark.live_staging
@pytest.mark.skipif(
    not _has_live_turso_creds(),
    reason=(
        "Requires FITFLOW_STAGING_VALIDATION=1, TURSO_DATABASE_URL, TURSO_AUTH_TOKEN, "
        "and FITFLOW_STAGING_EXPECTED_HOST"
    ),
)
def test_live_turso_remote_integration():
    """
    Runs against a real Turso database only when TURSO_DATABASE_URL,
    TURSO_AUTH_TOKEN, FITFLOW_STAGING_VALIDATION='1', and matching
    FITFLOW_STAGING_EXPECTED_HOST are explicitly provided.
    Uses an isolated scratch table and cleans up after itself.
    """
    cfg, _verified_host = verify_staging_target()
    assert cfg.backend == "turso"

    table = f"fitflow_validation_probe_{uuid.uuid4().hex[:8]}"
    primary_exc: BaseException | None = None
    try:
        with open_verified_staging_connection() as conn:
            assert conn.backend == "turso"
            fk = conn.execute("PRAGMA foreign_keys;").fetchone()
            assert fk[0] == 1

            conn.execute(
                f"CREATE TABLE {table} (id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL)"
            )
            cur = conn.execute(f"INSERT INTO {table} (label) VALUES (?)", ("hello-turso",))
            assert cur.lastrowid == 1

            row = conn.execute(f"SELECT id, label FROM {table} WHERE id = ?", (1,)).fetchone()
            assert row["label"] == "hello-turso"
            assert dict(row) == {"id": 1, "label": "hello-turso"}

        assert conn.closed

        # Verify rollback inside context manager
        with pytest.raises(RuntimeError, match="force rollback"):
            with open_verified_staging_connection() as conn2:
                assert conn2.backend == "turso"
                conn2.execute(f"INSERT INTO {table} (label) VALUES (?)", ("should-rollback",))
                raise RuntimeError("force rollback")
        assert conn2.closed

        with open_verified_staging_connection() as conn3:
            assert conn3.backend == "turso"
            rows = conn3.execute(f"SELECT label FROM {table}").fetchall()
            assert [r["label"] for r in rows] == ["hello-turso"]
    except BaseException as exc:
        primary_exc = exc
        raise
    finally:
        try:
            with open_verified_staging_connection() as cleanup:
                assert cleanup.backend == "turso"
                cleanup.execute(f"DROP TABLE IF EXISTS {table}")
        except Exception:
            if primary_exc is None:
                raise
