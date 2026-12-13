"""
FitFlow Phase 4B-2 Tests: Durable Vercel Automated ETL Scheduler

Covers:
- CRON_SECRET constant-time Bearer auth & strict reject-before-work ordering
- Official Vercel Schedules CloudEvents header parsing & strict rejection of malformed metadata
- Idempotent trigger delivery (duplicate ce-id, concurrent ce-id, expired delivery lease recovery)
- Durable per-user occurrence claiming (`UNIQUE(user_id, scheduled_occurrence)`), active lease
  skip, expired lease recovery, CAS loss rollback, retryable failures vs terminal exhaustion,
  and future recurring occurrences continuing after terminal failure
- Bounded batch size & time budget stopping cleanly with remaining due counts
- Preservation of all user schedule intervals (15m, 30m, 1h, 6h, 24h), UTC timestamps,
  and independent manual `POST /pipeline/execute`
- Legacy local `_run_scheduler_tick()` durability & Vercel cold-start background loop disablement
- Scheduler status/config API (`execution_mode`, `job_state`, `last_error`) and frontend UI checks
- Idempotent `migrate.py` schema upgrade preserving existing data
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Dict, List

import pytest
from starlette.testclient import TestClient

import db
import main
import migrate

REPO_ROOT = Path(__file__).resolve().parent
STATIC_DIR = REPO_ROOT / "static"
CRON_SECRET_VAL = "phase4b2-cron-secret-0123456789abcdef"


@pytest.fixture()
def isolated_sched_env(tmp_path, monkeypatch):
    """Configure an isolated temporary SQLite database and clean runtime env per test."""
    for key in (
        "ENVIRONMENT",
        "RENDER",
        "VERCEL",
        "VERCEL_ENV",
        "SECRET_KEY",
        "CRON_SECRET",
        "TURSO_DATABASE_URL",
        "TURSO_AUTH_TOKEN",
        "COOKIE_SECURE",
        "TRUST_PROXY_HEADERS",
        "ALLOWED_ORIGINS",
        "DEBUG",
        "SCHEDULER_BATCH_SIZE",
        "SCHEDULER_TIME_BUDGET_SECONDS",
        "SCHEDULER_LEASE_SECONDS",
        "SCHEDULER_MAX_ATTEMPTS",
        "RATE_LIMIT_LOGIN_MAX_ATTEMPTS",
        "RATE_LIMIT_REGISTER_MAX_ATTEMPTS",
    ):
        monkeypatch.delenv(key, raising=False)

    test_db = tmp_path / "phase4b_scheduler.db"
    monkeypatch.setattr(main, "DB_NAME", str(test_db))
    monkeypatch.setenv("CRON_SECRET", CRON_SECRET_VAL)
    main.init_and_migrate_database()
    main.auth_rate_limiter.configure(max_entries=10000)
    main.auth_rate_limiter.clear()
    yield test_db
    main.auth_rate_limiter.clear()


def _vercel_headers(
    *,
    cron_secret: str = CRON_SECRET_VAL,
    execution_id: str = "exec-001",
    scheduled_at: str | None = None,
    schedule_id: str = "sched-id-fitflow-001",
    schedule_name: str = "fitflow-etl-tick",
    namespace: str = "default",
    source: str | None = None,
    schedule_source: str = "static",
    expression: str = "*/15 * * * *",
    specversion: str = "1.0",
    event_type: str = "com.vercel.schedule.v1beta",
) -> Dict[str, str]:
    sched_at = scheduled_at or datetime.now(timezone.utc).isoformat()
    src = source if source is not None else f"/schedule/{namespace}/{schedule_name}"
    return {
        "Authorization": f"Bearer {cron_secret}",
        "ce-specversion": specversion,
        "ce-type": event_type,
        "ce-source": src,
        "ce-id": execution_id,
        "ce-vssscheduleid": schedule_id,
        "ce-vssschedulename": schedule_name,
        "ce-vssnamespace": namespace,
        "ce-vssscheduledat": sched_at,
        "ce-vssschedulesource": schedule_source,
        "ce-vssexpression": expression,
    }


def _create_user_and_due_schedule(
    email: str,
    interval_minutes: int = 60,
    due_offset_minutes: int = -10,
    enabled: bool = True,
    with_fitness: bool = True,
) -> int:
    """Create a synthetic user, fitness row, and scheduler_config row directly in SQLite."""
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    next_run_iso = (now + timedelta(minutes=due_offset_minutes)).isoformat()
    with main.get_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO users (full_name, email, password_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            ("Scheduler User", email, main.hash_password("Passw0rd!234"), now_iso),
        )
        uid = int(cur.lastrowid)
        if with_fitness:
            conn.execute(
                """
                INSERT INTO fitness_records (user_id, record_date, steps, calories, protein, water)
                VALUES (?, ?, 10500, 2400, 125.0, 2900)
                """,
                (uid, now.date().isoformat()),
            )
        conn.execute(
            """
            INSERT INTO scheduler_config (user_id, enabled, interval_minutes, next_run_at, updated_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (uid, 1 if enabled else 0, interval_minutes, next_run_iso if enabled else None, now_iso),
        )
    return uid


def _register_and_login_client(client: TestClient, email: str) -> Dict[str, Any]:
    reg = client.post(
        "/auth/register",
        json={
            "full_name": "Auth Scheduler User",
            "email": email,
            "password": "Passw0rd!234",
            "confirm_password": "Passw0rd!234",
        },
    )
    assert reg.status_code == 201
    return reg.json()["user"]


# -----------------------------------------------------------------------------
# 1. Authentication & CloudEvents Metadata Validation
# -----------------------------------------------------------------------------

def test_cron_secret_auth_and_no_etl_before_auth(isolated_sched_env, monkeypatch):
    """Unauthenticated/invalid/unconfigured CRON_SECRET returns 401 before any ETL or DB work."""
    uid = _create_user_and_due_schedule("auth_guard@fitflow.io")

    etl_called = False

    def _trap_etl(*_args, **_kwargs):
        nonlocal etl_called
        etl_called = True
        return {}

    monkeypatch.setattr(main, "execute_automated_etl", _trap_etl)

    client = TestClient(main.app)
    try:
        # Missing Authorization header -> 401 even with invalid metadata (auth checked first)
        no_hdr = client.post("/internal/scheduler/tick", headers={"ce-id": "bad"})
        assert no_hdr.status_code == 401
        assert no_hdr.headers.get("WWW-Authenticate") == "Bearer"

        # Wrong Bearer token -> 401 and secret never echoed
        bad_hdr = client.post(
            "/internal/scheduler/tick",
            headers=_vercel_headers(cron_secret="wrong-secret-xyz"),
        )
        assert bad_hdr.status_code == 401
        assert "wrong-secret-xyz" not in bad_hdr.text
        assert CRON_SECRET_VAL not in bad_hdr.text

        # Non-Bearer scheme -> 401
        basic_hdr = client.post(
            "/internal/scheduler/tick",
            headers={**_vercel_headers(), "Authorization": f"Basic {CRON_SECRET_VAL}"},
        )
        assert basic_hdr.status_code == 401

        # Missing CRON_SECRET configuration on server -> 401 fail-closed
        monkeypatch.delenv("CRON_SECRET", raising=False)
        unconfigured = client.post("/internal/scheduler/tick", headers=_vercel_headers())
        assert unconfigured.status_code == 401

        assert etl_called is False
        with main.get_connection() as conn:
            assert conn.execute("SELECT COUNT(*) AS c FROM scheduler_trigger_deliveries").fetchone()["c"] == 0
            assert conn.execute("SELECT COUNT(*) AS c FROM scheduler_job_runs WHERE user_id = ?", (uid,)).fetchone()["c"] == 0
            assert conn.execute("SELECT COUNT(*) AS c FROM pipeline_runs").fetchone()["c"] == 0
    finally:
        client.close()


def test_vercel_cloudevents_metadata_validation_and_parsing(isolated_sched_env):
    """Official Vercel CloudEvents headers are validated strictly and UTC timestamps normalized."""
    uid = _create_user_and_due_schedule("meta_check@fitflow.io")
    client = TestClient(main.app)
    try:
        valid_base = _vercel_headers(
            execution_id="exec-meta-01",
            scheduled_at="2026-12-08T20:00:00+05:30",  # converts to 14:30:00+00:00 UTC
        )

        # Reject missing or malformed CloudEvents headers individually
        bad_cases = [
            {**valid_base, "ce-specversion": "2.0"},
            {**valid_base, "ce-type": "com.example.other"},
            {**valid_base, "ce-vssschedulename": "wrong-name"},
            {**valid_base, "ce-vssnamespace": "custom-ns"},
            {**valid_base, "ce-source": "/schedule/default/other"},
            {**valid_base, "ce-vssschedulesource": "dynamic"},
            {**valid_base, "ce-vssexpression": "*/5 * * * *"},
            {**valid_base, "ce-id": "   "},
            {**valid_base, "ce-vssscheduleid": "bad\nid"},
            {**valid_base, "ce-vssscheduledat": "not-an-iso-timestamp"},
            {**valid_base, "ce-vssscheduledat": "2026-12-08T14:30:00"},  # missing timezone
        ]
        for bad_hdrs in bad_cases:
            res = client.post("/internal/scheduler/tick", headers=bad_hdrs)
            assert res.status_code == 400

        # Reject missing ce-vssscheduledat even if ce-time is supplied
        no_sched_at = {k: v for k, v in valid_base.items() if k != "ce-vssscheduledat"}
        no_sched_at["ce-time"] = "2026-12-08T14:30:00Z"
        assert client.post("/internal/scheduler/tick", headers=no_sched_at).status_code == 400

        # Valid headers run ETL cleanly and convert ce-vssscheduledat to UTC
        ok = client.post("/internal/scheduler/tick", headers=valid_base)
        assert ok.status_code == 200
        body = ok.json()
        assert body["ok"] is True
        assert body["jobs_claimed"] == 1
        assert body["jobs_completed"] == 1
        assert body["execution_id"] == "exec-meta-01"
        assert body["scheduled_at"] == "2026-12-08T14:30:00+00:00"
        assert CRON_SECRET_VAL not in ok.text

        with main.get_connection() as conn:
            deliv = conn.execute(
                "SELECT scheduled_at, status FROM scheduler_trigger_deliveries WHERE execution_id = 'exec-meta-01'"
            ).fetchone()
            assert deliv["scheduled_at"] == "2026-12-08T14:30:00+00:00"
            assert deliv["status"] == "completed"
            job = conn.execute(
                "SELECT status, execution_id FROM scheduler_job_runs WHERE user_id = ?",
                (uid,),
            ).fetchone()
            assert job["status"] == "completed"
            assert job["execution_id"] == "exec-meta-01"
    finally:
        client.close()


# -----------------------------------------------------------------------------
# 2. Trigger Idempotency & Concurrent Claim Safety
# -----------------------------------------------------------------------------

def test_duplicate_ce_id_returns_noop_without_reexecution(isolated_sched_env):
    """Re-delivering a completed `ce-id` returns harmless no-op without duplicating ETL."""
    uid = _create_user_and_due_schedule("dup_exec_id@fitflow.io")
    client = TestClient(main.app)
    try:
        hdrs = _vercel_headers(execution_id="exec-dup-once")
        first = client.post("/internal/scheduler/tick", headers=hdrs)
        assert first.status_code == 200
        assert first.json()["jobs_completed"] == 1

        # Re-backdate next_run_at artificially to confirm duplicate ce-id itself stops execution
        past = (datetime.now(timezone.utc) - timedelta(minutes=20)).isoformat()
        with main.get_connection() as conn:
            conn.execute("UPDATE scheduler_config SET next_run_at = ? WHERE user_id = ?", (past, uid))

        second = client.post("/internal/scheduler/tick", headers=hdrs)
        assert second.status_code == 200
        s_json = second.json()
        assert s_json["ok"] is True
        assert s_json["duplicate"] is True
        assert s_json["already_completed"] is True
        assert s_json["jobs_claimed"] == 0
        assert s_json["jobs_completed"] == 0

        with main.get_connection() as conn:
            assert conn.execute("SELECT COUNT(*) AS c FROM pipeline_runs WHERE user_id = ?", (uid,)).fetchone()["c"] == 1
    finally:
        client.close()


def test_concurrent_same_ce_id_deliveries_do_not_double_execute(isolated_sched_env, monkeypatch):
    """Concurrent requests with identical `ce-id` execute ETL once while duplicates return no-op."""
    uid = _create_user_and_due_schedule("conc_same_ceid@fitflow.io")

    orig_process = main._process_due_scheduler_jobs
    entered = threading.Event()
    release = threading.Event()

    def _blocking_process(**kwargs):
        entered.set()
        release.wait(timeout=10)
        return orig_process(**kwargs)

    monkeypatch.setattr(main, "_process_due_scheduler_jobs", _blocking_process)

    hdrs = _vercel_headers(execution_id="exec-concurrent-same")
    results: List[Dict[str, Any]] = []
    lock = threading.Lock()

    def _worker():
        wc = TestClient(main.app)
        res = wc.post("/internal/scheduler/tick", headers=hdrs)
        wc.close()
        with lock:
            results.append({"status": res.status_code, "json": res.json()})

    t1 = threading.Thread(target=_worker)
    t1.start()
    assert entered.wait(timeout=5)

    # Concurrent duplicates arrive while t1 holds active delivery lease
    dups = [threading.Thread(target=_worker) for _ in range(3)]
    for t in dups:
        t.start()
    for t in dups:
        t.join(timeout=10)

    release.set()
    t1.join(timeout=10)

    assert len(results) == 4
    assert all(r["status"] == 200 for r in results)
    executors = [r for r in results if not r["json"].get("duplicate")]
    duplicates = [r for r in results if r["json"].get("duplicate")]
    assert len(executors) == 1
    assert executors[0]["json"]["jobs_completed"] == 1
    assert len(duplicates) == 3

    with main.get_connection() as conn:
        assert conn.execute("SELECT COUNT(*) AS c FROM pipeline_runs WHERE user_id = ?", (uid,)).fetchone()["c"] == 1


def test_concurrent_different_ce_ids_race_only_one_claims_user_occurrence(isolated_sched_env, monkeypatch):
    """Concurrent ticks with distinct `ce-id`s cannot double-claim the same `(user_id, occurrence)`."""
    uid = _create_user_and_due_schedule("conc_job_claim@fitflow.io")

    orig_etl = main.execute_automated_etl
    barrier = threading.Barrier(2)

    # Wait right after fetching configs (before claiming) OR serialize claim contention reliably
    orig_claim = main._try_claim_scheduler_job

    def _synced_claim(*args, **kwargs):
        barrier.wait(timeout=10)
        return orig_claim(*args, **kwargs)

    monkeypatch.setattr(main, "_try_claim_scheduler_job", _synced_claim)
    monkeypatch.setattr(main, "execute_automated_etl", orig_etl)

    outcomes: List[Dict[str, Any]] = []
    lock = threading.Lock()

    def _tick_worker(exec_id: str):
        wc = TestClient(main.app)
        res = wc.post("/internal/scheduler/tick", headers=_vercel_headers(execution_id=exec_id))
        wc.close()
        with lock:
            outcomes.append({"status": res.status_code, "json": res.json()})

    t1 = threading.Thread(target=_tick_worker, args=("exec-race-1",))
    t2 = threading.Thread(target=_tick_worker, args=("exec-race-2",))
    t1.start()
    t2.start()
    t1.join(timeout=15)
    t2.join(timeout=15)

    assert len(outcomes) == 2
    assert all(o["status"] == 200 for o in outcomes)
    assert sum(o["json"]["jobs_claimed"] for o in outcomes) == 1
    assert sum(o["json"]["jobs_completed"] for o in outcomes) == 1
    assert sum(o["json"]["jobs_already_claimed"] for o in outcomes) == 1

    with main.get_connection() as conn:
        assert conn.execute("SELECT COUNT(*) AS c FROM pipeline_runs WHERE user_id = ?", (uid,)).fetchone()["c"] == 1
        assert conn.execute("SELECT COUNT(*) AS c FROM data_quality_reports WHERE user_id = ?", (uid,)).fetchone()["c"] == 1
        assert conn.execute("SELECT COUNT(*) AS c FROM scheduler_job_runs WHERE user_id = ?", (uid,)).fetchone()["c"] == 1


def test_duplicate_scheduled_occurrence_never_runs_twice(isolated_sched_env):
    """An occurrence already marked completed in `scheduler_job_runs` is skipped on new `ce-id`."""
    uid = _create_user_and_due_schedule("dup_occ@fitflow.io", due_offset_minutes=-30)
    with main.get_connection() as conn:
        occ = conn.execute(
            "SELECT next_run_at FROM scheduler_config WHERE user_id = ?", (uid,)
        ).fetchone()["next_run_at"]

    client = TestClient(main.app)
    try:
        r1 = client.post("/internal/scheduler/tick", headers=_vercel_headers(execution_id="exec-occ-1"))
        assert r1.status_code == 200 and r1.json()["jobs_completed"] == 1

        # Simulate stale pointer still referencing the already-completed occurrence
        with main.get_connection() as conn:
            conn.execute("UPDATE scheduler_config SET next_run_at = ? WHERE user_id = ?", (occ, uid))

        r2 = client.post("/internal/scheduler/tick", headers=_vercel_headers(execution_id="exec-occ-2"))
        assert r2.status_code == 200
        assert r2.json()["jobs_claimed"] == 0
        assert r2.json()["jobs_skipped"] == 1

        with main.get_connection() as conn:
            assert conn.execute("SELECT COUNT(*) AS c FROM pipeline_runs WHERE user_id = ?", (uid,)).fetchone()["c"] == 1
    finally:
        client.close()


# -----------------------------------------------------------------------------
# 3. Lease Recovery, Failure Retries, Exhaustion & Transaction Rollback
# -----------------------------------------------------------------------------

def test_expired_lease_and_interrupted_delivery_recovery(isolated_sched_env):
    """Expired running leases (and interrupted trigger deliveries) are cleanly recovered."""
    uid = _create_user_and_due_schedule("lease_recover@fitflow.io", due_offset_minutes=-15)
    now = datetime.now(timezone.utc)
    expired_iso = (now - timedelta(seconds=300)).isoformat()

    with main.get_connection() as conn:
        occ = conn.execute(
            "SELECT next_run_at FROM scheduler_config WHERE user_id = ?", (uid,)
        ).fetchone()["next_run_at"]
        occ_norm = main._normalize_utc_iso(occ)

        # Simulate interrupted delivery + abandoned active running job whose lease expired
        conn.execute(
            """
            INSERT INTO scheduler_trigger_deliveries (
                execution_id, scheduled_at, status, claim_token, lease_expires_at, created_at, updated_at
            )
            VALUES ('exec-crashed', ?, 'running', 'dead-deliv-tok', ?, ?, ?)
            """,
            (occ_norm, expired_iso, expired_iso, expired_iso),
        )
        conn.execute(
            """
            INSERT INTO scheduler_job_runs (
                user_id, scheduled_occurrence, execution_id, status, claim_token,
                lease_expires_at, attempts, max_attempts, claimed_at, updated_at
            )
            VALUES (?, ?, 'exec-crashed', 'running', 'dead-job-tok', ?, 1, 3, ?, ?)
            """,
            (uid, occ_norm, expired_iso, expired_iso, expired_iso),
        )

    # First verify a fresh schedule tick recovers immediately
    client = TestClient(main.app)
    try:
        res = client.post("/internal/scheduler/tick", headers=_vercel_headers(execution_id="exec-recovery-new"))
        assert res.status_code == 200
        data = res.json()
        assert data["jobs_claimed"] == 1
        assert data["jobs_recovered"] == 1
        assert data["jobs_completed"] == 1

        with main.get_connection() as conn:
            job = conn.execute(
                "SELECT status, attempts, claim_token, completed_at, pipeline_run_id FROM scheduler_job_runs WHERE user_id = ?",
                (uid,),
            ).fetchone()
            assert job["status"] == "completed"
            assert job["attempts"] == 2
            assert job["claim_token"] is None
            assert job["completed_at"] is not None
            assert job["pipeline_run_id"] == main._deterministic_scheduler_run_id(uid, occ_norm)
            assert conn.execute("SELECT COUNT(*) AS c FROM pipeline_runs WHERE user_id = ?", (uid,)).fetchone()["c"] == 1
    finally:
        client.close()


def test_cas_lease_loss_rolls_back_etl_side_effects(isolated_sched_env, monkeypatch):
    """If claim ownership is lost mid-flight, ETL DB writes roll back instead of double-committing."""
    uid = _create_user_and_due_schedule("cas_rollback@fitflow.io", due_offset_minutes=-10)
    with main.get_connection() as conn:
        occ = main._normalize_utc_iso(
            conn.execute("SELECT next_run_at FROM scheduler_config WHERE user_id = ?", (uid,)).fetchone()["next_run_at"]
        )

    claim_info = main._try_claim_scheduler_job(
        user_id=uid,
        scheduled_occurrence=occ,
        interval_minutes=60,
        execution_id="exec-cas-test",
        now=datetime.now(timezone.utc),
        lease_seconds=120,
        max_attempts=3,
    )
    assert claim_info["outcome"] == "claimed"

    # Simulate another worker stealing claim_token after ETL starts executing
    orig_etl = main.execute_automated_etl

    def _steal_lease_during_etl(*args, **kwargs):
        res = orig_etl(*args, **kwargs)
        # External worker updates claim_token cleanly outside caller TX before completion CAS check
        with sqlite3.connect(str(isolated_sched_env), timeout=15.0) as ext:
            ext.execute(
                "UPDATE scheduler_job_runs SET claim_token = 'stolen-token' WHERE user_id = ? AND scheduled_occurrence = ?",
                (uid, occ),
            )
            ext.commit()
        return res

    monkeypatch.setattr(main, "execute_automated_etl", _steal_lease_during_etl)

    ok = main._execute_claimed_scheduler_job(
        user_id=uid,
        scheduled_occurrence=occ,
        interval_minutes=60,
        claim_info=claim_info,
        now=datetime.now(timezone.utc),
    )
    assert ok is False

    # ETL transaction must have rolled back completely: zero pipeline_runs or data_quality_reports committed
    with main.get_connection() as conn:
        assert conn.execute("SELECT COUNT(*) AS c FROM pipeline_runs WHERE user_id = ?", (uid,)).fetchone()["c"] == 0
        assert conn.execute("SELECT COUNT(*) AS c FROM data_quality_reports WHERE user_id = ?", (uid,)).fetchone()["c"] == 0
        cfg = conn.execute("SELECT last_run_at, next_run_at FROM scheduler_config WHERE user_id = ?", (uid,)).fetchone()
        assert cfg["last_run_at"] is None
        assert main._normalize_utc_iso(cfg["next_run_at"]) == occ


def test_retryable_failure_exhaustion_and_future_occurrence_progression(isolated_sched_env, monkeypatch):
    """
    Retryable errors preserve next_run_at for retry; hitting max_attempts records terminal
    failure without advancing last_run_at while allowing future occurrences to proceed.
    """
    monkeypatch.setenv("SCHEDULER_MAX_ATTEMPTS", "2")
    uid = _create_user_and_due_schedule("retry_policy@fitflow.io", interval_minutes=60, due_offset_minutes=-10)
    with main.get_connection() as conn:
        occ1 = main._normalize_utc_iso(
            conn.execute("SELECT next_run_at FROM scheduler_config WHERE user_id = ?", (uid,)).fetchone()["next_run_at"]
        )

    should_fail = True
    orig_etl = main.execute_automated_etl

    def _flaky_etl(user_id: int, trigger_type: str = "manual", conn=None, run_id=None, **kwargs):
        if should_fail:
            raise RuntimeError(f"Simulated upstream failure Bearer {CRON_SECRET_VAL}")
        return orig_etl(user_id=user_id, trigger_type=trigger_type, conn=conn, run_id=run_id, **kwargs)

    monkeypatch.setattr(main, "execute_automated_etl", _flaky_etl)

    client = TestClient(main.app)
    try:
        # Attempt 1 fails (1/2) -> HTTP 500, ok=False, next_run_at NOT advanced so retry stays due
        r1 = client.post("/internal/scheduler/tick", headers=_vercel_headers(execution_id="exec-fail-1"))
        assert r1.status_code == 500
        b1 = r1.json()
        assert b1["ok"] is False
        assert b1["jobs_failed"] == 1
        assert b1["jobs_remaining_due"] == 1

        with main.get_connection() as conn:
            job1 = conn.execute(
                "SELECT status, attempts, last_error, completed_at FROM scheduler_job_runs WHERE user_id = ? AND scheduled_occurrence = ?",
                (uid, occ1),
            ).fetchone()
            cfg1 = conn.execute("SELECT last_run_at, next_run_at FROM scheduler_config WHERE user_id = ?", (uid,)).fetchone()
            assert job1["status"] == "failed"
            assert job1["attempts"] == 1
            assert CRON_SECRET_VAL not in job1["last_error"]
            assert "[REDACTED]" in job1["last_error"]
            assert job1["completed_at"] is None
            assert cfg1["last_run_at"] is None
            assert main._normalize_utc_iso(cfg1["next_run_at"]) == occ1

        # Attempt 2 fails again (2/2 = max_attempts) -> terminal failure, next_run_at advances so future runs continue
        r2 = client.post("/internal/scheduler/tick", headers=_vercel_headers(execution_id="exec-fail-2"))
        assert r2.status_code == 500
        assert r2.json()["jobs_failed"] == 1

        with main.get_connection() as conn:
            job2 = conn.execute(
                "SELECT status, attempts, completed_at FROM scheduler_job_runs WHERE user_id = ? AND scheduled_occurrence = ?",
                (uid, occ1),
            ).fetchone()
            cfg2 = conn.execute("SELECT last_run_at, next_run_at FROM scheduler_config WHERE user_id = ?", (uid,)).fetchone()
            assert job2["status"] == "failed"
            assert job2["attempts"] == 2
            assert job2["completed_at"] is None
            assert cfg2["last_run_at"] is None  # Never falsely updated!
            occ2 = main._normalize_utc_iso(cfg2["next_run_at"])
            assert occ2 > occ1

        # Next tick after occ2 becomes due runs fresh occurrence cleanly when ETL recovers
        should_fail = False
        future_tick_dt = (datetime.fromisoformat(occ2) + timedelta(minutes=5)).isoformat()
        r3 = client.post(
            "/internal/scheduler/tick",
            headers=_vercel_headers(execution_id="exec-future-ok", scheduled_at=future_tick_dt),
        )
        assert r3.status_code == 200
        b3 = r3.json()
        assert b3["ok"] is True
        assert b3["jobs_completed"] == 1
        assert b3["jobs_remaining_due"] == 0

        with main.get_connection() as conn:
            # Failed occ1 history preserved, occ2 succeeded independently
            rows = conn.execute(
                "SELECT scheduled_occurrence, status, attempts FROM scheduler_job_runs WHERE user_id = ? ORDER BY id ASC",
                (uid,),
            ).fetchall()
            assert len(rows) == 2
            assert rows[0]["status"] == "failed" and rows[0]["attempts"] == 2
            assert rows[1]["status"] == "completed" and rows[1]["attempts"] == 1
    finally:
        client.close()


# -----------------------------------------------------------------------------
# 4. Bounded Batching, Time Budget, User Intervals, UTC & Achievements Safety
# -----------------------------------------------------------------------------

def test_batch_size_and_due_selection_preserve_intervals_and_skip_non_due(isolated_sched_env, monkeypatch):
    """Batch size limits work per tick while skipping not-yet-due users and respecting user intervals."""
    monkeypatch.setenv("SCHEDULER_BATCH_SIZE", "2")

    due_uids = [
        _create_user_and_due_schedule(f"due_{i}@fitflow.io", interval_minutes=iv, due_offset_minutes=-(30 - i * 5))
        for i, iv in enumerate((15, 30, 60, 360, 1440))
    ]
    not_due_uid = _create_user_and_due_schedule("not_due@fitflow.io", interval_minutes=1440, due_offset_minutes=120)
    disabled_uid = _create_user_and_due_schedule("disabled@fitflow.io", interval_minutes=15, due_offset_minutes=-10, enabled=False)

    client = TestClient(main.app)
    try:
        t1 = client.post("/internal/scheduler/tick", headers=_vercel_headers(execution_id="exec-batch-1"))
        assert t1.status_code == 200
        d1 = t1.json()
        assert d1["jobs_due_found"] == 5
        assert d1["jobs_claimed"] == 2
        assert d1["jobs_completed"] == 2
        assert d1["jobs_not_due"] == 1
        assert d1["jobs_remaining_due"] == 3
        assert d1["batch_limited"] is True

        t2 = client.post("/internal/scheduler/tick", headers=_vercel_headers(execution_id="exec-batch-2"))
        assert t2.status_code == 200
        assert t2.json()["jobs_completed"] == 2
        assert t2.json()["jobs_remaining_due"] == 1

        t3 = client.post("/internal/scheduler/tick", headers=_vercel_headers(execution_id="exec-batch-3"))
        assert t3.status_code == 200
        assert t3.json()["jobs_completed"] == 1
        assert t3.json()["jobs_remaining_due"] == 0

        # Non-due & disabled users were never run; due users got next_run_at shifted by their exact interval
        with main.get_connection() as conn:
            assert conn.execute("SELECT COUNT(*) AS c FROM pipeline_runs WHERE user_id = ?", (not_due_uid,)).fetchone()["c"] == 0
            assert conn.execute("SELECT COUNT(*) AS c FROM pipeline_runs WHERE user_id = ?", (disabled_uid,)).fetchone()["c"] == 0
            for uid, expected_interval in zip(due_uids, (15, 30, 60, 360, 1440)):
                row = conn.execute(
                    "SELECT interval_minutes, last_run_at, next_run_at FROM scheduler_config WHERE user_id = ?",
                    (uid,),
                ).fetchone()
                last_dt = main._parse_utc_datetime(row["last_run_at"])
                next_dt = main._parse_utc_datetime(row["next_run_at"])
                assert last_dt is not None and next_dt is not None
                assert int(round((next_dt - last_dt).total_seconds())) == expected_interval * 60
    finally:
        client.close()


def test_time_budget_stops_gracefully_leaving_remaining_due(isolated_sched_env, monkeypatch):
    """Time budget halts processing mid-batch cleanly and leaves remaining users due for next tick."""
    monkeypatch.setenv("SCHEDULER_BATCH_SIZE", "10")
    monkeypatch.setenv("SCHEDULER_TIME_BUDGET_SECONDS", "1")

    for i in range(3):
        _create_user_and_due_schedule(f"budget_{i}@fitflow.io", due_offset_minutes=-(20 - i))

    orig_etl = main.execute_automated_etl

    def _slow_first_etl(*args, **kwargs):
        time.sleep(1.05)
        return orig_etl(*args, **kwargs)

    monkeypatch.setattr(main, "execute_automated_etl", _slow_first_etl)

    client = TestClient(main.app)
    try:
        res = client.post("/internal/scheduler/tick", headers=_vercel_headers(execution_id="exec-budget-1"))
        assert res.status_code == 200
        body = res.json()
        assert body["budget_stopped"] is True
        assert body["jobs_completed"] == 1
        assert body["jobs_remaining_due"] == 2
    finally:
        client.close()


def test_manual_pipeline_and_achievements_remain_independent_and_idempotent(isolated_sched_env, monkeypatch):
    """
    Manual `POST /pipeline/execute` works independently during scheduled failures, and repeated
    ETL / achievements calls never duplicate deterministic run IDs or earned badges.
    """
    client = TestClient(main.app)
    try:
        user = _register_and_login_client(client, "manual_indep@fitflow.io")
        uid = user["id"]

        # Log records & save failing scheduled occurrence
        past_iso = (datetime.now(timezone.utc) - timedelta(minutes=15)).isoformat()
        with main.get_connection() as conn:
            conn.execute(
                "INSERT INTO fitness_records (user_id, record_date, steps, calories, protein, water) VALUES (?, '2026-12-01', 12000, 2500, 120.0, 3000)",
                (uid,),
            )
            conn.execute(
                "INSERT INTO scheduler_config (user_id, enabled, interval_minutes, next_run_at) VALUES (?, 1, 60, ?)",
                (uid, past_iso),
            )
            conn.execute(
                """
                INSERT INTO scheduler_job_runs (user_id, scheduled_occurrence, status, attempts, max_attempts, last_error, updated_at)
                VALUES (?, ?, 'failed', 1, 3, 'Transient error', ?)
                """,
                (uid, main._normalize_utc_iso(past_iso), past_iso),
            )

        # Manual trigger executes cleanly independently of scheduled failure
        manual_res = client.post("/pipeline/execute", json={"trigger_type": "manual"})
        assert manual_res.status_code == 200
        assert manual_res.json()["trigger_type"] == "manual"

        # Repeated achievement evaluations remain deduplicated (UNIQUE(user_id, achievement_key))
        a1 = client.get("/achievements").json()
        a2 = client.get("/achievements").json()
        assert [x["key"] for x in a1 if x["is_earned"]] == [x["key"] for x in a2 if x["is_earned"]]
        with main.get_connection() as conn:
            # Verify scheduled deterministic run_id deduplication inside same transaction helper
            det_id = main._deterministic_scheduler_run_id(uid, past_iso)
            first_det = main._execute_automated_etl_on_conn(conn, uid, trigger_type="scheduled", run_id=det_id)
            second_det = main._execute_automated_etl_on_conn(conn, uid, trigger_type="scheduled", run_id=det_id)
            assert first_det["run_id"] == second_det["run_id"]
            assert second_det.get("deduplicated") is True
            assert conn.execute("SELECT COUNT(*) AS c FROM pipeline_runs WHERE run_id = ?", (det_id,)).fetchone()["c"] == 1
            assert conn.execute("SELECT COUNT(*) AS c FROM data_quality_reports WHERE run_id = ?", (det_id,)).fetchone()["c"] == 1
    finally:
        client.close()


# -----------------------------------------------------------------------------
# 5. Local Worker Durability, Vercel Status API, Migrations & Frontend UI
# -----------------------------------------------------------------------------

def test_local_scheduler_failure_does_not_advance_next_run_at(isolated_sched_env, monkeypatch):
    """Local `_run_scheduler_tick()` shares durable claim semantics and holds next_run_at on failure."""
    uid = _create_user_and_due_schedule("local_durable@fitflow.io", due_offset_minutes=-10)
    with main.get_connection() as conn:
        orig_next = main._normalize_utc_iso(
            conn.execute("SELECT next_run_at FROM scheduler_config WHERE user_id = ?", (uid,)).fetchone()["next_run_at"]
        )

    def _boom(*_args, **_kwargs):
        raise RuntimeError("Local ETL crash")

    monkeypatch.setattr(main, "execute_automated_etl", _boom)
    monkeypatch.setattr(main, "_scheduler_running", True)
    try:
        main._run_scheduler_tick()
    finally:
        monkeypatch.setattr(main, "_scheduler_running", False)

    with main.get_connection() as conn:
        cfg = conn.execute("SELECT last_run_at, next_run_at FROM scheduler_config WHERE user_id = ?", (uid,)).fetchone()
        job = conn.execute("SELECT status, attempts, last_error FROM scheduler_job_runs WHERE user_id = ?", (uid,)).fetchone()
        assert cfg["last_run_at"] is None
        assert main._normalize_utc_iso(cfg["next_run_at"]) == orig_next
        assert job["status"] == "failed" and job["attempts"] == 1
        assert "Local ETL crash" in job["last_error"]


def test_vercel_mode_disables_inprocess_worker_and_exposes_status_states(isolated_sched_env, monkeypatch):
    """Vercel startup disables local loop while `/scheduler/status` exposes mode, state & errors."""
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_ENV", "preview")
    monkeypatch.setenv("SECRET_KEY", "s" * 48)
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://mock-sched.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "mock-sched-token-123")

    # Keep Vercel strict Turso config validation active while routing runtime SQLite simulation cleanly
    def _local_open(db_name=None):
        raw = sqlite3.connect(str(isolated_sched_env), timeout=15.0)
        raw.row_factory = sqlite3.Row
        return db.ManagedConnection(raw, backend="sqlite", pragmas=db.DEFAULT_PRAGMAS)

    monkeypatch.setattr(main, "open_connection", _local_open)

    with TestClient(main.app, base_url="https://testserver") as client:
        assert main._scheduler_running is False
        user = _register_and_login_client(client, "vercel_status@fitflow.io")
        uid = user["id"]

        # Enable 24-hour interval
        cfg_res = client.post("/scheduler/config", json={"enabled": True, "interval_minutes": 1440})
        assert cfg_res.status_code == 200
        cjson = cfg_res.json()
        assert cjson["enabled"] is True
        assert cjson["interval_minutes"] == 1440
        assert cjson["execution_mode"] == "vercel_schedule"
        assert cjson["job_state"] == "pending"
        assert "approximate" in cjson["system_message"].lower()

        # Simulate failed job state reflected cleanly in /scheduler/status
        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        with main.get_connection() as conn:
            conn.execute("UPDATE scheduler_config SET next_run_at = ? WHERE user_id = ?", (past, uid))
            conn.execute(
                """
                INSERT INTO scheduler_job_runs (user_id, scheduled_occurrence, status, attempts, max_attempts, last_error, updated_at)
                VALUES (?, ?, 'failed', 1, 3, 'Simulated failure reason', ?)
                """,
                (uid, past, datetime.now(timezone.utc).isoformat()),
            )

        err_status = client.get("/scheduler/status").json()
        assert err_status["job_state"] == "failed"
        assert err_status["last_error"] == "Simulated failure reason"
        assert err_status["latest_job"]["attempts"] == 1


def test_migration_upgrades_legacy_delivery_table_preserving_data(tmp_path, monkeypatch):
    """`migrate.run_explicit_migrations` adds missing columns idempotently without losing existing data."""
    legacy_db = tmp_path / "legacy_p4b2.db"
    with sqlite3.connect(str(legacy_db)) as conn:
        conn.executescript(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE fitness_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                record_date TEXT NOT NULL,
                steps INTEGER NOT NULL DEFAULT 0,
                calories INTEGER NOT NULL DEFAULT 0,
                protein REAL NOT NULL DEFAULT 0,
                water INTEGER NOT NULL DEFAULT 0,
                UNIQUE(user_id, record_date)
            );
            CREATE TABLE pipeline_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL UNIQUE,
                user_id INTEGER NOT NULL,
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
            CREATE TABLE scheduler_config (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL UNIQUE,
                enabled INTEGER NOT NULL DEFAULT 0,
                interval_minutes INTEGER NOT NULL DEFAULT 60,
                last_run_at TEXT,
                next_run_at TEXT,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE scheduler_trigger_deliveries (
                execution_id TEXT PRIMARY KEY,
                scheduled_at TEXT,
                status TEXT NOT NULL,
                lease_expires_at TEXT,
                summary_json TEXT,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            INSERT INTO users (id, full_name, email, password_hash, created_at)
            VALUES (1, 'Legacy User', 'legacy_sched@fitflow.io', 'hash', '2026-12-01T00:00:00Z');
            INSERT INTO scheduler_config (user_id, enabled, interval_minutes, next_run_at, updated_at)
            VALUES (1, 1, 360, '2026-12-09T00:00:00Z', '2026-12-01T00:00:00Z');
            INSERT INTO pipeline_runs (run_id, user_id, filename, started_at, completed_at)
            VALUES ('legacy_run_1', 1, 'old.csv', '2026-12-01T00:00:00Z', '2026-12-01T00:00:05Z');
            """
        )

    cfg = migrate.run_explicit_migrations(sqlite_path=str(legacy_db), environ={})
    assert cfg.backend == "sqlite"
    # Running twice remains idempotent
    migrate.run_explicit_migrations(sqlite_path=str(legacy_db), environ={})

    with sqlite3.connect(str(legacy_db)) as conn:
        conn.row_factory = sqlite3.Row
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(scheduler_trigger_deliveries)").fetchall()}
        assert "claim_token" in cols
        assert conn.execute("SELECT interval_minutes FROM scheduler_config WHERE user_id = 1").fetchone()["interval_minutes"] == 360
        assert conn.execute("SELECT run_id FROM pipeline_runs WHERE run_id = 'legacy_run_1'").fetchone() is not None


def test_vercel_json_and_frontend_scheduler_ui_contract():
    """Verify vercel.json schedule config and UI elements for intervals, approximate timing, and manual ETL."""
    vercel_cfg = json.loads((REPO_ROOT / "vercel.json").read_text(encoding="utf-8"))
    sched = vercel_cfg["schedules"]["fitflow-etl-tick"]
    assert sched == {
        "schedule": "*/15 * * * *",
        "path": "/internal/scheduler/tick",
        "requestMethod": "POST",
    }

    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    js = (STATIC_DIR / "script.js").read_text(encoding="utf-8")

    # All 5 user-selected intervals preserved in UI
    for val in ('value="15"', 'value="30"', 'value="60"', 'value="360"', 'value="1440"'):
        assert val in html

    # Manual ETL button & handler intact
    assert 'id="btnTriggerPipeline"' in html
    assert "triggerManualPipelineRun()" in html
    assert "Run Pipeline Now" in html

    # Approximate Vercel scheduling explanation & job status indicators present
    assert "Vercel Schedules" in html
    assert "approximate" in html.lower()
    assert "jitter" in html.lower()
    assert 'id="schedJobStateBadge"' in html
    assert 'id="schedLastErrorMsg"' in html
    assert "schedJobStateBadge" in js
    assert "schedLastErrorMsg" in js
    assert "/internal/scheduler/tick" in js


def test_concurrent_first_time_scheduler_status_is_race_safe(isolated_sched_env):
    """Simultaneous initial GET /scheduler/status calls return 200 and create a single config row."""
    with TestClient(main.app) as setup_client:
        user = _register_and_login_client(setup_client, "sched_race@fitflow.io")
        session_cookie = setup_client.cookies.get(main.SESSION_COOKIE_NAME)
        assert session_cookie

    worker_count = 6
    barrier = threading.Barrier(worker_count)
    outcomes: List[tuple[int, int]] = []
    out_lock = threading.Lock()

    def _fetch_status() -> None:
        c = TestClient(main.app)
        c.cookies.set(main.SESSION_COOKIE_NAME, session_cookie)
        try:
            barrier.wait(timeout=10)
            res = c.get("/scheduler/status")
            row_uid = res.json()["user_id"] if res.status_code == 200 else -1
            with out_lock:
                outcomes.append((res.status_code, row_uid))
        finally:
            c.close()

    threads = [threading.Thread(target=_fetch_status) for _ in range(worker_count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    assert len(outcomes) == worker_count
    assert all(code == 200 and uid == user["id"] for code, uid in outcomes)
    with main.get_connection() as conn:
        cnt = conn.execute(
            "SELECT COUNT(*) AS c FROM scheduler_config WHERE user_id = ?",
            (user["id"],),
        ).fetchone()["c"]
        assert cnt == 1


def test_vercel_startup_warns_when_cron_secret_unset(isolated_sched_env, monkeypatch, caplog):
    """Vercel cold start logs an explicit warning when CRON_SECRET is unset without breaking boot."""
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_ENV", "preview")
    monkeypatch.setenv("SECRET_KEY", "s" * 48)
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://fitflow-preview.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "dummy-preview-token-123")
    monkeypatch.delenv("CRON_SECRET", raising=False)

    caplog.set_level("WARNING", logger="fitflow")
    with TestClient(main.app) as c:
        assert c.get("/health").status_code == 200
        tick_res = c.post("/internal/scheduler/tick", headers=_vercel_headers())
        assert tick_res.status_code == 401

    assert any("CRON_SECRET is not configured" in rec.message for rec in caplog.records)
    assert all("dummy-preview-token-123" not in rec.message for rec in caplog.records)
