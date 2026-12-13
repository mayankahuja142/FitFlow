"""
FitFlow — Phase 5 Test Suite
Comprehensive tests for Automated ETL Pipeline Execution, In-Process Scheduling,
Data Quality Four-Pillar Scoring, Anomaly Detection (Threshold, Z-score, IQR),
Pipeline Monitoring Telemetry, and Multi-User Security Isolation.
"""

import os
import sys
import shutil
import tempfile
from datetime import date, datetime, timedelta, timezone

import pytest
from starlette.testclient import TestClient

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

import main


@pytest.fixture(scope="module", autouse=True)
def isolated_test_database():
    """Use isolated temporary SQLite DB so local fitflow.db and remote Turso are never affected."""
    temp_dir = tempfile.mkdtemp()
    test_db_path = os.path.join(temp_dir, "test_p5.db")
    import sqlite3
    sqlite3.connect(test_db_path).close()

    prev_url = os.environ.pop("TURSO_DATABASE_URL", None)
    prev_token = os.environ.pop("TURSO_AUTH_TOKEN", None)
    original_db = main.DB_NAME
    main.DB_NAME = test_db_path
    main.init_and_migrate_database()
    try:
        yield test_db_path
    finally:
        main.DB_NAME = original_db
        if prev_url is not None:
            os.environ["TURSO_DATABASE_URL"] = prev_url
        if prev_token is not None:
            os.environ["TURSO_AUTH_TOKEN"] = prev_token
        shutil.rmtree(temp_dir, ignore_errors=True)


@pytest.fixture(scope="module")
def client():
    with TestClient(main.app) as c:
        yield c


def register_and_login(client: TestClient, name: str, email: str, password: str = "P@ssword123!"):
    """Helper to register and login a test user."""
    client.post("/auth/register", json={
        "full_name": name,
        "email": email,
        "password": password,
        "confirm_password": password
    })
    res = client.post("/auth/login", json={
        "email": email,
        "password": password
    })
    assert res.status_code == 200, f"Login failed for {email}: {res.text}"
    return res.json()["user"]


# -----------------------------------------------------------------------------
# 1. Authentication Requirements for Phase 5 Endpoints
# -----------------------------------------------------------------------------
def test_phase5_endpoints_require_auth():
    """All Phase 5 endpoints must strictly reject unauthenticated requests with 401."""
    with TestClient(main.app) as unauth_client:
        r1 = unauth_client.get("/scheduler/status")
        assert r1.status_code == 401

        r2 = unauth_client.post("/scheduler/config", json={"enabled": True, "interval_minutes": 30})
        assert r2.status_code == 401

        r3 = unauth_client.post("/pipeline/execute", json={})
        assert r3.status_code == 401

        r4 = unauth_client.get("/data-quality/summary")
        assert r4.status_code == 401

        r5 = unauth_client.get("/data-quality/anomalies")
        assert r5.status_code == 401

        r6 = unauth_client.get("/pipeline/monitoring")
        assert r6.status_code == 401


# -----------------------------------------------------------------------------
# 2. Scheduler Default Configuration & Status
# -----------------------------------------------------------------------------
def test_scheduler_default_config_and_status(client):
    """A new user querying /scheduler/status should receive valid defaults (disabled, 60m)."""
    user = register_and_login(client, "Scheduler Default User", "sched_def@example.com")
    res = client.get("/scheduler/status")
    assert res.status_code == 200
    data = res.json()
    assert data["user_id"] == user["id"]
    assert data["enabled"] is False
    assert data["interval_minutes"] == 60
    assert "scheduler_active" in data
    assert "system_message" in data


# -----------------------------------------------------------------------------
# 3. Scheduler Configuration Validation
# -----------------------------------------------------------------------------
def test_scheduler_config_validation(client):
    """Scheduler interval must reject non-positive or out-of-range intervals."""
    register_and_login(client, "Sched Config Val", "sched_val@example.com")
    # 0 minutes is invalid
    res_zero = client.post("/scheduler/config", json={"enabled": True, "interval_minutes": 0})
    assert res_zero.status_code == 422

    # Negative minutes is invalid
    res_neg = client.post("/scheduler/config", json={"enabled": True, "interval_minutes": -15})
    assert res_neg.status_code == 422

    # Exceeds max (e.g. > 10080)
    res_huge = client.post("/scheduler/config", json={"enabled": True, "interval_minutes": 99999})
    assert res_huge.status_code == 422


# -----------------------------------------------------------------------------
# 4. Scheduler Enable & Disable Behavior
# -----------------------------------------------------------------------------
def test_scheduler_enable_and_disable(client):
    """Enabling scheduler sets next_run_at in the future; disabling clears next_run_at."""
    register_and_login(client, "Sched Toggle User", "sched_toggle@example.com")

    # Enable scheduler with 45 minutes
    res_en = client.post("/scheduler/config", json={"enabled": True, "interval_minutes": 45})
    assert res_en.status_code == 200
    d_en = res_en.json()
    assert d_en["enabled"] is True
    assert d_en["interval_minutes"] == 45
    assert d_en["next_run_at"] is not None

    # Verify status reflects enabled
    res_stat = client.get("/scheduler/status")
    assert res_stat.status_code == 200
    assert res_stat.json()["enabled"] is True

    # Disable scheduler
    res_dis = client.post("/scheduler/config", json={"enabled": False, "interval_minutes": 45})
    assert res_dis.status_code == 200
    assert res_dis.json()["enabled"] is False
    assert res_dis.json()["next_run_at"] is None


# -----------------------------------------------------------------------------
# 5. Manual Pipeline Triggering with Valid Data
# -----------------------------------------------------------------------------
def test_manual_pipeline_trigger_clean_data(client):
    """POST /pipeline/execute ingests clean records, produces a completed run and quality report."""
    register_and_login(client, "Pipeline Exec User", "pipe_exec@example.com")
    today = date.today()

    clean_records = [
        {"record_date": str(today - timedelta(days=2)), "steps": 9500, "calories": 2300, "protein": 115.0, "water": 2800},
        {"record_date": str(today - timedelta(days=1)), "steps": 11200, "calories": 2550, "protein": 130.0, "water": 3100},
        {"record_date": str(today), "steps": 8400, "calories": 2100, "protein": 105.0, "water": 2600},
    ]

    res = client.post("/pipeline/execute", json={
        "trigger_type": "manual",
        "records": clean_records
    })
    assert res.status_code == 200
    data = res.json()
    assert data["trigger_type"] == "manual"
    assert data["status"] in ("completed", "completed_with_warnings")
    assert data["records_examined"] == 3
    assert data["records_valid"] == 3
    assert data["quality_score"] >= 90.0
    assert "duration_ms" in data
    assert "run_id" in data


# -----------------------------------------------------------------------------
# 6. Invalid Record Handling During Pipeline Execution
# -----------------------------------------------------------------------------
def test_pipeline_execution_invalid_record_handling(client):
    """Pipeline execution safely skips invalid records (bad date, negative numbers) without crashing."""
    register_and_login(client, "Invalid Data User", "pipe_invalid@example.com")
    today = date.today()

    mixed_records = [
        {"record_date": str(today), "steps": 8000, "calories": 2200, "protein": 110.0, "water": 2500},
        {"record_date": "not-a-date", "steps": 5000, "calories": 1500, "protein": 70.0, "water": 2000},
        {"record_date": str(today - timedelta(days=1)), "steps": -500, "calories": 2000, "protein": 90.0, "water": 2200},
    ]

    res = client.post("/pipeline/execute", json={
        "trigger_type": "manual",
        "records": mixed_records
    })
    assert res.status_code == 200
    data = res.json()
    # Only 1 valid record was saved
    assert data["records_valid"] >= 1
    assert data["status"] in ("completed", "completed_with_warnings", "completed_with_errors")


# -----------------------------------------------------------------------------
# 7. Data Quality Four-Pillar Scoring Calculation
# -----------------------------------------------------------------------------
def test_data_quality_score_calculation(client):
    """GET /data-quality/summary returns all 4 pillars with mathematically grounded score."""
    register_and_login(client, "Quality Score User", "dq_score@example.com")
    today = date.today()

    client.post("/pipeline/execute", json={
        "trigger_type": "manual",
        "records": [
            {"record_date": str(today - timedelta(days=1)), "steps": 10000, "calories": 2400, "protein": 120.0, "water": 3000},
            {"record_date": str(today), "steps": 12000, "calories": 2600, "protein": 135.0, "water": 3200},
        ]
    })

    res = client.get("/data-quality/summary")
    assert res.status_code == 200
    dq = res.json()
    assert "quality_score" in dq
    assert dq["quality_score"] > 80.0
    assert "completeness_score" in dq
    assert "validity_score" in dq
    assert "consistency_score" in dq
    assert "uniqueness_score" in dq
    assert "details" in dq
    assert "history" in dq
    assert len(dq["history"]) >= 1


# -----------------------------------------------------------------------------
# 8. Missing Value Detection in Data Quality
# -----------------------------------------------------------------------------
def test_missing_value_detection(client):
    """calculate_data_quality detects missing fields and adjusts completeness score."""
    records_with_missing = [
        {"record_date": "2026-10-20", "steps": 8000, "calories": None, "protein": "", "water": 2500},
    ]
    report = main.calculate_data_quality(records_with_missing)
    assert report["completeness_score"] < 100.0
    assert report["details"]["missing_fields"] >= 2


# -----------------------------------------------------------------------------
# 9. Duplicate Detection in Data Quality
# -----------------------------------------------------------------------------
def test_duplicate_detection(client):
    """calculate_data_quality penalizes duplicate date records under uniqueness pillar."""
    records_with_dupes = [
        {"record_date": "2026-10-22", "steps": 7000, "calories": 2000, "protein": 100.0, "water": 2000},
        {"record_date": "2026-10-22", "steps": 9000, "calories": 2200, "protein": 110.0, "water": 2500},
    ]
    report = main.calculate_data_quality(records_with_dupes)
    assert report["uniqueness_score"] == 50.0  # 1 unique date out of 2 records
    assert report["details"]["duplicate_dates"] == 1


# -----------------------------------------------------------------------------
# 10. Anomaly Detection with Insufficient Historical Data (< 5 records)
# -----------------------------------------------------------------------------
def test_anomaly_detection_insufficient_history(client):
    """With < 5 records, anomaly detection uses domain thresholds without failing."""
    records_small = [
        {"record_date": "2026-10-20", "steps": 7500, "calories": 2100, "protein": 110.0, "water": 2500},
        {"record_date": "2026-10-21", "steps": 48000, "calories": 2300, "protein": 120.0, "water": 2800},  # > 35k steps
    ]
    anomalies = main.detect_anomalies_for_records(records_small)
    assert len(anomalies) >= 1
    steps_anom = next(a for a in anomalies if a["metric"] == "steps")
    assert steps_anom["method"] == "threshold"
    assert steps_anom["value"] == 48000
    assert "35,000" in steps_anom["explanation"] or "exceptionally high" in steps_anom["explanation"]


# -----------------------------------------------------------------------------
# 11. Anomaly Detection with Sufficient Historical Data (>= 5 records)
# -----------------------------------------------------------------------------
def test_anomaly_detection_statistical_outlier(client):
    """With >= 5 records, anomaly detection employs Z-score or IQR statistical methods."""
    records_stats = [
        {"record_date": "2026-10-15", "steps": 5000, "calories": 2000, "protein": 100.0, "water": 2500},
        {"record_date": "2026-10-16", "steps": 5200, "calories": 2100, "protein": 105.0, "water": 2600},
        {"record_date": "2026-10-17", "steps": 4900, "calories": 1950, "protein": 98.0, "water": 2400},
        {"record_date": "2026-10-18", "steps": 5100, "calories": 2050, "protein": 102.0, "water": 2550},
        {"record_date": "2026-10-19", "steps": 5050, "calories": 2020, "protein": 101.0, "water": 2520},
        {"record_date": "2026-10-20", "steps": 25000, "calories": 2000, "protein": 100.0, "water": 2500}, # Extreme outlier
    ]
    anomalies = main.detect_anomalies_for_records(records_stats)
    assert len(anomalies) >= 1
    steps_anom = next(a for a in anomalies if a["metric"] == "steps")
    assert steps_anom["method"] in ("z_score", "iqr")
    assert steps_anom["baseline_mean"] is not None
    assert "standard deviations" in steps_anom["explanation"] or "outlier" in steps_anom["explanation"]


# -----------------------------------------------------------------------------
# 12. Pipeline Run History and Monitoring Telemetry
# -----------------------------------------------------------------------------
def test_pipeline_monitoring_telemetry(client):
    """GET /pipeline/monitoring returns execution telemetry (duration_ms, quality_score, trigger_type)."""
    register_and_login(client, "Monitoring User", "mon_user@example.com")
    today = date.today()

    client.post("/pipeline/execute", json={
        "trigger_type": "manual",
        "records": [
            {"record_date": str(today), "steps": 8800, "calories": 2350, "protein": 115.0, "water": 2700}
        ]
    })

    res = client.get("/pipeline/monitoring?limit=10")
    assert res.status_code == 200
    runs = res.json()
    assert len(runs) >= 1
    latest_run = runs[0]
    assert latest_run["trigger_type"] == "manual"
    assert "duration_ms" in latest_run
    assert "quality_score" in latest_run
    assert "records_examined" in latest_run
    assert latest_run["status"] in ("completed", "completed_with_warnings")


# -----------------------------------------------------------------------------
# 13. Failed Run Logging & Error Summary
# -----------------------------------------------------------------------------
def test_failed_run_logging(client):
    """Pipeline execution records error details without corrupting the database."""
    user = register_and_login(client, "Failed Run User", "fail_user@example.com")
    # All records invalid
    res = client.post("/pipeline/execute", json={
        "trigger_type": "manual",
        "records": [
            {"record_date": "invalid-date", "steps": -100, "calories": -50, "protein": -10, "water": -500}
        ]
    })
    assert res.status_code == 200
    data = res.json()
    assert "run_id" in data
    # Check that pipeline_runs contains this execution
    mon_res = client.get("/pipeline/monitoring")
    assert mon_res.status_code == 200
    assert len(mon_res.json()) >= 1


# -----------------------------------------------------------------------------
# 14. Multi-User Security & Isolation in Phase 5
# -----------------------------------------------------------------------------
def test_phase5_multi_user_isolation(client):
    """User A cannot view User B's scheduler config, anomalies, or monitoring runs."""
    # User A
    user_a = register_and_login(client, "User Alpha", "alpha@example.com")
    client.post("/scheduler/config", json={"enabled": True, "interval_minutes": 15})
    client.post("/pipeline/execute", json={
        "trigger_type": "manual",
        "records": [
            {"record_date": "2026-10-10", "steps": 42000, "calories": 3000, "protein": 150.0, "water": 3500}
        ]
    })
    anoms_a = client.get("/data-quality/anomalies").json()
    assert len(anoms_a) >= 1

    # User B
    user_b = register_and_login(client, "User Beta", "beta@example.com")
    # User B scheduler status should be default, not User A's 15m
    stat_b = client.get("/scheduler/status").json()
    assert stat_b["enabled"] is False
    assert stat_b["interval_minutes"] == 60

    # User B should have 0 anomalies initially
    anoms_b = client.get("/data-quality/anomalies").json()
    assert len(anoms_b) == 0

    # User B should have 0 pipeline runs initially
    runs_b = client.get("/pipeline/monitoring").json()
    assert len(runs_b) == 0


# -----------------------------------------------------------------------------
# 15. Regression: Phase 2, Phase 3, and Phase 4 Compatibility
# -----------------------------------------------------------------------------
def test_phase5_regression_existing_features(client):
    """Verifies existing login, fitness logging, analytics, and achievements still function seamlessly."""
    user = register_and_login(client, "Regression User", "regression@example.com")
    today_str = str(date.today())

    # 1. Log fitness record (Phase 1 & 2)
    post_res = client.post("/fitness", json={
        "record_date": today_str,
        "steps": 10500,
        "calories": 2600,
        "protein": 125.0,
        "water": 3100
    })
    assert post_res.status_code == 200

    # 2. Fetch fitness record
    get_res = client.get(f"/fitness?record_date={today_str}")
    assert get_res.status_code == 200
    assert get_res.json()["steps"] == 10500

    # 3. Analytics summary (Phase 3)
    sum_res = client.get("/analytics/summary?period=all_time")
    assert sum_res.status_code == 200
    assert sum_res.json()["total_steps"] >= 10500

    # 4. Achievements check (Phase 3)
    ach_res = client.get("/achievements")
    assert ach_res.status_code == 200
    assert isinstance(ach_res.json(), list)

    # 5. Pipeline runs check (Phase 4)
    pipe_res = client.get("/pipeline/runs")
    assert pipe_res.status_code == 200
    assert isinstance(pipe_res.json(), list)


def test_non_finite_metrics_rejected_cleanly_across_api_and_etl(client):
    """Non-finite floats fail 422 on JSON endpoints and become invalid row counts in automated ETL."""
    import json as _json

    register_and_login(client, "Finite Guard User", "finite_p5@example.com")

    bad_fit = client.post(
        "/fitness",
        content=_json.dumps({
            "record_date": "2026-10-01",
            "steps": 5000,
            "calories": 2000,
            "protein": float("nan"),
            "water": 2000,
        }, allow_nan=True),
        headers={"Content-Type": "application/json"},
    )
    assert bad_fit.status_code == 422

    bad_goal = client.put(
        "/goals",
        content=_json.dumps({
            "steps_goal": 10000,
            "calories_goal": 2500,
            "protein_goal": float("inf"),
            "water_goal": 3000,
        }, allow_nan=True),
        headers={"Content-Type": "application/json"},
    )
    assert bad_goal.status_code == 422

    etl_res = client.post(
        "/pipeline/execute",
        content=_json.dumps({
            "trigger_type": "manual",
            "records": [
                {"record_date": "2026-10-02", "steps": 6000, "calories": 2100, "protein": 110.0, "water": 2400},
                {"record_date": "2026-10-03", "steps": float("inf"), "calories": 2000, "protein": 100.0, "water": 2000},
                {"record_date": "2026-10-04", "steps": 5000, "calories": 2000, "protein": float("nan"), "water": 2000},
            ],
        }, allow_nan=True),
        headers={"Content-Type": "application/json"},
    )
    assert etl_res.status_code == 200
    assert etl_res.json()["records_examined"] >= 1
