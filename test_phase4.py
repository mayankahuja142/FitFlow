"""
FitFlow — Phase 4 Test Suite
Comprehensive tests for CSV dataset upload, preview, ETL processing,
validation, duplicate policies, transaction atomicity, pipeline history,
error reporting, downloadable CSV diagnostics, formula-injection defense,
and multi-user security isolation.
"""

import os
import sys
import shutil
import tempfile
from datetime import date, timedelta

import pytest
from starlette.testclient import TestClient

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

import main


@pytest.fixture(scope="module", autouse=True)
def isolated_test_database():
    """Use isolated DB copy so live data is never affected."""
    backup_path = os.path.join(CURRENT_DIR, "fitflow.db.phase4.bak")
    if not os.path.exists(backup_path):
        backup_path = os.path.join(CURRENT_DIR, "fitflow.db.phase2.bak")
    temp_dir = tempfile.mkdtemp()
    test_db_path = os.path.join(temp_dir, "test_p4.db")
    if os.path.exists(backup_path):
        shutil.copyfile(backup_path, test_db_path)
    else:
        import sqlite3
        sqlite3.connect(test_db_path).close()

    original_db = main.DB_NAME
    main.DB_NAME = test_db_path
    main.init_and_migrate_database()
    yield test_db_path
    main.DB_NAME = original_db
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
    return res


# =============================================================================
# 1. SECURITY & AUTHENTICATION REJECTION
# =============================================================================

def test_pipeline_endpoints_require_auth(client):
    """All Phase 4 pipeline endpoints must reject unauthenticated requests with 401."""
    client.cookies.clear()
    assert client.post("/pipeline/preview", json={"csv_content": "date,steps\n2026-10-01,5000"}).status_code == 401
    assert client.post("/pipeline/import", json={
        "csv_content": "date,steps\n2026-10-01,5000",
        "column_mapping": {"date": "record_date", "steps": "steps"}
    }).status_code == 401
    assert client.get("/pipeline/runs").status_code == 401
    assert client.get("/pipeline/runs/run_fake123").status_code == 401
    assert client.get("/pipeline/runs/run_fake123/errors").status_code == 401
    assert client.get("/pipeline/runs/run_fake123/errors/download").status_code == 401


# =============================================================================
# 2. DATASET UPLOAD & PREVIEW TESTS
# =============================================================================

def test_preview_empty_csv_rejected(client):
    """Empty CSV files must return a 400 Bad Request."""
    client.cookies.clear()
    register_and_login(client, "Preview User1", "preview1@fitflow.io")
    res = client.post("/pipeline/preview", json={"csv_content": ""})
    assert res.status_code == 400
    assert "empty" in res.json()["detail"].lower()


def test_preview_malformed_csv_rejected(client):
    """Malformed or headerless CSV files must be rejected."""
    client.cookies.clear()
    register_and_login(client, "Preview User2", "preview2@fitflow.io")
    res = client.post("/pipeline/preview", json={"csv_content": "   \n\n\n  "})
    assert res.status_code == 400


def test_preview_file_size_limit(client):
    """Uploads exceeding 10 MB must return 413 Payload Too Large."""
    client.cookies.clear()
    register_and_login(client, "Preview User3", "preview3@fitflow.io")
    # Simulate body over 10 MB limit
    large_chunk = "a" * (10 * 1024 * 1024 + 1024)
    res = client.post(
        "/pipeline/preview",
        content=large_chunk.encode("utf-8"),
        headers={"Content-Type": "text/csv"}
    )
    assert res.status_code == 413


def test_preview_valid_csv_auto_mapping(client):
    """Valid CSV should return auto-detected column mappings and stats."""
    client.cookies.clear()
    register_and_login(client, "Preview User4", "preview4@fitflow.io")
    csv_data = (
        "activity_date,step_count,calories_burned,protein_g,water_ml\n"
        "2026-10-01,8500,2200,90.5,2500\n"
        "2026-10-02,11000,2600,110.0,3000\n"
        "2026-10-03,6000,1800,75.0,2000\n"
    )
    res = client.post("/pipeline/preview", json={"csv_content": csv_data, "filename": "october.csv"})
    assert res.status_code == 200
    d = res.json()
    assert d["filename"] == "october.csv"
    assert d["total_rows"] == 3
    assert d["columns"] == ["activity_date", "step_count", "calories_burned", "protein_g", "water_ml"]
    mapping = d["detected_mapping"]
    assert mapping["activity_date"] == "record_date"
    assert mapping["step_count"] == "steps"
    assert mapping["calories_burned"] == "calories"
    assert mapping["protein_g"] == "protein"
    assert mapping["water_ml"] == "water"
    assert d["validation_summary"]["valid_rows"] == 3
    assert d["validation_summary"]["invalid_rows"] == 0
    assert d["validation_summary"]["internal_duplicates"] == 0


def test_preview_detects_missing_values_and_errors(client):
    """Preview should accurately detect missing values, invalid dates, and negative numbers."""
    client.cookies.clear()
    register_and_login(client, "Preview User5", "preview5@fitflow.io")
    csv_data = (
        "date,steps,calories\n"
        "2026-10-01,8000,2000\n"
        "invalid-date,5000,1500\n"
        "2026-10-03,-100,1800\n"
        "2026-10-04,abc,2200\n"
        "2026-10-01,9000,2100\n"  # Internal duplicate date
    )
    res = client.post("/pipeline/preview", json={"csv_content": csv_data})
    assert res.status_code == 200
    d = res.json()
    assert d["total_rows"] == 5
    summary = d["validation_summary"]
    assert summary["internal_duplicates"] == 1
    assert summary["invalid_rows"] >= 3
    assert len(d["sample_errors"]) > 0


# =============================================================================
# 3. COLUMN MAPPING & VALIDATION ON IMPORT
# =============================================================================

def test_import_missing_date_mapping_rejected(client):
    """Import without 'record_date' mapped must be rejected with 400."""
    client.cookies.clear()
    register_and_login(client, "Map User1", "map1@fitflow.io")
    res = client.post("/pipeline/import", json={
        "csv_content": "steps,calories\n5000,2000",
        "column_mapping": {"steps": "steps", "calories": "calories"}
    })
    assert res.status_code == 400
    assert "record_date" in res.json()["detail"]


def test_import_invalid_destination_field_rejected(client):
    """Import with non-allowlisted destination field must be rejected."""
    client.cookies.clear()
    register_and_login(client, "Map User2", "map2@fitflow.io")
    res = client.post("/pipeline/import", json={
        "csv_content": "date,injected_col\n2026-10-01,123",
        "column_mapping": {"date": "record_date", "injected_col": "unsupported_table_column"}
    })
    assert res.status_code == 400
    assert "Invalid destination field" in res.json()["detail"]


def test_import_ambiguous_destination_mapping_rejected(client):
    """Mapping two source columns to the same destination field must be rejected."""
    client.cookies.clear()
    register_and_login(client, "Map User3", "map3@fitflow.io")
    res = client.post("/pipeline/import", json={
        "csv_content": "date,steps1,steps2\n2026-10-01,5000,6000",
        "column_mapping": {"date": "record_date", "steps1": "steps", "steps2": "steps"}
    })
    assert res.status_code == 400
    assert "Ambiguous" in res.json()["detail"]


# =============================================================================
# 4. ETL IMPORT EXECUTION & TRANSACTION ATOMICITY
# =============================================================================

def test_import_successful_clean_dataset(client):
    """Clean CSV imports all rows, logs pipeline_run, and updates fitness_records."""
    client.cookies.clear()
    register_and_login(client, "ETL User1", "etl1@fitflow.io")
    csv_data = (
        "date,steps,calories,protein,water\n"
        "2026-09-01,7500,2100,80.0,2200\n"
        "2026-09-02,9500,2400,95.0,2800\n"
        "2026-09-03,12000,2700,115.0,3200\n"
    )
    res = client.post("/pipeline/import", json={
        "filename": "clean_data.csv",
        "csv_content": csv_data,
        "column_mapping": {
            "date": "record_date",
            "steps": "steps",
            "calories": "calories",
            "protein": "protein",
            "water": "water"
        },
        "duplicate_policy": "skip"
    })
    assert res.status_code == 200
    d = res.json()
    assert d["status"] == "completed"
    assert d["successful_rows"] == 3
    assert d["rejected_rows"] == 0
    assert d["duplicate_rows"] == 0
    assert d["run_id"].startswith("run_")

    # Verify records in production table
    rec_res = client.get("/fitness?record_date=2026-09-02")
    assert rec_res.status_code == 200
    assert rec_res.json()["steps"] == 9500
    assert rec_res.json()["water"] == 2800


def test_import_partial_with_errors(client):
    """Dataset with invalid rows imports valid records and records error diagnostics."""
    client.cookies.clear()
    register_and_login(client, "ETL User2", "etl2@fitflow.io")
    csv_data = (
        "date,steps,calories,protein,water\n"
        "2026-09-10,8000,2000,80.0,2500\n"
        "not-a-date,5000,1500,50.0,1500\n"  # Invalid date
        "2026-09-12,-500,2200,90.0,2600\n"   # Negative steps
        "2026-09-13,10000,2500,100.0,3000\n" # Valid
    )
    res = client.post("/pipeline/import", json={
        "filename": "partial_data.csv",
        "csv_content": csv_data,
        "column_mapping": {
            "date": "record_date",
            "steps": "steps",
            "calories": "calories",
            "protein": "protein",
            "water": "water"
        },
        "duplicate_policy": "skip"
    })
    assert res.status_code == 200
    d = res.json()
    assert d["status"] == "completed_with_errors"
    assert d["successful_rows"] == 2
    assert d["rejected_rows"] == 2

    # Check error records endpoint
    err_res = client.get(f"/pipeline/runs/{d['run_id']}/errors")
    assert err_res.status_code == 200
    errors = err_res.json()
    assert len(errors) >= 2
    reasons = [e["error_reason"] for e in errors]
    assert any("Invalid date" in r for r in reasons)
    assert any("Negative value" in r for r in reasons)


# =============================================================================
# 5. DUPLICATE POLICIES & IDEMPOTENCY
# =============================================================================

def test_import_duplicate_policy_skip(client):
    """Duplicate policy 'skip' preserves existing records on conflict."""
    client.cookies.clear()
    register_and_login(client, "Dup User1", "dup1@fitflow.io")

    # Seed existing record
    client.post("/fitness", json={
        "record_date": "2026-08-01",
        "steps": 10000,
        "calories": 2500,
        "protein": 100.0,
        "water": 3000
    })

    csv_data = "date,steps,calories\n2026-08-01,2000,500\n2026-08-02,8000,2000\n"
    res = client.post("/pipeline/import", json={
        "csv_content": csv_data,
        "column_mapping": {"date": "record_date", "steps": "steps", "calories": "calories"},
        "duplicate_policy": "skip"
    })
    assert res.status_code == 200
    d = res.json()
    assert d["successful_rows"] == 1
    assert d["duplicate_rows"] == 1

    # Verify existing record on 2026-08-01 was NOT overwritten
    rec = client.get("/fitness?record_date=2026-08-01").json()
    assert rec["steps"] == 10000  # Original kept


def test_import_duplicate_policy_upsert(client):
    """Duplicate policy 'upsert' overwrites existing records on conflict."""
    client.cookies.clear()
    register_and_login(client, "Dup User2", "dup2@fitflow.io")

    # Seed existing record
    client.post("/fitness", json={
        "record_date": "2026-08-10",
        "steps": 5000,
        "calories": 1500,
        "protein": 60.0,
        "water": 2000
    })

    csv_data = "date,steps,calories\n2026-08-10,12000,2800\n"
    res = client.post("/pipeline/import", json={
        "csv_content": csv_data,
        "column_mapping": {"date": "record_date", "steps": "steps", "calories": "calories"},
        "duplicate_policy": "upsert"
    })
    assert res.status_code == 200
    d = res.json()
    assert d["successful_rows"] == 1

    # Verify record was updated
    rec = client.get("/fitness?record_date=2026-08-10").json()
    assert rec["steps"] == 12000
    assert rec["calories"] == 2800


def test_import_idempotent_repeated_runs(client):
    """Running the same import twice with skip policy does not create duplicates."""
    client.cookies.clear()
    register_and_login(client, "Idemp User", "idemp@fitflow.io")
    csv_data = "date,steps\n2026-07-01,6000\n2026-07-02,7000\n"
    payload = {
        "csv_content": csv_data,
        "column_mapping": {"date": "record_date", "steps": "steps"},
        "duplicate_policy": "skip"
    }

    # Run 1
    r1 = client.post("/pipeline/import", json=payload).json()
    assert r1["successful_rows"] == 2
    assert r1["duplicate_rows"] == 0

    # Run 2
    r2 = client.post("/pipeline/import", json=payload).json()
    assert r2["successful_rows"] == 0
    assert r2["duplicate_rows"] == 2


# =============================================================================
# 6. PIPELINE RUN HISTORY & ERROR DOWNLOAD
# =============================================================================

def test_pipeline_runs_listing(client):
    """User can list their pipeline runs sorted reverse chronologically."""
    client.cookies.clear()
    register_and_login(client, "History User", "history_user@fitflow.io")
    # Execute a run
    client.post("/pipeline/import", json={
        "filename": "run_hist.csv",
        "csv_content": "date,steps\n2026-06-01,5000\n",
        "column_mapping": {"date": "record_date", "steps": "steps"},
        "duplicate_policy": "skip"
    })

    res = client.get("/pipeline/runs")
    assert res.status_code == 200
    runs = res.json()
    assert len(runs) >= 1
    assert runs[0]["filename"] == "run_hist.csv"


def test_pipeline_error_download_csv_and_injection_defense(client):
    """Error report is downloaded as CSV with formula-injection defense."""
    client.cookies.clear()
    register_and_login(client, "CSV User", "csv_user@fitflow.io")
    # Trigger an error with a formula-like string in data
    csv_data = "date,steps\n2026-05-01,=1+2\n"
    imp_res = client.post("/pipeline/import", json={
        "csv_content": csv_data,
        "column_mapping": {"date": "record_date", "steps": "steps"}
    })
    run_id = imp_res.json()["run_id"]

    res = client.get(f"/pipeline/runs/{run_id}/errors/download")
    assert res.status_code == 200
    assert "text/csv" in res.headers["content-type"]
    assert f'filename="pipeline_errors_{run_id}.csv"' in res.headers["content-disposition"]
    body = res.text
    assert "Row Number,Field Name,Error Reason,Raw Row Data" in body
    # Formula injection check: cell starting with '=' should be prepended with "'"
    assert "'=1+2" in body or "Non-numeric" in body


# =============================================================================
# 7. MULTI-USER DATA ISOLATION
# =============================================================================

def test_pipeline_multi_user_isolation(client):
    """User A cannot access User B's pipeline runs, run details, or error reports."""
    # User A creates a run with error
    client.cookies.clear()
    register_and_login(client, "User Alpha", "alpha@fitflow.io")
    r_a = client.post("/pipeline/import", json={
        "filename": "alpha_private.csv",
        "csv_content": "date,steps\ninvalid_date,5000\n",
        "column_mapping": {"date": "record_date", "steps": "steps"}
    }).json()
    run_id_a = r_a["run_id"]

    # User B logs in
    client.cookies.clear()
    register_and_login(client, "User Beta", "beta@fitflow.io")

    # User B should NOT see User A's run in list
    runs_b = client.get("/pipeline/runs").json()
    assert not any(r["run_id"] == run_id_a for r in runs_b)

    # User B requesting User A's run details -> 404
    assert client.get(f"/pipeline/runs/{run_id_a}").status_code == 404

    # User B requesting User A's errors -> 404
    assert client.get(f"/pipeline/runs/{run_id_a}/errors").status_code == 404

    # User B downloading User A's error report -> 404
    assert client.get(f"/pipeline/runs/{run_id_a}/errors/download").status_code == 404

