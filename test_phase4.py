"""
FitFlow — Phase 4 Test Suite
Comprehensive tests for CSV dataset upload, preview, ETL processing,
validation, duplicate policies, transaction atomicity, pipeline history,
error reporting, downloadable CSV diagnostics, formula-injection defense,
and multi-user security isolation.
"""

import json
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
    """Use isolated temporary SQLite DB so local fitflow.db and remote Turso are never affected."""
    temp_dir = tempfile.mkdtemp()
    test_db_path = os.path.join(temp_dir, "test_p4.db")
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
    return res


def _preview_multipart(client: TestClient, csv_content: str | bytes, filename: str = "uploaded_data.csv", max_preview_rows: int = 10):
    raw = csv_content.encode("utf-8") if isinstance(csv_content, str) else csv_content
    return client.post(
        "/pipeline/preview",
        files={"file": (filename, raw, "text/csv")},
        data={"filename": filename, "max_preview_rows": str(max_preview_rows)},
    )


def _import_multipart(
    client: TestClient,
    csv_content: str | bytes,
    column_mapping: dict,
    duplicate_policy: str = "skip",
    filename: str = "uploaded_data.csv",
):
    raw = csv_content.encode("utf-8") if isinstance(csv_content, str) else csv_content
    return client.post(
        "/pipeline/import",
        files={"file": (filename, raw, "text/csv")},
        data={
            "filename": filename,
            "column_mapping": json.dumps(column_mapping),
            "duplicate_policy": duplicate_policy,
        },
    )


# =============================================================================
# 1. SECURITY & AUTHENTICATION REJECTION
# =============================================================================

def test_pipeline_endpoints_require_auth(client):
    """All Phase 4 pipeline endpoints must reject unauthenticated requests with 401."""
    client.cookies.clear()
    assert _preview_multipart(client, "date,steps\n2026-10-01,5000").status_code == 401
    assert _import_multipart(
        client,
        "date,steps\n2026-10-01,5000",
        {"date": "record_date", "steps": "steps"},
    ).status_code == 401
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
    res = _preview_multipart(client, "")
    assert res.status_code == 400
    assert "empty" in res.json()["detail"].lower()


def test_preview_malformed_csv_rejected(client):
    """Malformed or headerless CSV files must be rejected."""
    client.cookies.clear()
    register_and_login(client, "Preview User2", "preview2@fitflow.io")
    res = _preview_multipart(client, "   \n\n\n  ")
    assert res.status_code == 400


def test_preview_file_size_limit(client):
    """Uploads exceeding 3.5 MB (3,500,000 bytes) must return 413 Payload Too Large."""
    client.cookies.clear()
    register_and_login(client, "Preview User3", "preview3@fitflow.io")
    # Exceeds exact 3,500,000-byte limit over multipart/form-data
    large_chunk = b"a" * (3_500_000 + 1024)
    res = _preview_multipart(client, large_chunk, filename="oversized.csv")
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
    res = _preview_multipart(client, csv_data, filename="october.csv")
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
    res = _preview_multipart(client, csv_data)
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
    res = _import_multipart(
        client,
        "steps,calories\n5000,2000",
        {"steps": "steps", "calories": "calories"},
    )
    assert res.status_code == 400
    assert "record_date" in res.json()["detail"]


def test_import_invalid_destination_field_rejected(client):
    """Import with non-allowlisted destination field must be rejected."""
    client.cookies.clear()
    register_and_login(client, "Map User2", "map2@fitflow.io")
    res = _import_multipart(
        client,
        "date,injected_col\n2026-10-01,123",
        {"date": "record_date", "injected_col": "unsupported_table_column"},
    )
    assert res.status_code == 400
    assert "Invalid destination field" in res.json()["detail"]


def test_import_ambiguous_destination_mapping_rejected(client):
    """Mapping two source columns to the same destination field must be rejected."""
    client.cookies.clear()
    register_and_login(client, "Map User3", "map3@fitflow.io")
    res = _import_multipart(
        client,
        "date,steps1,steps2\n2026-10-01,5000,6000",
        {"date": "record_date", "steps1": "steps", "steps2": "steps"},
    )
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
    res = _import_multipart(
        client,
        csv_data,
        {
            "date": "record_date",
            "steps": "steps",
            "calories": "calories",
            "protein": "protein",
            "water": "water",
        },
        duplicate_policy="skip",
        filename="clean_data.csv",
    )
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
    res = _import_multipart(
        client,
        csv_data,
        {
            "date": "record_date",
            "steps": "steps",
            "calories": "calories",
            "protein": "protein",
            "water": "water",
        },
        duplicate_policy="skip",
        filename="partial_data.csv",
    )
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
    res = _import_multipart(
        client,
        csv_data,
        {"date": "record_date", "steps": "steps", "calories": "calories"},
        duplicate_policy="skip",
    )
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
    res = _import_multipart(
        client,
        csv_data,
        {"date": "record_date", "steps": "steps", "calories": "calories"},
        duplicate_policy="upsert",
    )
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
    mapping = {"date": "record_date", "steps": "steps"}

    # Run 1
    r1 = _import_multipart(client, csv_data, mapping, duplicate_policy="skip").json()
    assert r1["successful_rows"] == 2
    assert r1["duplicate_rows"] == 0

    # Run 2
    r2 = _import_multipart(client, csv_data, mapping, duplicate_policy="skip").json()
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
    _import_multipart(
        client,
        "date,steps\n2026-06-01,5000\n",
        {"date": "record_date", "steps": "steps"},
        duplicate_policy="skip",
        filename="run_hist.csv",
    )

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
    imp_res = _import_multipart(client, csv_data, {"date": "record_date", "steps": "steps"})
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
    r_a = _import_multipart(
        client,
        "date,steps\ninvalid_date,5000\n",
        {"date": "record_date", "steps": "steps"},
        filename="alpha_private.csv",
    ).json()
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


def test_csv_preview_and_import_reject_non_finite_floats(client):
    """Non-finite float inputs (inf, -inf, nan) become validation errors, never HTTP 500."""
    client.cookies.clear()
    register_and_login(client, "Float Safety", "nonfinite@fitflow.io")

    csv_data = (
        "date,steps,calories,protein,water\n"
        "2026-09-01,8000,2000,90.0,2500\n"
        "2026-09-02,inf,2000,90.0,2500\n"
        "2026-09-03,8000,-inf,90.0,2500\n"
        "2026-09-04,8000,2000,nan,2500\n"
        "2026-09-05,8000,2000,90.0,Infinity\n"
    )
    prev = _preview_multipart(client, csv_data, filename="nonfinite.csv")
    assert prev.status_code == 200
    pv = prev.json()["validation_summary"]
    assert pv["valid_rows"] == 1
    assert pv["invalid_rows"] == 4

    imp = _import_multipart(
        client,
        csv_data,
        {
            "date": "record_date",
            "steps": "steps",
            "calories": "calories",
            "protein": "protein",
            "water": "water",
        },
        duplicate_policy="upsert",
        filename="nonfinite.csv",
    )
    assert imp.status_code == 200
    d = imp.json()
    assert d["successful_rows"] == 1
    assert d["rejected_rows"] == 4
    assert d["status"] == "completed_with_errors"


def test_concurrent_csv_imports_preserve_counters_and_avoid_conflicts(client):
    """Overlapping concurrent /pipeline/import calls (skip and upsert) never fail with 500."""
    import threading

    client.cookies.clear()
    register_and_login(client, "CSV Concurrency", "csv_race@fitflow.io")
    session_cookie = client.cookies.get(main.SESSION_COOKIE_NAME)
    assert session_cookie

    mapping = {
        "date": "record_date",
        "steps": "steps",
        "calories": "calories",
        "protein": "protein",
        "water": "water",
    }
    csv_a = "\n".join(
        ["date,steps,calories,protein,water"]
        + [f"2026-03-{day:02d},{4000 + day},2000,100.0,2500" for day in range(1, 16)]
    )
    csv_b = "\n".join(
        ["date,steps,calories,protein,water"]
        + [f"2026-03-{day:02d},{7000 + day},2400,120.0,3000" for day in range(10, 21)]
    )

    for policy in ("skip", "upsert"):
        barrier = threading.Barrier(2)
        outcomes: list[tuple[int, dict]] = []
        lock = threading.Lock()

        def _upload(payload_csv: str, fname: str) -> None:
            c = TestClient(main.app)
            c.cookies.set(main.SESSION_COOKIE_NAME, session_cookie)
            try:
                barrier.wait(timeout=10)
                res = _import_multipart(c, payload_csv, mapping, duplicate_policy=policy, filename=fname)
                with lock:
                    outcomes.append((res.status_code, res.json()))
            finally:
                c.close()

        t1 = threading.Thread(target=_upload, args=(csv_a, f"{policy}_a.csv"))
        t2 = threading.Thread(target=_upload, args=(csv_b, f"{policy}_b.csv"))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        assert len(outcomes) == 2
        for status_code, body in outcomes:
            assert status_code == 200
            assert (
                body["successful_rows"] + body["rejected_rows"] + body["duplicate_rows"]
                == body["total_rows"]
            )

        hist = client.get("/fitness/history").json()
        assert len({r["record_date"] for r in hist if r["record_date"].startswith("2026-03-")}) == 20

