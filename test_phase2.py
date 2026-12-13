"""
FitFlow — Automated Test Suite for Phase 2 Implementation
Validates all 14 required test scenarios from the project specification:
1. Register a new user successfully.
2. Reject registration with an existing email.
3. Reject invalid registration input.
4. Reject incorrect login credentials.
5. Log in with valid credentials.
6. Save fitness data while authenticated.
7. Fetch the authenticated user's fitness data.
8. Fetch fitness history.
9. Verify that an unauthenticated user cannot access protected endpoints.
10. Register a second user and verify that they cannot access the first user's records.
11. Log out and verify that the session no longer grants access.
12. Verify that existing Phase 1 functionality remains operational.
13. Verify that the dashboard and charts still load correctly (API data integrity).
14. Verify that the original database records have not been accidentally deleted.
"""

from datetime import date
import os
import shutil
import sqlite3
import sys
import tempfile

import pytest
from starlette.testclient import TestClient

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

import main


@pytest.fixture(scope="module", autouse=True)
def isolated_test_database():
    """
    Creates an isolated synthetic Phase 1 SQLite database in a temporary directory,
    runs the Phase 2-5 migration, and restores env/DB_NAME on teardown.
    Never reads, copies, or modifies the local fitflow.db or remote Turso DB.
    """
    temp_dir = tempfile.mkdtemp()
    test_db_path = os.path.join(temp_dir, "test_fitflow.db")

    # Seed synthetic Phase 1 table (without user_id) and legacy records to verify migration
    seed_conn = sqlite3.connect(test_db_path)
    try:
        seed_conn.execute("""
            CREATE TABLE fitness_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                record_date TEXT NOT NULL UNIQUE,
                steps INTEGER NOT NULL DEFAULT 0,
                calories INTEGER NOT NULL DEFAULT 0,
                protein REAL NOT NULL DEFAULT 0,
                water INTEGER NOT NULL DEFAULT 0
            )
        """)
        seed_conn.executemany(
            """
            INSERT INTO fitness_records (id, record_date, steps, calories, protein, water)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                (1, "2026-10-20", 8500, 2200, 95.0, 2500),
                (12, "2026-10-25", 10200, 2450, 110.0, 2900),
                (17, "2026-10-28", 7400, 1950, 82.5, 2100),
            ],
        )
        seed_conn.commit()
    finally:
        seed_conn.close()

    prev_url = os.environ.pop("TURSO_DATABASE_URL", None)
    prev_token = os.environ.pop("TURSO_AUTH_TOKEN", None)
    original_db = main.DB_NAME
    main.DB_NAME = test_db_path

    # Run initialization and migration on test DB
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


# -----------------------------------------------------------------------------
# Test Scenarios
# -----------------------------------------------------------------------------

def test_01_phase1_public_endpoints_operational(client):
    """Scenario 12: Verify that existing Phase 1 functionality remains operational."""
    # GET /api/info (moved from / when same-origin frontend serving was added)
    res_home = client.get("/api/info")
    assert res_home.status_code == 200
    assert res_home.json() == {
        "message": "Welcome to FitFlow Backend!",
        "status": "Running"
    }

    # GET /health
    res_health = client.get("/health")
    assert res_health.status_code == 200
    assert res_health.json() == {"status": "healthy"}


def test_02_register_new_user_success(client):
    """Scenario 1: Register a new user successfully."""
    payload = {
        "full_name": "Sarah Connor",
        "email": "sarah.connor@example.com",
        "password": "Password123!",
        "confirm_password": "Password123!"
    }
    res = client.post("/auth/register", json=payload)
    assert res.status_code == 201
    data = res.json()
    assert data["message"] == "User registered successfully"
    assert data["user"]["full_name"] == "Sarah Connor"
    assert data["user"]["email"] == "sarah.connor@example.com"
    assert "password" not in data["user"]
    assert "password_hash" not in data["user"]
    # Verify HttpOnly session cookie was issued
    assert "fitflow_session" in client.cookies


def test_03_reject_duplicate_email_registration(client):
    """Scenario 2: Reject registration with an existing email (case-insensitive)."""
    payload = {
        "full_name": "Sarah Duplicate",
        "email": "SARAH.CONNOR@example.com",
        "password": "Password123!",
        "confirm_password": "Password123!"
    }
    res = client.post("/auth/register", json=payload)
    assert res.status_code == 400
    assert "already exists" in res.json()["detail"].lower()


def test_04_reject_invalid_registration_inputs(client):
    """Scenario 3: Reject invalid registration input."""
    # 3a. Mismatched passwords
    res = client.post("/auth/register", json={
        "full_name": "John Doe",
        "email": "john.doe@example.com",
        "password": "Password123!",
        "confirm_password": "DifferentPassword!"
    })
    assert res.status_code == 422

    # 3b. Invalid email format
    res = client.post("/auth/register", json={
        "full_name": "John Doe",
        "email": "not-an-email-address",
        "password": "Password123!",
        "confirm_password": "Password123!"
    })
    assert res.status_code == 422

    # 3c. Password too short (< 8 chars)
    res = client.post("/auth/register", json={
        "full_name": "John Doe",
        "email": "john2@example.com",
        "password": "short",
        "confirm_password": "short"
    })
    assert res.status_code == 422

    # 3d. Blank full name
    res = client.post("/auth/register", json={
        "full_name": "   ",
        "email": "john3@example.com",
        "password": "Password123!",
        "confirm_password": "Password123!"
    })
    assert res.status_code == 422


def test_05_reject_incorrect_login_credentials(client):
    """Scenario 4: Reject incorrect login credentials."""
    # Wrong password
    res = client.post("/auth/login", json={
        "email": "sarah.connor@example.com",
        "password": "WrongPassword999"
    })
    assert res.status_code == 401
    assert "invalid email or password" in res.json()["detail"].lower()

    # Non-existent email
    res = client.post("/auth/login", json={
        "email": "nonexistent@example.com",
        "password": "SomePassword123!"
    })
    assert res.status_code == 401
    assert "invalid email or password" in res.json()["detail"].lower()


def test_06_login_valid_credentials(client):
    """Scenario 5: Log in with valid credentials."""
    # Clear cookies first to simulate fresh login
    client.cookies.clear()

    res = client.post("/auth/login", json={
        "email": "sarah.connor@example.com",
        "password": "Password123!"
    })
    assert res.status_code == 200
    data = res.json()
    assert data["message"] == "Login successful"
    assert data["user"]["email"] == "sarah.connor@example.com"
    assert "fitflow_session" in client.cookies

    # Check /auth/me returns this user
    res_me = client.get("/auth/me")
    assert res_me.status_code == 200
    assert res_me.json()["email"] == "sarah.connor@example.com"


def test_07_unauthenticated_access_rejected(client):
    """Scenario 9: Verify that an unauthenticated user cannot access protected endpoints."""
    unauth_client = TestClient(main.app)  # Fresh client without cookies

    # GET /auth/me
    assert unauth_client.get("/auth/me").status_code == 401
    # POST /auth/logout
    assert unauth_client.post("/auth/logout").status_code == 401
    # POST /fitness
    assert unauth_client.post("/fitness", json={
        "record_date": "2026-10-28",
        "steps": 5000,
        "calories": 2000,
        "protein": 75.0,
        "water": 2000
    }).status_code == 401
    # GET /fitness
    assert unauth_client.get("/fitness?record_date=2026-10-28").status_code == 401
    # GET /fitness/history
    assert unauth_client.get("/fitness/history").status_code == 401


def test_08_save_and_fetch_authenticated_fitness_data(client):
    """Scenarios 6 & 7: Save fitness data while authenticated and fetch user's record."""
    # Ensure Sarah is logged in
    client.post("/auth/login", json={
        "email": "sarah.connor@example.com",
        "password": "Password123!"
    })

    # Save data for 2026-11-01
    save_res = client.post("/fitness", json={
        "record_date": "2026-11-01",
        "steps": 10500,
        "calories": 2400,
        "protein": 115.5,
        "water": 2800
    })
    assert save_res.status_code == 200
    assert save_res.json()["message"] == "Fitness data saved successfully"

    # Fetch data for 2026-11-01
    get_res = client.get("/fitness?record_date=2026-11-01")
    assert get_res.status_code == 200
    d = get_res.json()
    assert d["record_date"] == "2026-11-01"
    assert d["steps"] == 10500
    assert d["calories"] == 2400
    assert d["protein"] == 115.5
    assert d["water"] == 2800

    # Fetch data for an unrecorded date -> should return 0-filled defaults
    empty_res = client.get("/fitness?record_date=2026-11-02")
    assert empty_res.status_code == 200
    empty_d = empty_res.json()
    assert empty_d["steps"] == 0
    assert empty_d["calories"] == 0
    assert empty_d["protein"] == 0
    assert empty_d["water"] == 0


def test_09_fetch_fitness_history_and_chart_data(client):
    """Scenarios 8 & 13: Fetch fitness history & ensure chart-consumable data structures."""
    # Save a second record for Sarah
    client.post("/fitness", json={
        "record_date": "2026-11-03",
        "steps": 12000,
        "calories": 2600,
        "protein": 130.0,
        "water": 3200
    })

    history_res = client.get("/fitness/history")
    assert history_res.status_code == 200
    history = history_res.json()
    assert isinstance(history, list)
    assert len(history) >= 2
    dates = [item["record_date"] for item in history]
    assert "2026-11-01" in dates
    assert "2026-11-03" in dates
    assert dates == sorted(dates)  # Sorted ASC for charts


def test_10_multi_user_data_isolation(client):
    """Scenario 10: Register a second user and verify that they cannot access the first user's records."""
    # Register John Connor
    john_res = client.post("/auth/register", json={
        "full_name": "John Connor",
        "email": "john.connor@example.com",
        "password": "Password456!",
        "confirm_password": "Password456!"
    })
    assert john_res.status_code == 201

    # John's session is now active in client cookies
    # John checks history: Sarah's records must NOT be visible to John!
    john_history = client.get("/fitness/history").json()
    john_dates = [item["record_date"] for item in john_history]
    assert "2026-11-01" not in john_dates
    assert "2026-11-03" not in john_dates
    assert len(john_history) == 0

    # John checks 2026-11-01: Must return 0s even though Sarah has a record on that date!
    john_day = client.get("/fitness?record_date=2026-11-01").json()
    assert john_day["steps"] == 0
    assert john_day["calories"] == 0

    # John logs a record on the same date (2026-11-01) with distinct numbers
    client.post("/fitness", json={
        "record_date": "2026-11-01",
        "steps": 5555,
        "calories": 1800,
        "protein": 50.0,
        "water": 1500
    })

    # Switch back to Sarah
    client.post("/auth/login", json={
        "email": "sarah.connor@example.com",
        "password": "Password123!"
    })

    # Sarah's record for 2026-11-01 must still have Sarah's numbers (10500 steps, not 5555)
    sarah_day = client.get("/fitness?record_date=2026-11-01").json()
    assert sarah_day["steps"] == 10500
    assert sarah_day["calories"] == 2400


def test_11_logout_invalidates_session(client):
    """Scenario 11: Log out and verify that the session no longer grants access."""
    # Currently logged in as Sarah
    logout_res = client.post("/auth/logout")
    assert logout_res.status_code == 200
    assert logout_res.json()["message"] == "Logged out successfully"

    # Now verify protected endpoints return 401
    assert client.get("/auth/me").status_code == 401
    assert client.get("/fitness/history").status_code == 401


def test_12_original_phase1_database_records_preserved():
    """Scenario 14: Verify that the original database records have not been accidentally deleted."""
    with main.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, user_id, record_date, steps, calories FROM fitness_records WHERE user_id IS NULL ORDER BY id ASC"
        )
        legacy_rows = cursor.fetchall()
        assert len(legacy_rows) == 3, f"Expected 3 legacy rows, got {len(legacy_rows)}"
        assert legacy_rows[0]["id"] == 1
        assert legacy_rows[0]["record_date"] == "2026-10-20"
        assert legacy_rows[1]["id"] == 12
        assert legacy_rows[1]["record_date"] == "2026-10-25"
        assert legacy_rows[2]["id"] == 17
        assert legacy_rows[2]["record_date"] == "2026-10-28"
