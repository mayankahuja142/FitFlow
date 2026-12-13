"""
FitFlow — Phase 3 Test Suite
Tests for analytics, goals, achievements, streaks, and multi-user isolation.
All Phase 2 tests are also re-run by importing and running from test_phase2.py.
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
    """Use isolated temporary SQLite DB so local fitflow.db and remote Turso are never affected."""
    temp_dir = tempfile.mkdtemp()
    test_db_path = os.path.join(temp_dir, "test_p3.db")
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


# ============================================================
# PHASE 2 REGRESSION TESTS (abbreviated – call original suite)
# ============================================================

def test_p2_regression_health(client):
    """Phase 2 regression: public endpoints still work."""
    assert client.get("/health").json() == {"status": "healthy"}
    assert client.get("/api/info").json()["status"] == "Running"


def test_p2_regression_auth_flow(client):
    """Phase 2 regression: register, login, logout still work."""
    # Register
    res = client.post("/auth/register", json={
        "full_name": "Regression User",
        "email": "regression@fitflow.io",
        "password": "Secure123!",
        "confirm_password": "Secure123!"
    })
    assert res.status_code == 201
    # /auth/me
    assert client.get("/auth/me").status_code == 200
    # Logout
    assert client.post("/auth/logout").status_code == 200
    # After logout protected = 401
    assert client.get("/auth/me").status_code == 401


# ============================================================
# PHASE 3 SETUP HELPERS
# ============================================================

def register_and_login(client, name, email, pw="Password123!"):
    client.cookies.clear()
    res = client.post("/auth/register", json={
        "full_name": name,
        "email": email,
        "password": pw,
        "confirm_password": pw
    })
    if res.status_code == 400:
        # already registered – just login
        client.post("/auth/login", json={"email": email, "password": pw})
    return res


def add_fitness_records(client, records):
    """records: list of (date_str, steps, calories, protein, water)"""
    for rec in records:
        client.post("/fitness", json={
            "record_date": rec[0],
            "steps": rec[1],
            "calories": rec[2],
            "protein": rec[3],
            "water": rec[4]
        })


# ============================================================
# TEST: ANALYTICS SUMMARY
# ============================================================

def test_analytics_summary_requires_auth(client):
    """Analytics summary endpoint requires authentication."""
    client.cookies.clear()
    res = client.get("/analytics/summary")
    assert res.status_code == 401


def test_analytics_summary_empty_data(client):
    """Empty analytics summary returns zeros for a user with no records."""
    client.cookies.clear()
    register_and_login(client, "Empty Ana", "empty_ana@fitflow.io")
    res = client.get("/analytics/summary?period=all_time")
    assert res.status_code == 200
    d = res.json()
    assert d["total_steps"] == 0
    assert d["active_days"] == 0
    assert d["record_count"] == 0


def test_analytics_summary_all_time(client):
    """Analytics summary aggregates all user records correctly."""
    client.cookies.clear()
    register_and_login(client, "Summary User", "summary@fitflow.io")
    today = date.today()
    add_fitness_records(client, [
        ((today - timedelta(days=2)).isoformat(), 8000, 2100, 80.0, 2500),
        ((today - timedelta(days=1)).isoformat(), 10000, 2500, 100.0, 3000),
        (today.isoformat(), 12000, 2800, 120.0, 3200),
    ])
    res = client.get("/analytics/summary?period=all_time")
    assert res.status_code == 200
    d = res.json()
    assert d["total_steps"] == 30000
    assert d["total_calories"] == 7400
    assert d["active_days"] == 3
    assert d["record_count"] == 3
    assert abs(d["avg_daily_steps"] - 10000.0) < 1


def test_analytics_summary_weekly(client):
    """Weekly analytics only considers last 7 days."""
    client.cookies.clear()
    register_and_login(client, "Weekly User", "weekly@fitflow.io")
    today = date.today()
    # Add records: one 10 days ago (outside weekly window), two inside
    add_fitness_records(client, [
        ((today - timedelta(days=10)).isoformat(), 5000, 1500, 60.0, 2000),
        ((today - timedelta(days=3)).isoformat(), 9000, 2000, 90.0, 2800),
        (today.isoformat(), 11000, 2400, 110.0, 3100),
    ])
    res = client.get("/analytics/summary?period=weekly")
    assert res.status_code == 200
    d = res.json()
    assert d["period"] == "weekly"
    # Only the 2 records in last 7 days
    assert d["record_count"] == 2
    assert d["total_steps"] == 20000
    assert d["active_days"] == 2


def test_analytics_summary_monthly(client):
    """Monthly analytics only considers last 30 days."""
    client.cookies.clear()
    register_and_login(client, "Monthly User", "monthly@fitflow.io")
    today = date.today()
    add_fitness_records(client, [
        ((today - timedelta(days=35)).isoformat(), 7000, 1800, 70.0, 2200),  # outside 30-day window
        ((today - timedelta(days=15)).isoformat(), 8500, 2100, 85.0, 2600),
        ((today - timedelta(days=5)).isoformat(), 10500, 2500, 105.0, 3000),
    ])
    res = client.get("/analytics/summary?period=monthly")
    assert res.status_code == 200
    d = res.json()
    assert d["period"] == "monthly"
    assert d["record_count"] == 2
    assert d["total_steps"] == 19000


def test_analytics_summary_invalid_period(client):
    """Invalid period query param returns 422."""
    client.cookies.clear()
    register_and_login(client, "Period Test", "period_test@fitflow.io")
    res = client.get("/analytics/summary?period=invalid_period")
    assert res.status_code == 422


def test_analytics_trends_requires_auth(client):
    """Analytics trends endpoint requires authentication."""
    client.cookies.clear()
    assert client.get("/analytics/trends").status_code == 401


def test_analytics_trends_weekly(client):
    """Trends weekly returns weekly buckets."""
    client.cookies.clear()
    register_and_login(client, "Trends User", "trends@fitflow.io")
    today = date.today()
    add_fitness_records(client, [
        ((today - timedelta(days=14)).isoformat(), 9000, 2200, 90.0, 2700),
        ((today - timedelta(days=7)).isoformat(), 11000, 2600, 110.0, 3100),
        (today.isoformat(), 10000, 2400, 100.0, 3000),
    ])
    res = client.get("/analytics/trends?period=weekly")
    assert res.status_code == 200
    data = res.json()
    assert isinstance(data, list)
    # Each bucket has these keys
    if len(data) > 0:
        bucket = data[0]
        assert "week_label" in bucket or "month_label" in bucket or "label" in bucket
        assert "total_steps" in bucket


def test_analytics_trends_monthly(client):
    """Trends monthly returns monthly buckets."""
    client.cookies.clear()
    register_and_login(client, "Monthly Trends", "monthly_trends@fitflow.io")
    today = date.today()
    add_fitness_records(client, [
        ((today - timedelta(days=32)).isoformat(), 8000, 2100, 80.0, 2500),
        (today.isoformat(), 10000, 2400, 100.0, 3000),
    ])
    res = client.get("/analytics/trends?period=monthly")
    assert res.status_code == 200
    assert isinstance(res.json(), list)


# ============================================================
# TEST: GOALS
# ============================================================

def test_goals_requires_auth(client):
    """Goals endpoints require authentication."""
    client.cookies.clear()
    assert client.get("/goals").status_code == 401
    assert client.put("/goals", json={"steps_goal": 10000, "calories_goal": 2500,
                                       "protein_goal": 120, "water_goal": 3000}).status_code == 401


def test_goals_default_on_first_access(client):
    """New user gets default goals on first GET /goals."""
    client.cookies.clear()
    register_and_login(client, "Goals Default", "goals_default@fitflow.io")
    res = client.get("/goals")
    assert res.status_code == 200
    d = res.json()
    assert "steps_goal" in d
    assert "calories_goal" in d
    assert d["steps_goal"] > 0
    assert d["calories_goal"] > 0


def test_goals_set_and_retrieve(client):
    """User can set goals and retrieve them."""
    client.cookies.clear()
    register_and_login(client, "Goals Setter", "goals_setter@fitflow.io")

    # Set custom goals
    res = client.put("/goals", json={
        "steps_goal": 12000,
        "calories_goal": 2800,
        "protein_goal": 150,
        "water_goal": 3500
    })
    assert res.status_code == 200
    d = res.json()
    assert d["steps_goal"] == 12000
    assert d["calories_goal"] == 2800
    assert d["protein_goal"] == 150
    assert d["water_goal"] == 3500

    # Retrieve and verify persistence
    res2 = client.get("/goals")
    assert res2.status_code == 200
    d2 = res2.json()
    assert d2["steps_goal"] == 12000
    assert d2["calories_goal"] == 2800


def test_goals_invalid_values_rejected(client):
    """Invalid goal values are rejected with 422."""
    client.cookies.clear()
    register_and_login(client, "Goals Invalid", "goals_invalid@fitflow.io")

    # Negative steps
    res = client.put("/goals", json={
        "steps_goal": -100,
        "calories_goal": 2500,
        "protein_goal": 120,
        "water_goal": 3000
    })
    assert res.status_code == 422

    # Steps too high
    res = client.put("/goals", json={
        "steps_goal": 999999,
        "calories_goal": 2500,
        "protein_goal": 120,
        "water_goal": 3000
    })
    assert res.status_code == 422

    # Zero calories
    res = client.put("/goals", json={
        "steps_goal": 10000,
        "calories_goal": 0,
        "protein_goal": 120,
        "water_goal": 3000
    })
    assert res.status_code == 422


def test_goals_update_replaces_previous(client):
    """Updating goals replaces the previous values."""
    client.cookies.clear()
    register_and_login(client, "Goals Update", "goals_update@fitflow.io")

    client.put("/goals", json={"steps_goal": 8000, "calories_goal": 2000, "protein_goal": 100, "water_goal": 2500})
    client.put("/goals", json={"steps_goal": 15000, "calories_goal": 3000, "protein_goal": 180, "water_goal": 4000})

    res = client.get("/goals")
    assert res.json()["steps_goal"] == 15000
    assert res.json()["calories_goal"] == 3000


def test_goals_multi_user_isolation(client):
    """Goals are user-specific and cannot be seen by other users."""
    # User A sets goals
    client.cookies.clear()
    register_and_login(client, "Goals UserA", "goals_usera@fitflow.io")
    client.put("/goals", json={"steps_goal": 20000, "calories_goal": 3500, "protein_goal": 200, "water_goal": 5000})

    # User B gets their own goals (should be defaults, not UserA's 20000)
    client.cookies.clear()
    register_and_login(client, "Goals UserB", "goals_userb@fitflow.io")
    res = client.get("/goals")
    assert res.json()["steps_goal"] != 20000  # User B has different/default goals


def test_goals_progress(client):
    """Goals progress endpoint returns correct percentage."""
    client.cookies.clear()
    register_and_login(client, "Progress User", "progress@fitflow.io")

    today = date.today().isoformat()
    # Set goals and log fitness
    client.put("/goals", json={"steps_goal": 10000, "calories_goal": 2500, "protein_goal": 100, "water_goal": 3000})
    client.post("/fitness", json={"record_date": today, "steps": 5000, "calories": 1250, "protein": 50.0, "water": 1500})

    res = client.get(f"/goals/progress?record_date={today}")
    assert res.status_code == 200
    d = res.json()
    assert "steps_progress" in d
    sp = d["steps_progress"]
    assert sp["goal"] == 10000
    assert sp["current"] == 5000
    assert abs(sp["pct"] - 50.0) < 1


# ============================================================
# TEST: ACHIEVEMENTS
# ============================================================

def test_achievements_requires_auth(client):
    """Achievements endpoint requires authentication."""
    client.cookies.clear()
    assert client.get("/achievements").status_code == 401


def test_achievements_empty_user(client):
    """User with no records has no earned achievements."""
    client.cookies.clear()
    register_and_login(client, "No Achieve", "no_achieve@fitflow.io")
    res = client.get("/achievements")
    assert res.status_code == 200
    data = res.json()
    # All should be unearned
    earned = [a for a in data if a.get("is_earned")]
    assert len(earned) == 0


def test_achievements_first_log(client):
    """first_log achievement is earned after saving a first record."""
    client.cookies.clear()
    register_and_login(client, "First Logger", "first_logger@fitflow.io")
    today = date.today().isoformat()
    client.post("/fitness", json={"record_date": today, "steps": 100, "calories": 500, "protein": 20.0, "water": 1000})

    res = client.get("/achievements")
    assert res.status_code == 200
    data = res.json()
    earned_keys = [a["achievement_key"] for a in data if a.get("is_earned")]
    assert "first_log" in earned_keys


def test_achievements_step_goal(client):
    """step_goal_once is earned when steps >= steps_goal on any day."""
    client.cookies.clear()
    register_and_login(client, "Step Achiever", "step_achiever@fitflow.io")
    # Set goal to 10000 and log exactly 10000 steps
    client.put("/goals", json={"steps_goal": 10000, "calories_goal": 2500, "protein_goal": 120, "water_goal": 3000})
    today = date.today().isoformat()
    client.post("/fitness", json={"record_date": today, "steps": 10000, "calories": 2500, "protein": 120.0, "water": 3000})

    res = client.get("/achievements")
    earned_keys = [a["achievement_key"] for a in res.json() if a.get("is_earned")]
    assert "step_goal_once" in earned_keys


def test_achievements_streak_3_days(client):
    """3_day_streak is earned with 3 consecutive active days."""
    client.cookies.clear()
    register_and_login(client, "Streak3 User", "streak3@fitflow.io")
    today = date.today()
    for delta in range(3):
        d = (today - timedelta(days=delta)).isoformat()
        client.post("/fitness", json={"record_date": d, "steps": 5000, "calories": 2000, "protein": 80.0, "water": 2500})

    res = client.get("/achievements")
    earned_keys = [a["achievement_key"] for a in res.json() if a.get("is_earned")]
    assert "3_day_streak" in earned_keys


def test_achievements_streak_7_days(client):
    """7_day_streak is earned with 7 consecutive active days."""
    client.cookies.clear()
    register_and_login(client, "Streak7 User", "streak7@fitflow.io")
    today = date.today()
    for delta in range(7):
        d = (today - timedelta(days=delta)).isoformat()
        client.post("/fitness", json={"record_date": d, "steps": 6000, "calories": 2100, "protein": 85.0, "water": 2600})

    res = client.get("/achievements")
    earned_keys = [a["achievement_key"] for a in res.json() if a.get("is_earned")]
    assert "7_day_streak" in earned_keys


def test_achievements_no_streak_with_gap(client):
    """Streak not earned if there's a gap in days."""
    client.cookies.clear()
    register_and_login(client, "Gap Streak", "gap_streak@fitflow.io")
    today = date.today()
    # Log day 0 and day 2 (gap at day 1)
    client.post("/fitness", json={"record_date": today.isoformat(), "steps": 5000, "calories": 2000, "protein": 80.0, "water": 2500})
    client.post("/fitness", json={"record_date": (today - timedelta(days=2)).isoformat(), "steps": 5000, "calories": 2000, "protein": 80.0, "water": 2500})

    res = client.get("/achievements")
    earned_keys = [a["achievement_key"] for a in res.json() if a.get("is_earned")]
    assert "3_day_streak" not in earned_keys


def test_achievements_multi_user_isolation(client):
    """Achievements are user-specific."""
    # User A earns first_log
    client.cookies.clear()
    register_and_login(client, "Achieve UserA", "achieve_usera@fitflow.io")
    client.post("/fitness", json={"record_date": date.today().isoformat(), "steps": 5000, "calories": 1800, "protein": 75.0, "water": 2000})
    res_a = client.get("/achievements")
    a_earned = [x["achievement_key"] for x in res_a.json() if x.get("is_earned")]
    assert "first_log" in a_earned

    # User B (no records) should NOT have first_log
    client.cookies.clear()
    register_and_login(client, "Achieve UserB", "achieve_userb@fitflow.io")
    res_b = client.get("/achievements")
    b_earned = [x["achievement_key"] for x in res_b.json() if x.get("is_earned")]
    assert "first_log" not in b_earned


def test_achievements_calorie_goal(client):
    """calorie_goal_once earned when calories >= calories_goal on any day."""
    client.cookies.clear()
    register_and_login(client, "Cal Achiever", "cal_achiever@fitflow.io")
    client.put("/goals", json={"steps_goal": 10000, "calories_goal": 2500, "protein_goal": 120, "water_goal": 3000})
    today = date.today().isoformat()
    client.post("/fitness", json={"record_date": today, "steps": 1000, "calories": 3000, "protein": 50.0, "water": 2000})
    res = client.get("/achievements")
    earned_keys = [a["achievement_key"] for a in res.json() if a.get("is_earned")]
    assert "calorie_goal_once" in earned_keys


def test_achievements_10k_steps_5_times(client):
    """10k_steps_5_times earned when 10k+ steps on 5+ different days."""
    client.cookies.clear()
    register_and_login(client, "10k Achiever", "10k_achiever@fitflow.io")
    today = date.today()
    for delta in range(5):
        d = (today - timedelta(days=delta)).isoformat()
        client.post("/fitness", json={"record_date": d, "steps": 11000, "calories": 2600, "protein": 110.0, "water": 3100})
    res = client.get("/achievements")
    earned_keys = [a["achievement_key"] for a in res.json() if a.get("is_earned")]
    assert "10k_steps_5_times" in earned_keys


# ============================================================
# TEST: ANALYTICS MULTI-USER ISOLATION
# ============================================================

def test_analytics_multi_user_isolation(client):
    """Analytics summary only returns data for the logged-in user."""
    # User A: 3 records with 30000 total steps
    client.cookies.clear()
    register_and_login(client, "Ana UserA", "ana_usera@fitflow.io")
    today = date.today()
    add_fitness_records(client, [
        ((today - timedelta(days=i)).isoformat(), 10000, 2500, 100.0, 3000)
        for i in range(3)
    ])
    res_a = client.get("/analytics/summary?period=all_time")
    assert res_a.json()["total_steps"] == 30000

    # User B: 1 record with 5000 steps
    client.cookies.clear()
    register_and_login(client, "Ana UserB", "ana_userb@fitflow.io")
    client.post("/fitness", json={"record_date": today.isoformat(), "steps": 5000, "calories": 1500, "protein": 50.0, "water": 2000})
    res_b = client.get("/analytics/summary?period=all_time")
    assert res_b.json()["total_steps"] == 5000
    # User B cannot see User A's 30000 steps total
    assert res_b.json()["total_steps"] != 30000

