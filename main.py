"""
FitFlow — FastAPI Backend Service
Phase 2: Authentication & User-Specific Fitness Tracking
"""

import asyncio
import csv
from datetime import date, datetime, timedelta, timezone
import io
import json
import math
from pathlib import Path
import re
import secrets
import sqlite3
import statistics
from typing import Any, Dict, List, Literal, Optional, Set, Tuple
import uuid

import bcrypt
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator

app = FastAPI(
    title="FitFlow API",
    description="Fitness Analytics, Automated ETL Pipeline & Data Quality Monitoring",
    version="5.0.0"
)

# -----------------------------------------------------------------------------
# CORS Configuration
# -----------------------------------------------------------------------------
ALLOWED_ORIGINS = [
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://127.0.0.1:8001",
    "http://localhost:8001",
    "http://127.0.0.1:8002",
    "http://localhost:8002",
    "http://127.0.0.1:5500",
    "http://localhost:5500",
    "http://127.0.0.1:3000",
    "http://localhost:3000",
    "http://127.0.0.1:8080",
    "http://localhost:8080",
    "null",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# -----------------------------------------------------------------------------
# Database Setup & Migration
# -----------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
DB_NAME = str(BASE_DIR / "fitflow.db")

SESSION_COOKIE_NAME = "fitflow_session"
SESSION_DURATION_DAYS = 7


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_and_migrate_database():
    """
    Initializes tables and performs non-destructive schema migrations.
    Preserves all existing Phase 1 unowned records intact with user_id = NULL.
    """
    with get_connection() as conn:
        cursor = conn.cursor()

        # 1. Users table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);")

        # 2. Server-managed Sessions table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);")

        # 3. Fitness records table check
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='fitness_records';")
        has_fitness_records = cursor.fetchone() is not None

        if not has_fitness_records:
            cursor.execute("""
                CREATE TABLE fitness_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                    record_date TEXT NOT NULL,
                    steps INTEGER NOT NULL DEFAULT 0,
                    calories INTEGER NOT NULL DEFAULT 0,
                    protein REAL NOT NULL DEFAULT 0,
                    water INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(user_id, record_date)
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_fitness_records_user_date ON fitness_records(user_id, record_date);")
        else:
            # Check if user_id column exists
            cursor.execute("PRAGMA table_info(fitness_records);")
            columns = [row["name"] for row in cursor.fetchall()]
            if "user_id" not in columns:
                # Safe table migration:
                # 1. Rename existing table
                cursor.execute("ALTER TABLE fitness_records RENAME TO fitness_records_phase1_backup;")
                # 2. Create new table with user_id and UNIQUE(user_id, record_date)
                cursor.execute("""
                    CREATE TABLE fitness_records (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                        record_date TEXT NOT NULL,
                        steps INTEGER NOT NULL DEFAULT 0,
                        calories INTEGER NOT NULL DEFAULT 0,
                        protein REAL NOT NULL DEFAULT 0,
                        water INTEGER NOT NULL DEFAULT 0,
                        UNIQUE(user_id, record_date)
                    )
                """)
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_fitness_records_user_date ON fitness_records(user_id, record_date);")
                # 3. Copy old records preserving IDs and data; user_id remains NULL (unowned legacy data)
                cursor.execute("""
                    INSERT INTO fitness_records (id, user_id, record_date, steps, calories, protein, water)
                    SELECT id, NULL, record_date, steps, calories, protein, water
                    FROM fitness_records_phase1_backup;
                """)
                # 4. Drop temporary table
                cursor.execute("DROP TABLE fitness_records_phase1_backup;")
                conn.commit()

        # 4. User goals table (Phase 3)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_goals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                steps_goal INTEGER NOT NULL DEFAULT 10000,
                calories_goal INTEGER NOT NULL DEFAULT 2500,
                protein_goal REAL NOT NULL DEFAULT 120,
                water_goal INTEGER NOT NULL DEFAULT 3000,
                updated_at TEXT NOT NULL DEFAULT (datetime('now')),
                UNIQUE(user_id)
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_user_goals_user_id ON user_goals(user_id);")

        # 5. User achievements table (Phase 3)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_achievements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                achievement_key TEXT NOT NULL,
                achievement_name TEXT NOT NULL,
                description TEXT NOT NULL,
                achieved_at TEXT NOT NULL,
                UNIQUE(user_id, achievement_key)
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_user_achievements_user_id ON user_achievements(user_id);")

        # 6. Pipeline Runs table (Phase 4)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS pipeline_runs (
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
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_pipeline_runs_user_id ON pipeline_runs(user_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_pipeline_runs_run_id ON pipeline_runs(run_id);")

        # 7. Pipeline Run Errors table (Phase 4)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS pipeline_run_errors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL REFERENCES pipeline_runs(run_id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                row_number INTEGER NOT NULL,
                field_name TEXT,
                error_reason TEXT NOT NULL,
                raw_data TEXT
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_pipeline_run_errors_run_id ON pipeline_run_errors(run_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_pipeline_run_errors_user_id ON pipeline_run_errors(user_id);")

        # ---------------------------------------------------------------------
        # Phase 5: Automated ETL, Scheduling & Data Quality Tables & Columns
        # ---------------------------------------------------------------------
        # Check and safely add telemetry columns to pipeline_runs
        cursor.execute("PRAGMA table_info(pipeline_runs);")
        existing_cols = {row["name"] for row in cursor.fetchall()}
        new_cols = {
            "trigger_type": "TEXT DEFAULT 'csv_import'",
            "duration_ms": "INTEGER DEFAULT 0",
            "quality_score": "REAL DEFAULT 100.0",
            "warning_count": "INTEGER DEFAULT 0",
            "records_examined": "INTEGER DEFAULT 0",
            "records_valid": "INTEGER DEFAULT 0",
            "records_invalid": "INTEGER DEFAULT 0",
            "records_inserted": "INTEGER DEFAULT 0",
            "records_updated": "INTEGER DEFAULT 0",
            "records_skipped": "INTEGER DEFAULT 0",
        }
        for col_name, col_type in new_cols.items():
            if col_name not in existing_cols:
                cursor.execute(f"ALTER TABLE pipeline_runs ADD COLUMN {col_name} {col_type};")

        # 8. Scheduler Config table (Phase 5)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scheduler_config (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
                enabled INTEGER NOT NULL DEFAULT 0,
                interval_minutes INTEGER NOT NULL DEFAULT 60,
                last_run_at TEXT,
                next_run_at TEXT,
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scheduler_config_user_id ON scheduler_config(user_id);")

        # 9. Data Quality Reports table (Phase 5)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS data_quality_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                run_id TEXT,
                quality_score REAL NOT NULL,
                total_records INTEGER NOT NULL,
                valid_records INTEGER NOT NULL,
                error_count INTEGER NOT NULL,
                warning_count INTEGER NOT NULL,
                completeness_score REAL NOT NULL,
                validity_score REAL NOT NULL,
                consistency_score REAL NOT NULL,
                uniqueness_score REAL NOT NULL,
                details_json TEXT,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_data_quality_reports_user_id ON data_quality_reports(user_id);")

        # 10. Detected Anomalies table (Phase 5)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS detected_anomalies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                record_date TEXT NOT NULL,
                metric TEXT NOT NULL,
                value REAL NOT NULL,
                baseline_mean REAL,
                baseline_std REAL,
                method TEXT NOT NULL,
                severity TEXT NOT NULL,
                explanation TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_detected_anomalies_user_id ON detected_anomalies(user_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_detected_anomalies_date ON detected_anomalies(record_date);")


# Run initialization on import
init_and_migrate_database()


# -----------------------------------------------------------------------------
# Password & Session Helpers
# -----------------------------------------------------------------------------
def hash_password(password: str) -> str:
    """Hashes a password with bcrypt using 12 rounds of salting."""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifies a plain password against the stored bcrypt hash."""
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


def create_session(conn: sqlite3.Connection, user_id: int) -> str:
    """Creates a server-side session stored in the database."""
    session_id = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=SESSION_DURATION_DAYS)

    conn.execute(
        """
        INSERT INTO sessions (session_id, user_id, created_at, expires_at)
        VALUES (?, ?, ?, ?)
        """,
        (session_id, user_id, now.isoformat(), expires_at.isoformat())
    )
    return session_id


def delete_session(conn: sqlite3.Connection, session_id: str):
    """Deletes a session from the database."""
    conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))


def set_auth_cookie(response: Response, session_id: str, request: Request = None):
    """Sets secure HttpOnly session cookie."""
    is_secure = False
    if request and request.url.scheme == "https":
        is_secure = True

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session_id,
        httponly=True,
        samesite="lax",
        secure=is_secure,
        max_age=SESSION_DURATION_DAYS * 86400,
        path="/"
    )


def clear_auth_cookie(response: Response):
    """Clears the HttpOnly session cookie."""
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax"
    )


# -----------------------------------------------------------------------------
# Authentication Dependency
# -----------------------------------------------------------------------------
async def get_current_user(request: Request) -> Dict[str, Any]:
    """
    Dependency that derives the authenticated user from the server-managed session.
    Checks HttpOnly cookie first, then Authorization Bearer header or X-Session-ID.
    Returns the user dict if valid; raises HTTP 401 otherwise.
    """
    session_id = request.cookies.get(SESSION_COOKIE_NAME)

    if not session_id:
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            session_id = auth_header.split(" ", 1)[1].strip()
        elif request.headers.get("X-Session-ID"):
            session_id = request.headers.get("X-Session-ID").strip()

    if not session_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"}
        )

    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT s.session_id, s.expires_at, u.id, u.full_name, u.email, u.created_at
            FROM sessions s
            JOIN users u ON s.user_id = u.id
            WHERE s.session_id = ?
            """,
            (session_id,)
        ).fetchone()

        if not row:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired session",
                headers={"WWW-Authenticate": "Bearer"}
            )

        # Check expiration
        expires_at_str = row["expires_at"]
        try:
            expires_at = datetime.fromisoformat(expires_at_str)
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) > expires_at:
                delete_session(conn, session_id)
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Session expired. Please log in again.",
                    headers={"WWW-Authenticate": "Bearer"}
                )
        except (ValueError, TypeError):
            delete_session(conn, session_id)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid session timestamp",
                headers={"WWW-Authenticate": "Bearer"}
            )

        return {
            "id": row["id"],
            "full_name": row["full_name"],
            "email": row["email"],
            "created_at": row["created_at"],
            "session_id": row["session_id"]
        }


# -----------------------------------------------------------------------------
# Pydantic Schemas
# -----------------------------------------------------------------------------
class UserRegister(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100, description="User's full name")
    email: EmailStr = Field(..., description="Valid unique email address")
    password: str = Field(..., min_length=8, max_length=72, description="Password (8-72 characters)")
    confirm_password: str = Field(..., description="Password confirmation matching password")

    @field_validator("full_name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        clean = v.strip()
        if len(clean) < 2:
            raise ValueError("Full name must contain at least 2 characters")
        return clean

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: str) -> str:
        return v.strip().lower()

    @model_validator(mode="after")
    def check_passwords_match(self) -> "UserRegister":
        if self.password != self.confirm_password:
            raise ValueError("Passwords do not match")
        return self


class UserLogin(BaseModel):
    email: EmailStr = Field(..., description="Registered email address")
    password: str = Field(..., min_length=1, description="Account password")

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: str) -> str:
        return v.strip().lower()


class UserPublic(BaseModel):
    id: int
    full_name: str
    email: str
    created_at: str


class AuthResponse(BaseModel):
    message: str
    user: UserPublic


class FitnessData(BaseModel):
    record_date: date = Field(default_factory=date.today)
    steps: int = Field(ge=0, le=200000)
    calories: int = Field(ge=0, le=20000)
    protein: float = Field(ge=0, le=1000)
    water: int = Field(ge=0, le=20000)


# -----------------------------------------------------------------------------
# Public & System Endpoints (Phase 1 Preserved)
# -----------------------------------------------------------------------------
@app.get("/")
def home():
    return {
        "message": "Welcome to FitFlow Backend!",
        "status": "Running"
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


# -----------------------------------------------------------------------------
# Authentication Endpoints (Phase 2)
# -----------------------------------------------------------------------------
@app.post("/auth/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def register(data: UserRegister, response: Response, request: Request):
    """
    Registers a new user, hashes password securely with bcrypt,
    creates a server-managed session, and sets an HttpOnly cookie.
    """
    with get_connection() as conn:
        # Check if email is already taken (case-insensitive)
        existing = conn.execute(
            "SELECT id FROM users WHERE email = ? COLLATE NOCASE",
            (data.email,)
        ).fetchone()

        if existing:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="An account with this email address already exists"
            )

        pwd_hash = hash_password(data.password)
        now_str = datetime.now(timezone.utc).isoformat()

        cursor = conn.execute(
            """
            INSERT INTO users (full_name, email, password_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (data.full_name, data.email, pwd_hash, now_str)
        )
        user_id = cursor.lastrowid

        # Automatically start an authenticated session
        session_id = create_session(conn, user_id)
        set_auth_cookie(response, session_id, request)

        return {
            "message": "User registered successfully",
            "user": {
                "id": user_id,
                "full_name": data.full_name,
                "email": data.email,
                "created_at": now_str
            }
        }


@app.post("/auth/login", response_model=AuthResponse)
def login(data: UserLogin, response: Response, request: Request):
    """
    Authenticates user credentials against bcrypt hash,
    establishes a server-managed session, and sets HttpOnly cookie.
    """
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id, full_name, email, password_hash, created_at FROM users WHERE email = ? COLLATE NOCASE",
            (data.email,)
        ).fetchone()

        if not row or not verify_password(data.password, row["password_hash"]):
            # Clear generic error without revealing existence of user
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password"
            )

        session_id = create_session(conn, row["id"])
        set_auth_cookie(response, session_id, request)

        return {
            "message": "Login successful",
            "user": {
                "id": row["id"],
                "full_name": row["full_name"],
                "email": row["email"],
                "created_at": row["created_at"]
            }
        }


@app.post("/auth/logout")
def logout(response: Response, current_user: Dict[str, Any] = Depends(get_current_user)):
    """
    Invalidates the active session in the database and clears the auth cookie.
    """
    with get_connection() as conn:
        delete_session(conn, current_user["session_id"])

    clear_auth_cookie(response)
    return {"message": "Logged out successfully"}


@app.get("/auth/me", response_model=UserPublic)
def get_me(current_user: Dict[str, Any] = Depends(get_current_user)):
    """
    Returns current authenticated user profile.
    """
    return {
        "id": current_user["id"],
        "full_name": current_user["full_name"],
        "email": current_user["email"],
        "created_at": current_user["created_at"]
    }


# -----------------------------------------------------------------------------
# User-Specific Fitness Endpoints (Phase 2 Protected)
# -----------------------------------------------------------------------------
@app.post("/fitness")
def save_fitness(
    data: FitnessData,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """
    Saves or updates daily fitness record strictly for the authenticated user.
    Uses UPSERT on (user_id, record_date).
    """
    user_id = current_user["id"]
    date_str = data.record_date.isoformat()

    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO fitness_records
            (user_id, record_date, steps, calories, protein, water)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, record_date) DO UPDATE SET
                steps = excluded.steps,
                calories = excluded.calories,
                protein = excluded.protein,
                water = excluded.water
            """,
            (
                user_id,
                date_str,
                data.steps,
                data.calories,
                data.protein,
                data.water
            )
        )

    return {"message": "Fitness data saved successfully"}


@app.get("/fitness")
def get_fitness(
    record_date: date = date.today(),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """
    Returns fitness record for the authenticated user on the requested date.
    Returns 0-valued record if no log exists for this date.
    """
    user_id = current_user["id"]
    date_str = record_date.isoformat()

    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT id, user_id, record_date, steps, calories, protein, water
            FROM fitness_records
            WHERE user_id = ? AND record_date = ?
            """,
            (user_id, date_str)
        ).fetchone()

    if row is None:
        return {
            "record_date": date_str,
            "steps": 0,
            "calories": 0,
            "protein": 0,
            "water": 0
        }

    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "record_date": row["record_date"],
        "steps": row["steps"],
        "calories": row["calories"],
        "protein": row["protein"],
        "water": row["water"]
    }


@app.get("/fitness/history")
def get_fitness_history(
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """
    Returns complete historical records for the authenticated user only.
    Sorted in chronological order (record_date ASC).
    """
    user_id = current_user["id"]

    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, user_id, record_date, steps, calories, protein, water
            FROM fitness_records
            WHERE user_id = ?
            ORDER BY record_date ASC
            """,
            (user_id,)
        ).fetchall()

    return [
        {
            "id": row["id"],
            "user_id": row["user_id"],
            "record_date": row["record_date"],
            "steps": row["steps"],
            "calories": row["calories"],
            "protein": row["protein"],
            "water": row["water"]
        }
        for row in rows
    ]



# =============================================================================
# PHASE 3 — Goals, Analytics & Achievements
# =============================================================================

# -----------------------------------------------------------------------------
# Phase 3 Pydantic Schemas
# -----------------------------------------------------------------------------

class GoalsUpdate(BaseModel):
    steps_goal: int = Field(default=10000, ge=100, le=100000)
    calories_goal: int = Field(default=2500, ge=100, le=10000)
    protein_goal: float = Field(default=120.0, ge=10, le=500)
    water_goal: int = Field(default=3000, ge=100, le=10000)


class GoalsResponse(BaseModel):
    id: Optional[int] = None
    user_id: int
    steps_goal: int
    calories_goal: int
    protein_goal: float
    water_goal: int
    updated_at: str


class ProgressItem(BaseModel):
    goal: float
    current: float
    pct: float
    remaining: float


class GoalsProgressResponse(BaseModel):
    record_date: str
    steps_progress: ProgressItem
    calories_progress: ProgressItem
    protein_progress: ProgressItem
    water_progress: ProgressItem


# -----------------------------------------------------------------------------
# Helper: get user goals (or defaults)
# -----------------------------------------------------------------------------
def _get_user_goals(conn: sqlite3.Connection, user_id: int) -> Dict[str, Any]:
    row = conn.execute(
        "SELECT * FROM user_goals WHERE user_id = ?", (user_id,)
    ).fetchone()
    if row:
        return dict(row)
    # Return in-memory defaults (not persisted)
    return {
        "id": None,
        "user_id": user_id,
        "steps_goal": 10000,
        "calories_goal": 2500,
        "protein_goal": 120.0,
        "water_goal": 3000,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }


# -----------------------------------------------------------------------------
# Helper: compute consecutive-day streaks from sorted date strings
# -----------------------------------------------------------------------------
def _compute_streak(active_dates: List[str]) -> int:
    """Return the longest consecutive-day streak from a sorted list of ISO date strings."""
    if not active_dates:
        return 0
    dates = sorted(set(active_dates))
    max_streak = 1
    cur_streak = 1
    for i in range(1, len(dates)):
        prev = datetime.strptime(dates[i - 1], "%Y-%m-%d").date()
        curr = datetime.strptime(dates[i], "%Y-%m-%d").date()
        if (curr - prev).days == 1:
            cur_streak += 1
            max_streak = max(max_streak, cur_streak)
        else:
            cur_streak = 1
    return max_streak


# -----------------------------------------------------------------------------
# Analytics: Summary
# -----------------------------------------------------------------------------
@app.get("/analytics/summary")
def analytics_summary(
    period: Literal["weekly", "monthly", "all_time"] = "weekly",
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Returns aggregated fitness summary for the authenticated user.
    period: weekly (last 7 days) | monthly (last 30 days) | all_time
    Also returns previous-period values for comparison.
    """
    user_id = current_user["id"]
    today = date.today()

    if period == "weekly":
        days = 7
    elif period == "monthly":
        days = 30
    else:
        days = None  # all_time

    with get_connection() as conn:
        # ---- Current period ----
        if days is not None:
            # Include today and the preceding (days-1) days → exactly `days` calendar days
            date_from = (today - timedelta(days=days - 1)).isoformat()
            date_to = today.isoformat()
            rows = conn.execute(
                """
                SELECT record_date, steps, calories, protein, water
                FROM fitness_records
                WHERE user_id = ? AND record_date >= ? AND record_date <= ?
                ORDER BY record_date ASC
                """,
                (user_id, date_from, date_to),
            ).fetchall()

            # ---- Previous period ----
            prev_date_from = (today - timedelta(days=2 * days - 1)).isoformat()
            prev_date_to = (today - timedelta(days=days)).isoformat()
            prev_rows = conn.execute(
                """
                SELECT record_date, steps, calories, protein, water
                FROM fitness_records
                WHERE user_id = ? AND record_date >= ? AND record_date <= ?
                """,
                (user_id, prev_date_from, prev_date_to),
            ).fetchall()
        else:
            all_rows = conn.execute(
                """
                SELECT record_date, steps, calories, protein, water
                FROM fitness_records
                WHERE user_id = ?
                ORDER BY record_date ASC
                """,
                (user_id,),
            ).fetchall()
            rows = all_rows
            prev_rows = []
            date_from = rows[0]["record_date"] if rows else today.isoformat()
            date_to = rows[-1]["record_date"] if rows else today.isoformat()

    def _aggregate(record_rows):
        total_steps = sum(r["steps"] for r in record_rows)
        total_calories = sum(r["calories"] for r in record_rows)
        total_protein = sum(r["protein"] for r in record_rows)
        total_water = sum(r["water"] for r in record_rows)
        active = [r for r in record_rows if r["steps"] > 0]
        active_days = len(active)
        count = len(record_rows)
        avg_steps = round(total_steps / active_days, 2) if active_days else 0
        avg_calories = round(total_calories / active_days, 2) if active_days else 0
        return {
            "total_steps": total_steps,
            "total_calories": total_calories,
            "total_protein": round(total_protein, 2),
            "total_water": total_water,
            "active_days": active_days,
            "avg_daily_steps": avg_steps,
            "avg_daily_calories": avg_calories,
            "record_count": count,
        }

    current_agg = _aggregate(rows)
    prev_agg = _aggregate(prev_rows)

    return {
        "period": period,
        "date_from": date_from if days is None else (today - timedelta(days=days - 1)).isoformat(),
        "date_to": today.isoformat(),
        **current_agg,
        "prev_total_steps": prev_agg["total_steps"],
        "prev_total_calories": prev_agg["total_calories"],
        "prev_active_days": prev_agg["active_days"],
    }


# -----------------------------------------------------------------------------
# Analytics: Trends
# -----------------------------------------------------------------------------
@app.get("/analytics/trends")
def analytics_trends(
    period: Literal["weekly", "monthly"] = "weekly",
    limit: int = 12,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Returns trend buckets (weekly or monthly) for the authenticated user.
    Returns a bare list of bucket dicts.
    """

    user_id = current_user["id"]

    with get_connection() as conn:
        if period == "weekly":
            rows = conn.execute(
                """
                SELECT
                    STRFTIME('%Y-W%W', record_date) AS bucket,
                    SUM(steps)    AS total_steps,
                    SUM(calories) AS total_calories,
                    COUNT(*)      AS active_days
                FROM fitness_records
                WHERE user_id = ? AND steps > 0
                GROUP BY bucket
                ORDER BY bucket DESC
                LIMIT ?
                """,
                (user_id, limit),
            ).fetchall()
            result = []
            for r in reversed(rows):
                ad = r["active_days"] or 1
                result.append({
                    "week_label": r["bucket"],
                    "total_steps": r["total_steps"],
                    "total_calories": r["total_calories"],
                    "avg_steps": round(r["total_steps"] / ad, 2),
                    "avg_calories": round(r["total_calories"] / ad, 2),
                    "active_days": r["active_days"],
                })
        else:  # monthly
            rows = conn.execute(
                """
                SELECT
                    STRFTIME('%Y-%m', record_date) AS bucket,
                    SUM(steps)    AS total_steps,
                    SUM(calories) AS total_calories,
                    COUNT(*)      AS active_days
                FROM fitness_records
                WHERE user_id = ? AND steps > 0
                GROUP BY bucket
                ORDER BY bucket DESC
                LIMIT ?
                """,
                (user_id, limit),
            ).fetchall()
            result = []
            for r in reversed(rows):
                ad = r["active_days"] or 1
                result.append({
                    "month_label": r["bucket"],
                    "total_steps": r["total_steps"],
                    "total_calories": r["total_calories"],
                    "avg_steps": round(r["total_steps"] / ad, 2),
                    "avg_calories": round(r["total_calories"] / ad, 2),
                    "active_days": r["active_days"],
                })

    return result


# Goals
# -----------------------------------------------------------------------------
@app.get("/goals")
def get_goals(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Returns the user's fitness goals (or system defaults if none set)."""
    with get_connection() as conn:
        goals = _get_user_goals(conn, current_user["id"])
    return goals


@app.put("/goals")
def update_goals(
    data: GoalsUpdate,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Upserts fitness goals for the authenticated user."""
    user_id = current_user["id"]
    now_str = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO user_goals (user_id, steps_goal, calories_goal, protein_goal, water_goal, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                steps_goal    = excluded.steps_goal,
                calories_goal = excluded.calories_goal,
                protein_goal  = excluded.protein_goal,
                water_goal    = excluded.water_goal,
                updated_at    = excluded.updated_at
            """,
            (user_id, data.steps_goal, data.calories_goal, data.protein_goal, data.water_goal, now_str),
        )
        goals = _get_user_goals(conn, user_id)

    return goals


# -----------------------------------------------------------------------------
# Goals Progress
# -----------------------------------------------------------------------------
@app.get("/goals/progress")
def goals_progress(
    record_date: Optional[str] = None,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Returns today's (or specified date's) progress versus the user's goals."""
    user_id = current_user["id"]

    if record_date is None:
        record_date = date.today().isoformat()
    else:
        # Validate format
        try:
            datetime.strptime(record_date, "%Y-%m-%d")
        except ValueError:
            raise HTTPException(status_code=400, detail="record_date must be YYYY-MM-DD")

    with get_connection() as conn:
        goals = _get_user_goals(conn, user_id)
        row = conn.execute(
            """
            SELECT steps, calories, protein, water
            FROM fitness_records
            WHERE user_id = ? AND record_date = ?
            """,
            (user_id, record_date),
        ).fetchone()

    actual = {
        "steps": row["steps"] if row else 0,
        "calories": row["calories"] if row else 0,
        "protein": float(row["protein"]) if row else 0.0,
        "water": row["water"] if row else 0,
    }

    def _progress(current_val: float, goal_val: float) -> Dict[str, float]:
        pct = round(min(current_val / goal_val * 100, 100), 2) if goal_val else 0
        remaining = max(goal_val - current_val, 0)
        return {"goal": goal_val, "current": current_val, "pct": pct, "remaining": remaining}

    return {
        "record_date": record_date,
        "steps_progress":    _progress(actual["steps"],    goals["steps_goal"]),
        "calories_progress": _progress(actual["calories"], goals["calories_goal"]),
        "protein_progress":  _progress(actual["protein"],  goals["protein_goal"]),
        "water_progress":    _progress(actual["water"],    goals["water_goal"]),
    }


# -----------------------------------------------------------------------------
# Achievements
# -----------------------------------------------------------------------------
_ACHIEVEMENT_CATALOG = [
    {
        "key": "first_log",
        "name": "First Step",
        "description": "Log your first fitness record.",
    },
    {
        "key": "step_goal_once",
        "name": "Goal Crusher",
        "description": "Reach your daily steps goal on any single day.",
    },
    {
        "key": "3_day_streak",
        "name": "Hat-Trick",
        "description": "Stay active for 3 consecutive days.",
    },
    {
        "key": "7_day_streak",
        "name": "Week Warrior",
        "description": "Stay active for 7 consecutive days.",
    },
    {
        "key": "10k_steps_5_times",
        "name": "10K Club",
        "description": "Walk 10,000+ steps on 5 different days.",
    },
    {
        "key": "calorie_goal_once",
        "name": "Fuel Up",
        "description": "Hit your calorie goal on any single day.",
    },
    {
        "key": "hydration_goal_once",
        "name": "Hydration Hero",
        "description": "Meet your water intake goal on any single day.",
    },
    {
        "key": "active_week",
        "name": "Active Week",
        "description": "Log activity on 5+ days in the same calendar week.",
    },
]


@app.get("/achievements")
def get_achievements(current_user: Dict[str, Any] = Depends(get_current_user)):
    """
    Computes earned achievements for the authenticated user, upserts newly earned
    ones into the DB, and returns the full list with is_earned flag and progress hint.
    """
    user_id = current_user["id"]
    now_str = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:
        # Fetch all fitness records
        records = conn.execute(
            """
            SELECT record_date, steps, calories, water
            FROM fitness_records
            WHERE user_id = ?
            ORDER BY record_date ASC
            """,
            (user_id,),
        ).fetchall()

        goals = _get_user_goals(conn, user_id)

        # Pre-compute values needed for achievement checks
        total_records = len(records)
        active_dates = [r["record_date"] for r in records if r["steps"] > 0]
        max_streak = _compute_streak(active_dates) if active_dates else 0
        step_goal = goals["steps_goal"]
        cal_goal = goals["calories_goal"]
        water_goal = goals["water_goal"]

        days_hit_step_goal = [r for r in records if r["steps"] >= step_goal]
        days_10k = [r for r in records if r["steps"] >= 10000]
        days_hit_cal_goal = [r for r in records if r["calories"] >= cal_goal]
        days_hit_water_goal = [r for r in records if r["water"] >= water_goal]

        # Active-week check: find a calendar week with >= 5 active days
        week_counts: Dict[str, int] = {}
        for d in active_dates:
            week_key = datetime.strptime(d, "%Y-%m-%d").strftime("%Y-W%W")
            week_counts[week_key] = week_counts.get(week_key, 0) + 1
        has_active_week = any(v >= 5 for v in week_counts.values())

        earned_keys: Dict[str, bool] = {
            "first_log":          total_records > 0,
            "step_goal_once":     len(days_hit_step_goal) > 0,
            "3_day_streak":       max_streak >= 3,
            "7_day_streak":       max_streak >= 7,
            "10k_steps_5_times":  len(days_10k) >= 5,
            "calorie_goal_once":  len(days_hit_cal_goal) > 0,
            "hydration_goal_once": len(days_hit_water_goal) > 0,
            "active_week":        has_active_week,
        }

        # Upsert newly earned achievements
        for item in _ACHIEVEMENT_CATALOG:
            k = item["key"]
            if earned_keys.get(k):
                conn.execute(
                    """
                    INSERT OR IGNORE INTO user_achievements
                        (user_id, achievement_key, achievement_name, description, achieved_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (user_id, k, item["name"], item["description"], now_str),
                )

        # Fetch all stored achievements for this user
        stored = {
            row["achievement_key"]: row["achieved_at"]
            for row in conn.execute(
                "SELECT achievement_key, achieved_at FROM user_achievements WHERE user_id = ?",
                (user_id,),
            ).fetchall()
        }

    # Build progress hints for unearned achievements
    def _hint(key: str) -> str:
        if key == "first_log":
            return "Log your first fitness record to earn this."
        if key == "step_goal_once":
            return f"Reach {step_goal:,} steps on any day."
        if key == "3_day_streak":
            remaining = max(3 - max_streak, 0)
            return f"{remaining} more consecutive active day(s) needed." if remaining else ""
        if key == "7_day_streak":
            remaining = max(7 - max_streak, 0)
            return f"{remaining} more consecutive active day(s) needed." if remaining else ""
        if key == "10k_steps_5_times":
            done = len(days_10k)
            return f"{max(5 - done, 0)} more day(s) with 10,000+ steps needed. ({done}/5 done)"
        if key == "calorie_goal_once":
            return f"Log {cal_goal:,} kcal on any single day."
        if key == "hydration_goal_once":
            return f"Drink {water_goal:,} ml on any single day."
        if key == "active_week":
            best = max(week_counts.values()) if week_counts else 0
            return f"Best active week so far: {best}/5 days."
        return ""

    result = []
    for item in _ACHIEVEMENT_CATALOG:
        k = item["key"]
        is_earned = k in stored
        entry: Dict[str, Any] = {
            "achievement_key": k,
            "key": k,
            "name": item["name"],
            "description": item["description"],
            "is_earned": is_earned,
        }
        if is_earned:
            entry["achieved_at"] = stored[k]
        else:
            entry["progress_hint"] = _hint(k)
        result.append(entry)

    return result


# =============================================================================
# PHASE 4 — Fitness Data Ingestion, ETL Pipeline & Validation Monitoring
# =============================================================================

MAX_UPLOAD_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB limit
ALLOWED_DEST_FIELDS = {"record_date", "steps", "calories", "protein", "water"}

COLUMN_ALIASES: Dict[str, List[str]] = {
    "record_date": [
        "date", "record_date", "recorddate", "activitydate", "activity_date",
        "day", "timestamp", "datetime", "logdate", "log_date"
    ],
    "steps": [
        "steps", "step_count", "stepcount", "total_steps", "totalsteps",
        "step", "walk_steps", "walksteps"
    ],
    "calories": [
        "calories", "calories_burned", "caloriesburned", "cal", "kcal",
        "energy", "active_calories", "activecalories"
    ],
    "protein": [
        "protein", "protein_grams", "proteingrams", "protein_g", "proteing",
        "proteins", "protein_intake", "proteinintake"
    ],
    "water": [
        "water", "water_ml", "waterml", "water_intake", "waterintake",
        "fluid_ml", "hydration"
    ],
}


def _clean_header(h: str) -> str:
    """Normalize column header for matching against alias list."""
    return re.sub(r"[^a-zA-Z0-9]", "", str(h)).lower()


def _detect_column_mapping(headers: List[str]) -> Dict[str, str]:
    """
    Auto-detects source CSV column to FitFlow destination field.
    Returns mapping: { source_header: dest_field }
    """
    mapping: Dict[str, str] = {}
    assigned_dest: Set[str] = set()

    clean_aliases = {
        dest: [_clean_header(alias) for alias in aliases]
        for dest, aliases in COLUMN_ALIASES.items()
    }

    for col in headers:
        c_clean = _clean_header(col)
        for dest, aliases in clean_aliases.items():
            if dest not in assigned_dest and c_clean in aliases:
                mapping[col] = dest
                assigned_dest.add(dest)
                break

    return mapping


def _parse_date_str(val: Any) -> Optional[str]:
    """Parse various date formats safely to ISO YYYY-MM-DD."""
    if val is None:
        return None
    s = str(val).strip()
    if not s:
        return None

    formats = [
        "%Y-%m-%d", "%Y/%m/%d", "%m/%d/%Y", "%d/%m/%Y",
        "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S",
        "%d-%m-%Y", "%m-%d-%Y"
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(s, fmt)
            d = dt.date()
            if d < date(2000, 1, 1) or d > (date.today() + timedelta(days=1)):
                return None
            return d.isoformat()
        except ValueError:
            pass
    return None


def _sanitize_csv_cell(val: Any) -> str:
    """Sanitize CSV cells to prevent formula injection when opening in spreadsheet software."""
    s = str(val) if val is not None else ""
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


class PipelinePreviewPayload(BaseModel):
    filename: Optional[str] = "fitness_data.csv"
    csv_content: str
    max_preview_rows: Optional[int] = 10


class PipelineImportPayload(BaseModel):
    filename: Optional[str] = "fitness_data.csv"
    csv_content: str
    column_mapping: Dict[str, str]
    duplicate_policy: Literal["skip", "upsert"] = "skip"


@app.post("/pipeline/preview")
async def pipeline_preview(
    request: Request,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Parses and inspects uploaded CSV dataset without altering the database.
    Detects headers, auto-maps columns, validates sample rows, and identifies potential duplicates.
    """
    content_type = request.headers.get("content-type", "").lower()
    body_bytes = await request.body()

    if len(body_bytes) > MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(
            status_code=413,
            detail="File size exceeds maximum allowed limit of 10 MB"
        )

    filename = request.headers.get("x-filename") or "uploaded_data.csv"
    csv_text = ""
    max_preview = 10

    if "application/json" in content_type:
        try:
            import json
            data = json.loads(body_bytes.decode("utf-8"))
            csv_text = data.get("csv_content", "")
            filename = data.get("filename") or filename
            max_preview = int(data.get("max_preview_rows") or 10)
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Invalid JSON request body: {str(e)}")
    else:
        try:
            csv_text = body_bytes.decode("utf-8")
        except UnicodeDecodeError:
            try:
                csv_text = body_bytes.decode("latin-1")
            except Exception:
                raise HTTPException(status_code=400, detail="Malformed file: could not decode CSV text as UTF-8.")

    if not csv_text or not csv_text.strip():
        raise HTTPException(status_code=400, detail="Uploaded CSV file is empty.")

    # Parse CSV structure
    try:
        f = io.StringIO(csv_text.strip())
        reader = csv.reader(f)
        headers = next(reader, None)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to parse CSV: {str(e)}")

    if not headers or len(headers) == 0:
        raise HTTPException(status_code=400, detail="CSV does not contain valid column headers.")

    # Clean headers
    headers = [h.strip() for h in headers if h.strip()]
    if not headers:
        raise HTTPException(status_code=400, detail="CSV header row is empty.")

    detected_mapping = _detect_column_mapping(headers)

    # Read rows
    f.seek(0)
    dict_reader = csv.DictReader(f)
    all_rows: List[Dict[str, str]] = []
    for r in dict_reader:
        all_rows.append({k.strip(): (v.strip() if v else "") for k, v in r.items() if k})

    total_rows = len(all_rows)
    if total_rows == 0:
        raise HTTPException(status_code=400, detail="CSV dataset contains headers but 0 data rows.")

    # Calculate missing values by column
    missing_values = {col: 0 for col in headers}
    for row in all_rows:
        for col in headers:
            val = row.get(col, "")
            if val is None or str(val).strip() == "":
                missing_values[col] += 1

    # Analyze duplicates & validation status
    date_col = None
    for src, dest in detected_mapping.items():
        if dest == "record_date":
            date_col = src
            break

    seen_dates_in_csv: Set[str] = set()
    internal_duplicates = 0
    valid_rows = 0
    invalid_rows = 0
    sample_errors: List[Dict[str, Any]] = []

    user_id = current_user["id"]
    with get_connection() as conn:
        existing_db_dates = {
            r["record_date"]
            for r in conn.execute(
                "SELECT record_date FROM fitness_records WHERE user_id = ?",
                (user_id,)
            ).fetchall()
        }

    existing_db_conflicts = 0

    for idx, row in enumerate(all_rows, start=1):
        row_has_error = False
        row_date = None

        if date_col:
            raw_date = row.get(date_col)
            parsed_d = _parse_date_str(raw_date)
            if not parsed_d:
                row_has_error = True
                if len(sample_errors) < 10:
                    sample_errors.append({
                        "row_number": idx,
                        "field_name": date_col,
                        "error_reason": f"Invalid date format '{raw_date}' (expected YYYY-MM-DD)"
                    })
            else:
                row_date = parsed_d
                if row_date in seen_dates_in_csv:
                    internal_duplicates += 1
                else:
                    seen_dates_in_csv.add(row_date)

                if row_date in existing_db_dates:
                    existing_db_conflicts += 1
        else:
            row_has_error = True
            if idx == 1 and len(sample_errors) < 10:
                sample_errors.append({
                    "row_number": idx,
                    "field_name": "record_date",
                    "error_reason": "Required destination field 'record_date' could not be auto-detected in headers"
                })

        # Numeric field checks
        for src, dest in detected_mapping.items():
            if dest in ("steps", "calories", "protein", "water"):
                raw_val = row.get(src, "")
                if raw_val != "":
                    try:
                        n = float(raw_val)
                        if n < 0:
                            row_has_error = True
                            if len(sample_errors) < 10:
                                sample_errors.append({
                                    "row_number": idx,
                                    "field_name": src,
                                    "error_reason": f"Negative value {n} is not permitted for {dest}"
                                })
                    except ValueError:
                        row_has_error = True
                        if len(sample_errors) < 10:
                            sample_errors.append({
                                "row_number": idx,
                                "field_name": src,
                                "error_reason": f"Non-numeric value '{raw_val}' for {dest}"
                            })

        if row_has_error:
            invalid_rows += 1
        else:
            valid_rows += 1

    return {
        "filename": filename,
        "file_size_bytes": len(csv_text.encode("utf-8")),
        "total_rows": total_rows,
        "columns": headers,
        "detected_mapping": detected_mapping,
        "preview_rows": all_rows[:max_preview],
        "missing_values": missing_values,
        "validation_summary": {
            "valid_rows": valid_rows,
            "invalid_rows": invalid_rows,
            "internal_duplicates": internal_duplicates,
            "existing_db_conflicts": existing_db_conflicts,
        },
        "sample_errors": sample_errors,
        "has_date_mapping": date_col is not None,
    }


@app.post("/pipeline/import")
async def pipeline_import(
    request: Request,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Executes ETL Pipeline: Extracts data according to column_mapping, transforms/validates rows,
    and loads records into fitness_records under an atomic SQLite transaction.
    Logs execution history into pipeline_runs and diagnostic details into pipeline_run_errors.
    """
    user_id = current_user["id"]
    content_type = request.headers.get("content-type", "").lower()
    body_bytes = await request.body()

    if len(body_bytes) > MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(
            status_code=413,
            detail="File size exceeds maximum allowed limit of 10 MB"
        )

    # Defaults
    filename = request.headers.get("x-filename") or "uploaded_data.csv"
    csv_text = ""
    column_mapping: Dict[str, str] = {}
    duplicate_policy = "skip"

    if "application/json" in content_type:
        try:
            import json
            data = json.loads(body_bytes.decode("utf-8"))
            csv_text = data.get("csv_content", "")
            filename = data.get("filename") or filename
            column_mapping = data.get("column_mapping") or {}
            duplicate_policy = data.get("duplicate_policy") or "skip"
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {str(e)}")
    else:
        raise HTTPException(
            status_code=400,
            detail="Import endpoint expects application/json containing csv_content and column_mapping."
        )

    if not csv_text or not csv_text.strip():
        raise HTTPException(status_code=400, detail="Cannot import empty CSV content.")

    if duplicate_policy not in ("skip", "upsert"):
        raise HTTPException(status_code=400, detail="duplicate_policy must be either 'skip' or 'upsert'.")

    # Validate destination fields
    for src, dest in list(column_mapping.items()):
        if not dest:
            column_mapping.pop(src, None)
            continue
        if dest not in ALLOWED_DEST_FIELDS:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid destination field '{dest}'. Allowed fields: {sorted(list(ALLOWED_DEST_FIELDS))}"
            )

    dest_values = list(column_mapping.values())
    if "record_date" not in dest_values:
        raise HTTPException(
            status_code=400,
            detail="Missing required destination mapping for 'record_date'."
        )

    # Check for duplicate target mappings
    if len(dest_values) != len(set(dest_values)):
        raise HTTPException(
            status_code=400,
            detail="Ambiguous mapping: multiple source columns mapped to the same destination field."
        )

    # Parse CSV rows
    try:
        f = io.StringIO(csv_text.strip())
        dict_reader = csv.DictReader(f)
        all_rows = list(dict_reader)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Malformed CSV: {str(e)}")

    total_rows = len(all_rows)
    if total_rows == 0:
        raise HTTPException(status_code=400, detail="CSV dataset contains 0 rows to import.")

    run_id = f"run_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}_{secrets.token_hex(4)}"
    started_at = datetime.now(timezone.utc).isoformat()
    file_size_bytes = len(csv_text.encode("utf-8"))

    successful_rows = 0
    rejected_rows = 0
    duplicate_rows = 0
    errors_to_store: List[Dict[str, Any]] = []

    # Identify date column in source
    src_date_col = next(src for src, dest in column_mapping.items() if dest == "record_date")

    # ETL Execution within a single atomic transaction
    with get_connection() as conn:
        # Pre-fetch existing dates for this user
        existing_records_map = {
            r["record_date"]: r["id"]
            for r in conn.execute(
                "SELECT id, record_date FROM fitness_records WHERE user_id = ?",
                (user_id,)
            ).fetchall()
        }

        seen_dates_in_file: Set[str] = set()

        for idx, row in enumerate(all_rows, start=1):
            row_errors: List[Tuple[str, str]] = []

            # 1. Date extraction & validation
            raw_date = row.get(src_date_col)
            parsed_date = _parse_date_str(raw_date)
            if not parsed_date:
                row_errors.append((src_date_col, f"Invalid date '{raw_date}' (format YYYY-MM-DD required)"))
            elif parsed_date in seen_dates_in_file:
                # Internal duplicate within file
                row_errors.append((src_date_col, f"Duplicate date '{parsed_date}' in same dataset (skipping row)"))
            else:
                seen_dates_in_file.add(parsed_date)

            # 2. Metric extraction & validation
            metrics: Dict[str, Any] = {
                "steps": 0,
                "calories": 0,
                "protein": 0.0,
                "water": 0
            }

            for src, dest in column_mapping.items():
                if dest == "record_date":
                    continue
                raw_val = row.get(src, "")
                if raw_val is not None and str(raw_val).strip() != "":
                    s_val = str(raw_val).strip()
                    try:
                        if dest in ("steps", "calories", "water"):
                            num_val = int(float(s_val))
                            if num_val < 0:
                                row_errors.append((src, f"Negative value '{s_val}' for {dest}"))
                            elif dest == "steps" and num_val > 200000:
                                row_errors.append((src, f"Value '{num_val}' exceeds maximum steps (200,000)"))
                            elif dest == "calories" and num_val > 20000:
                                row_errors.append((src, f"Value '{num_val}' exceeds maximum calories (20,000)"))
                            elif dest == "water" and num_val > 20000:
                                row_errors.append((src, f"Value '{num_val}' exceeds maximum water (20,000 ml)"))
                            else:
                                metrics[dest] = num_val
                        elif dest == "protein":
                            prot_val = round(float(s_val), 1)
                            if prot_val < 0:
                                row_errors.append((src, f"Negative value '{s_val}' for protein"))
                            elif prot_val > 1000.0:
                                row_errors.append((src, f"Value '{prot_val}' exceeds maximum protein (1,000 g)"))
                            else:
                                metrics["protein"] = prot_val
                    except (ValueError, TypeError):
                        row_errors.append((src, f"Non-numeric value '{s_val}' for {dest}"))

            # If row had errors, reject row and log diagnostics
            if row_errors:
                rejected_rows += 1
                for field_name, reason in row_errors:
                    errors_to_store.append({
                        "run_id": run_id,
                        "user_id": user_id,
                        "row_number": idx,
                        "field_name": field_name,
                        "error_reason": reason,
                        "raw_data": str(dict(row))[:250]
                    })
                continue

            # 3. Duplicate policy vs existing database record
            if parsed_date in existing_records_map:
                if duplicate_policy == "skip":
                    duplicate_rows += 1
                    continue
                else:  # upsert
                    conn.execute(
                        """
                        UPDATE fitness_records
                        SET steps = ?, calories = ?, protein = ?, water = ?
                        WHERE user_id = ? AND record_date = ?
                        """,
                        (metrics["steps"], metrics["calories"], metrics["protein"], metrics["water"], user_id, parsed_date)
                    )
                    successful_rows += 1
            else:
                conn.execute(
                    """
                    INSERT INTO fitness_records (user_id, record_date, steps, calories, protein, water)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (user_id, parsed_date, metrics["steps"], metrics["calories"], metrics["protein"], metrics["water"])
                )
                existing_records_map[parsed_date] = True
                successful_rows += 1

        # Determine run status
        if rejected_rows == 0:
            run_status = "completed"
        elif successful_rows > 0:
            run_status = "completed_with_errors"
        else:
            run_status = "failed"

        completed_at = datetime.now(timezone.utc).isoformat()
        error_summary = (
            f"{successful_rows} imported, {rejected_rows} rejected, {duplicate_rows} duplicates skipped."
        )

        # Insert pipeline run record
        conn.execute(
            """
            INSERT INTO pipeline_runs (
                run_id, user_id, filename, file_size_bytes, total_rows,
                successful_rows, rejected_rows, duplicate_rows, duplicate_policy,
                status, error_summary, started_at, completed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id, user_id, filename, file_size_bytes, total_rows,
                successful_rows, rejected_rows, duplicate_rows, duplicate_policy,
                run_status, error_summary, started_at, completed_at
            )
        )

        # Batch insert error diagnostic rows
        if errors_to_store:
            conn.executemany(
                """
                INSERT INTO pipeline_run_errors (
                    run_id, user_id, row_number, field_name, error_reason, raw_data
                )
                VALUES (:run_id, :user_id, :row_number, :field_name, :error_reason, :raw_data)
                """,
                errors_to_store
            )

    return {
        "run_id": run_id,
        "status": run_status,
        "filename": filename,
        "total_rows": total_rows,
        "successful_rows": successful_rows,
        "rejected_rows": rejected_rows,
        "duplicate_rows": duplicate_rows,
        "duplicate_policy": duplicate_policy,
        "started_at": started_at,
        "completed_at": completed_at,
        "message": f"Pipeline {run_status}: {error_summary}"
    }


@app.get("/pipeline/runs")
def get_pipeline_runs(
    limit: int = 50,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Returns pipeline execution history exclusively for the authenticated user.
    """
    user_id = current_user["id"]
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, run_id, user_id, filename, file_size_bytes, total_rows,
                   successful_rows, rejected_rows, duplicate_rows, duplicate_policy,
                   status, error_summary, started_at, completed_at
            FROM pipeline_runs
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (user_id, limit)
        ).fetchall()

    return [dict(r) for r in rows]


@app.get("/pipeline/runs/{run_id}")
def get_pipeline_run_detail(
    run_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Returns detailed metadata for a specific pipeline execution.
    Enforces strict user isolation: returns 404 if the run does not belong to the user.
    """
    user_id = current_user["id"]
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT id, run_id, user_id, filename, file_size_bytes, total_rows,
                   successful_rows, rejected_rows, duplicate_rows, duplicate_policy,
                   status, error_summary, started_at, completed_at
            FROM pipeline_runs
            WHERE run_id = ? AND user_id = ?
            """,
            (run_id, user_id)
        ).fetchone()

    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Pipeline run '{run_id}' not found."
        )

    return dict(row)


@app.get("/pipeline/runs/{run_id}/errors")
def get_pipeline_run_errors(
    run_id: str,
    limit: int = 200,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Returns row-level diagnostic validation errors for a specific pipeline run.
    Enforces user isolation: returns 404 if the run does not belong to the user.
    """
    user_id = current_user["id"]
    with get_connection() as conn:
        # Verify run ownership first
        run = conn.execute(
            "SELECT id FROM pipeline_runs WHERE run_id = ? AND user_id = ?",
            (run_id, user_id)
        ).fetchone()

        if not run:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Pipeline run '{run_id}' not found."
            )

        error_rows = conn.execute(
            """
            SELECT id, run_id, row_number, field_name, error_reason, raw_data
            FROM pipeline_run_errors
            WHERE run_id = ? AND user_id = ?
            ORDER BY row_number ASC, id ASC
            LIMIT ?
            """,
            (run_id, user_id, limit)
        ).fetchall()

    return [dict(r) for r in error_rows]


@app.get("/pipeline/runs/{run_id}/errors/download")
def download_pipeline_run_errors(
    run_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Generates a secure, downloadable CSV error report for the pipeline run.
    Implements formula-injection defense by sanitizing sensitive characters.
    """
    user_id = current_user["id"]
    with get_connection() as conn:
        run = conn.execute(
            "SELECT id, filename FROM pipeline_runs WHERE run_id = ? AND user_id = ?",
            (run_id, user_id)
        ).fetchone()

        if not run:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Pipeline run '{run_id}' not found."
            )

        error_rows = conn.execute(
            """
            SELECT row_number, field_name, error_reason, raw_data
            FROM pipeline_run_errors
            WHERE run_id = ? AND user_id = ?
            ORDER BY row_number ASC, id ASC
            """,
            (run_id, user_id)
        ).fetchall()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Row Number", "Field Name", "Error Reason", "Raw Row Data"])

    for r in error_rows:
        writer.writerow([
            r["row_number"],
            _sanitize_csv_cell(r["field_name"]),
            _sanitize_csv_cell(r["error_reason"]),
            _sanitize_csv_cell(r["raw_data"]),
        ])

    csv_data = output.getvalue()
    safe_filename = f"pipeline_errors_{run_id}.csv"

    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_filename}"',
            "Cache-Control": "no-cache",
        }
    )



# =============================================================================
# PHASE 5: AUTOMATED ETL, SCHEDULING & DATA QUALITY MONITORING
# =============================================================================

# -----------------------------------------------------------------------------
# Phase 5 Pydantic Models
# -----------------------------------------------------------------------------
class SchedulerConfigUpdate(BaseModel):
    enabled: bool
    interval_minutes: int = Field(default=60, ge=1, le=10080)


class PipelineExecuteRequest(BaseModel):
    trigger_type: Optional[str] = "manual"
    records: Optional[List[Dict[str, Any]]] = None


# -----------------------------------------------------------------------------
# Reusable Data Quality & Anomaly Services
# -----------------------------------------------------------------------------
def calculate_data_quality(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Evaluates dataset quality across four standard data engineering pillars:
    1. Completeness (25%): Absence of null/empty required fields.
    2. Validity (25%): Adherence to data types, formats (YYYY-MM-DD), and non-negative physical limits.
    3. Consistency (25%): Absence of logical contradictions (e.g., active steps > 20,000 with 0 calories).
    4. Uniqueness (25%): Absence of duplicate date entries for the same user.

    Returns an explainable, deterministic score from 0.0 to 100.0 with full diagnostic details.
    """
    total_records = len(records)
    if total_records == 0:
        return {
            "quality_score": 100.0,
            "total_records": 0,
            "valid_records": 0,
            "error_count": 0,
            "warning_count": 0,
            "completeness_score": 100.0,
            "validity_score": 100.0,
            "consistency_score": 100.0,
            "uniqueness_score": 100.0,
            "details": {
                "missing_fields": 0,
                "invalid_fields": 0,
                "inconsistencies": 0,
                "duplicate_dates": 0,
                "issues": []
            }
        }

    missing_fields = 0
    invalid_fields = 0
    inconsistencies = 0
    issues: List[Dict[str, Any]] = []

    seen_dates: Set[str] = set()
    duplicate_dates = 0

    expected_keys = ["record_date", "steps", "calories", "protein", "water"]

    for idx, row in enumerate(records, start=1):
        row_date = row.get("record_date")
        
        # 1. Completeness
        for k in expected_keys:
            val = row.get(k)
            if val is None or str(val).strip() == "":
                missing_fields += 1
                issues.append({
                    "row_number": idx,
                    "date": str(row_date),
                    "field": k,
                    "severity": "warning",
                    "reason": f"Field '{k}' is missing or empty"
                })

        # 2. Date Validity & Uniqueness
        if row_date:
            parsed_d = _parse_date_str(str(row_date))
            if not parsed_d:
                invalid_fields += 1
                issues.append({
                    "row_number": idx,
                    "date": str(row_date),
                    "field": "record_date",
                    "severity": "error",
                    "reason": f"Invalid date format '{row_date}' (expected YYYY-MM-DD)"
                })
            else:
                if parsed_d in seen_dates:
                    duplicate_dates += 1
                    issues.append({
                        "row_number": idx,
                        "date": parsed_d,
                        "field": "record_date",
                        "severity": "error",
                        "reason": f"Duplicate date entry '{parsed_d}' detected"
                    })
                else:
                    seen_dates.add(parsed_d)
        else:
            invalid_fields += 1

        # 3. Numeric Validity & Bounds
        metric_configs = {
            "steps": (0, 200000, int),
            "calories": (0, 20000, int),
            "protein": (0.0, 1000.0, float),
            "water": (0, 20000, int),
        }

        row_metrics: Dict[str, float] = {}

        for metric, (min_v, max_v, vtype) in metric_configs.items():
            raw_v = row.get(metric)
            if raw_v is not None and str(raw_v).strip() != "":
                try:
                    num_v = vtype(float(raw_v))
                    if num_v < min_v:
                        invalid_fields += 1
                        issues.append({
                            "row_number": idx,
                            "date": str(row_date),
                            "field": metric,
                            "severity": "error",
                            "reason": f"Negative value {num_v} for {metric}"
                        })
                    elif num_v > max_v:
                        invalid_fields += 1
                        issues.append({
                            "row_number": idx,
                            "date": str(row_date),
                            "field": metric,
                            "severity": "error",
                            "reason": f"Value {num_v} exceeds safe maximum of {max_v} for {metric}"
                        })
                    else:
                        row_metrics[metric] = float(num_v)
                except (ValueError, TypeError):
                    invalid_fields += 1
                    issues.append({
                        "row_number": idx,
                        "date": str(row_date),
                        "field": metric,
                        "severity": "error",
                        "reason": f"Non-numeric value '{raw_v}' for {metric}"
                    })

        # 4. Consistency checks
        steps_val = row_metrics.get("steps", 0)
        cals_val = row_metrics.get("calories", 0)
        water_val = row_metrics.get("water", 0)
        protein_val = row_metrics.get("protein", 0)

        # Logic contradiction 1: very high step count with 0 calories logged
        if steps_val >= 20000 and cals_val == 0:
            inconsistencies += 1
            issues.append({
                "row_number": idx,
                "date": str(row_date),
                "field": "calories",
                "severity": "warning",
                "reason": f"High step count ({int(steps_val)}) recorded with 0 active calories."
            })

        # Logic contradiction 2: high calorie burn with zero movement and zero hydration
        if cals_val >= 5000 and steps_val == 0 and water_val == 0:
            inconsistencies += 1
            issues.append({
                "row_number": idx,
                "date": str(row_date),
                "field": "steps",
                "severity": "warning",
                "reason": f"High caloric burn ({int(cals_val)} kcal) with 0 steps and 0 ml hydration."
            })

    total_expected_fields = total_records * 5
    total_evaluated_metrics = total_records * 4

    completeness_score = max(0.0, min(100.0, round((1.0 - (missing_fields / max(1, total_expected_fields))) * 100.0, 1)))
    validity_score = max(0.0, min(100.0, round((1.0 - (invalid_fields / max(1, total_evaluated_metrics))) * 100.0, 1)))
    consistency_score = max(0.0, min(100.0, round((1.0 - (inconsistencies / max(1, total_records))) * 100.0, 1)))
    uniqueness_score = max(0.0, min(100.0, round((len(seen_dates) / max(1, total_records)) * 100.0, 1)))

    overall_score = round(
        0.25 * completeness_score +
        0.25 * validity_score +
        0.25 * consistency_score +
        0.25 * uniqueness_score,
        1
    )

    error_count = invalid_fields + duplicate_dates
    warning_count = inconsistencies + missing_fields
    valid_records = max(0, total_records - error_count)

    return {
        "quality_score": overall_score,
        "total_records": total_records,
        "valid_records": valid_records,
        "error_count": error_count,
        "warning_count": warning_count,
        "completeness_score": completeness_score,
        "validity_score": validity_score,
        "consistency_score": consistency_score,
        "uniqueness_score": uniqueness_score,
        "details": {
            "missing_fields": missing_fields,
            "invalid_fields": invalid_fields,
            "inconsistencies": inconsistencies,
            "duplicate_dates": duplicate_dates,
            "issues": issues[:50]
        }
    }


def detect_anomalies_for_records(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Explainable anomaly detection across supported fitness metrics:
    - Steps, Calories, Protein, Water.
    - If total records < 5: Applies expert domain threshold boundaries.
    - If total records >= 5: Employs statistical Z-score (|Z| >= 2.5) and IQR outlier detection.
    - Anomaly flags explain reasons transparently without destructive modifications.
    """
    if not records:
        return []

    anomalies: List[Dict[str, Any]] = []
    metrics = ["steps", "calories", "protein", "water"]

    # Threshold rules for datasets with < 5 historical entries
    domain_thresholds = {
        "steps": {
            "limit": 35000,
            "critical": 60000,
            "desc": "Step count ({val:,}) is exceptionally high (> 35,000 steps)."
        },
        "calories": {
            "limit": 6000,
            "critical": 9000,
            "desc": "Calorie intake ({val:,} kcal) is significantly above standard daily threshold (> 6,000 kcal)."
        },
        "water": {
            "limit": 8000,
            "critical": 12000,
            "desc": "Water intake ({val:,} ml) is exceptionally high (> 8,000 ml)."
        },
        "protein": {
            "limit": 350.0,
            "critical": 500.0,
            "desc": "Protein intake ({val} g) exceeds standard fitness nutritional ranges (> 350 g)."
        }
    }

    total_records = len(records)

    for metric in metrics:
        valid_entries: List[Tuple[str, float]] = []
        for r in records:
            d = str(r.get("record_date") or "")
            v = r.get(metric)
            if v is not None:
                try:
                    fval = float(v)
                    if fval >= 0:
                        valid_entries.append((d, fval))
                except (ValueError, TypeError):
                    pass

        if not valid_entries:
            continue

        if len(valid_entries) < 5:
            # Baseline domain thresholds check
            cfg = domain_thresholds.get(metric)
            if not cfg:
                continue
            for d, val in valid_entries:
                if val > cfg["limit"]:
                    severity = "critical" if val >= cfg["critical"] else "warning"
                    fmt_val = int(val) if metric in ("steps", "calories", "water") else round(val, 1)
                    anomalies.append({
                        "record_date": d,
                        "metric": metric,
                        "value": val,
                        "baseline_mean": None,
                        "baseline_std": None,
                        "method": "threshold",
                        "severity": severity,
                        "explanation": cfg["desc"].format(val=fmt_val)
                    })
        else:
            # Statistical check using Z-score and IQR
            vals = [v for _, v in valid_entries]
            mean_v = statistics.mean(vals)
            std_v = statistics.stdev(vals) if len(vals) > 1 else 0.0

            sorted_vals = sorted(vals)
            n = len(sorted_vals)
            q1 = sorted_vals[int(0.25 * n)]
            q3 = sorted_vals[int(0.75 * n)]
            iqr = q3 - q1

            for d, val in valid_entries:
                flagged = False
                if std_v > 0.0:
                    z = (val - mean_v) / std_v
                    if abs(z) >= 2.5:
                        direction = "above" if z > 0 else "below"
                        severity = "critical" if abs(z) >= 3.5 else "warning"
                        fmt_val = int(val) if metric in ("steps", "calories", "water") else round(val, 1)
                        explanation = (
                            f"{metric.capitalize()} of {fmt_val:,} is {abs(z):.1f} standard deviations "
                            f"{direction} your baseline average of {mean_v:.1f} (±{std_v:.1f})."
                        )
                        anomalies.append({
                            "record_date": d,
                            "metric": metric,
                            "value": val,
                            "baseline_mean": round(mean_v, 2),
                            "baseline_std": round(std_v, 2),
                            "method": "z_score",
                            "severity": severity,
                            "explanation": explanation
                        })
                        flagged = True

                if not flagged and iqr > 0:
                    upper_fence = q3 + 1.5 * iqr
                    lower_fence = q1 - 1.5 * iqr
                    if val > upper_fence or (val < lower_fence and lower_fence > 0):
                        direction = "above" if val > upper_fence else "below"
                        fence = upper_fence if val > upper_fence else lower_fence
                        fmt_val = int(val) if metric in ("steps", "calories", "water") else round(val, 1)
                        explanation = (
                            f"{metric.capitalize()} of {fmt_val:,} is an outlier {direction} the IQR fence of {fence:.1f}."
                        )
                        anomalies.append({
                            "record_date": d,
                            "metric": metric,
                            "value": val,
                            "baseline_mean": round(mean_v, 2),
                            "baseline_std": round(std_v, 2),
                            "method": "iqr",
                            "severity": "warning",
                            "explanation": explanation
                        })

    return anomalies


def execute_automated_etl(
    user_id: int,
    trigger_type: str = "manual",
    records_to_process: Optional[List[Dict[str, Any]]] = None
) -> Dict[str, Any]:
    """
    Reusable ETL pipeline execution service:
    1. Extracts records from input staging or current database tables for the given user.
    2. Validates and normalizes records inside an atomic SQLite transaction.
    3. Calculates four-pillar Data Quality score (Completeness, Validity, Consistency, Uniqueness).
    4. Runs statistical & domain-based Anomaly Detection.
    5. Stores quality reports and pipeline run telemetry in SQLite.
    """
    start_time_iso = datetime.now(timezone.utc).isoformat()
    start_perf = datetime.now()
    run_id = f"run_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}_{secrets.token_hex(4)}"

    inserted_count = 0
    updated_count = 0
    skipped_count = 0
    invalid_count = 0

    with get_connection() as conn:
        # Pre-fetch existing record dates for this user
        existing_rows = conn.execute(
            "SELECT id, record_date FROM fitness_records WHERE user_id = ?",
            (user_id,)
        ).fetchall()
        existing_date_map = {r["record_date"]: r["id"] for r in existing_rows}

        # If explicit records are passed to ingest/process:
        if records_to_process is not None:
            for r in records_to_process:
                raw_date = r.get("record_date")
                parsed_date = _parse_date_str(raw_date)
                if not parsed_date:
                    invalid_count += 1
                    continue

                try:
                    s_steps = int(float(r.get("steps") or 0))
                    s_cals = int(float(r.get("calories") or 0))
                    s_prot = round(float(r.get("protein") or 0.0), 1)
                    s_water = int(float(r.get("water") or 0))

                    if s_steps < 0 or s_cals < 0 or s_prot < 0 or s_water < 0:
                        invalid_count += 1
                        continue

                    if parsed_date in existing_date_map:
                        conn.execute(
                            """
                            UPDATE fitness_records
                            SET steps = ?, calories = ?, protein = ?, water = ?
                            WHERE user_id = ? AND record_date = ?
                            """,
                            (s_steps, s_cals, s_prot, s_water, user_id, parsed_date)
                        )
                        updated_count += 1
                    else:
                        conn.execute(
                            """
                            INSERT INTO fitness_records (user_id, record_date, steps, calories, protein, water)
                            VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            (user_id, parsed_date, s_steps, s_cals, s_prot, s_water)
                        )
                        existing_date_map[parsed_date] = True
                        inserted_count += 1
                except (ValueError, TypeError):
                    invalid_count += 1

        # Fetch current dataset for user to run Data Quality & Anomaly Detection
        all_user_records = conn.execute(
            """
            SELECT record_date, steps, calories, protein, water
            FROM fitness_records
            WHERE user_id = ?
            ORDER BY record_date ASC
            """,
            (user_id,)
        ).fetchall()
        record_dicts = [dict(row) for row in all_user_records]

        # Calculate Quality & Anomalies
        dq_report = calculate_data_quality(record_dicts)
        anomalies = detect_anomalies_for_records(record_dicts)

        # Clear and update detected anomalies for this user
        conn.execute("DELETE FROM detected_anomalies WHERE user_id = ?", (user_id,))
        for anom in anomalies:
            conn.execute(
                """
                INSERT INTO detected_anomalies (
                    user_id, record_date, metric, value, baseline_mean, baseline_std, method, severity, explanation
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    anom["record_date"],
                    anom["metric"],
                    anom["value"],
                    anom.get("baseline_mean"),
                    anom.get("baseline_std"),
                    anom["method"],
                    anom["severity"],
                    anom["explanation"]
                )
            )

        # Store Data Quality Report
        details_str = json.dumps(dq_report.get("details", {}))
        conn.execute(
            """
            INSERT INTO data_quality_reports (
                user_id, run_id, quality_score, total_records, valid_records,
                error_count, warning_count, completeness_score, validity_score,
                consistency_score, uniqueness_score, details_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                run_id,
                dq_report["quality_score"],
                dq_report["total_records"],
                dq_report["valid_records"],
                dq_report["error_count"],
                dq_report["warning_count"],
                dq_report["completeness_score"],
                dq_report["validity_score"],
                dq_report["consistency_score"],
                dq_report["uniqueness_score"],
                details_str
            )
        )

        # Telemetry calculation
        completed_time_iso = datetime.now(timezone.utc).isoformat()
        duration_ms = max(1, int((datetime.now() - start_perf).total_seconds() * 1000))

        records_examined = len(record_dicts)
        status_val = "completed"
        if dq_report["error_count"] > 0:
            status_val = "completed_with_errors"
        elif dq_report["warning_count"] > 0:
            status_val = "completed_with_warnings"

        error_summary = (
            f"Automated ETL ({trigger_type}): {records_examined} records examined. "
            f"Quality Score {dq_report['quality_score']}%. {len(anomalies)} anomalies flagged."
        )

        conn.execute(
            """
            INSERT INTO pipeline_runs (
                run_id, user_id, filename, file_size_bytes, total_rows,
                successful_rows, rejected_rows, duplicate_rows, duplicate_policy,
                status, error_summary, started_at, completed_at,
                trigger_type, duration_ms, quality_score, warning_count,
                records_examined, records_valid, records_invalid,
                records_inserted, records_updated, records_skipped
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                user_id,
                f"automated_{trigger_type}.db",
                0,
                records_examined,
                dq_report["valid_records"],
                dq_report["error_count"],
                dq_report["details"].get("duplicate_dates", 0),
                "upsert",
                status_val,
                error_summary,
                start_time_iso,
                completed_time_iso,
                trigger_type,
                duration_ms,
                dq_report["quality_score"],
                dq_report["warning_count"],
                records_examined,
                dq_report["valid_records"],
                invalid_count,
                inserted_count,
                updated_count,
                skipped_count
            )
        )

    return {
        "run_id": run_id,
        "trigger_type": trigger_type,
        "status": status_val,
        "duration_ms": duration_ms,
        "quality_score": dq_report["quality_score"],
        "records_examined": records_examined,
        "records_valid": dq_report["valid_records"],
        "error_count": dq_report["error_count"],
        "warning_count": dq_report["warning_count"],
        "anomalies_detected": len(anomalies),
        "anomalies": anomalies,
        "quality_report": dq_report,
        "started_at": start_time_iso,
        "completed_at": completed_time_iso,
        "message": error_summary
    }


# -----------------------------------------------------------------------------
# Background Scheduler Loop & Lifecycle Handlers
# -----------------------------------------------------------------------------
_scheduler_task: Optional[asyncio.Task] = None
_scheduler_running: bool = False


async def scheduler_background_loop():
    """
    In-process scheduler background loop.
    Checks user scheduler configurations periodically and triggers automated ETL runs
    when current time >= next_run_at.
    """
    global _scheduler_running
    while _scheduler_running:
        try:
            now = datetime.now(timezone.utc)
            now_iso = now.isoformat()

            with get_connection() as conn:
                configs = conn.execute(
                    """
                    SELECT user_id, interval_minutes, last_run_at, next_run_at
                    FROM scheduler_config
                    WHERE enabled = 1
                    """
                ).fetchall()

            for cfg in configs:
                user_id = cfg["user_id"]
                interval = cfg["interval_minutes"]
                next_run = cfg["next_run_at"]

                is_due = False
                if not next_run:
                    is_due = True
                else:
                    try:
                        nr_dt = datetime.fromisoformat(next_run)
                        if nr_dt.tzinfo is None:
                            nr_dt = nr_dt.replace(tzinfo=timezone.utc)
                        if now >= nr_dt:
                            is_due = True
                    except Exception:
                        is_due = True

                if is_due:
                    try:
                        execute_automated_etl(user_id=user_id, trigger_type="scheduled")
                    except Exception as err:
                        print(f"[Scheduler] Error executing automated ETL for user {user_id}: {err}")

                    next_run_dt = now + timedelta(minutes=interval)
                    with get_connection() as conn:
                        conn.execute(
                            """
                            UPDATE scheduler_config
                            SET last_run_at = ?, next_run_at = ?, updated_at = ?
                            WHERE user_id = ?
                            """,
                            (now_iso, next_run_dt.isoformat(), now_iso, user_id)
                        )

        except asyncio.CancelledError:
            break
        except Exception as e:
            print(f"[Scheduler] Loop encountered error: {e}")

        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            break


@app.on_event("startup")
async def start_scheduler_service():
    """Initializes and runs the background scheduler task on FastAPI startup."""
    global _scheduler_task, _scheduler_running
    if not _scheduler_running:
        _scheduler_running = True
        try:
            _scheduler_task = asyncio.create_task(scheduler_background_loop())
        except RuntimeError:
            pass


@app.on_event("shutdown")
async def stop_scheduler_service():
    """Gracefully halts the background scheduler task on FastAPI shutdown."""
    global _scheduler_task, _scheduler_running
    _scheduler_running = False
    if _scheduler_task and not _scheduler_task.done():
        _scheduler_task.cancel()
        try:
            await _scheduler_task
        except (asyncio.CancelledError, Exception):
            pass


# -----------------------------------------------------------------------------
# Phase 5 API Endpoints
# -----------------------------------------------------------------------------
@app.get("/scheduler/status")
def get_scheduler_status(
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Returns current scheduler status and configuration for the authenticated user.
    """
    user_id = current_user["id"]
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT id, user_id, enabled, interval_minutes, last_run_at, next_run_at, updated_at
            FROM scheduler_config
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()

        if not row:
            conn.execute(
                """
                INSERT INTO scheduler_config (user_id, enabled, interval_minutes)
                VALUES (?, 0, 60)
                """,
                (user_id,)
            )
            row = conn.execute(
                """
                SELECT id, user_id, enabled, interval_minutes, last_run_at, next_run_at, updated_at
                FROM scheduler_config
                WHERE user_id = ?
                """,
                (user_id,)
            ).fetchone()

    status_data = dict(row)
    status_data["enabled"] = bool(status_data["enabled"])
    status_data["scheduler_active"] = _scheduler_running

    if status_data["enabled"]:
        msg = f"Scheduler active: running every {status_data['interval_minutes']} minutes."
        if status_data.get("next_run_at"):
            msg += f" Next run scheduled at {status_data['next_run_at']}."
    else:
        msg = "Scheduler is currently disabled."

    status_data["system_message"] = msg
    return status_data


@app.post("/scheduler/config")
def update_scheduler_config(
    config: SchedulerConfigUpdate,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Updates the scheduler configuration (enabled status, execution interval) for authenticated user.
    """
    user_id = current_user["id"]
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()

    next_run_at = None
    if config.enabled:
        next_run_at = (now + timedelta(minutes=config.interval_minutes)).isoformat()

    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO scheduler_config (user_id, enabled, interval_minutes, next_run_at, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                enabled = excluded.enabled,
                interval_minutes = excluded.interval_minutes,
                next_run_at = excluded.next_run_at,
                updated_at = excluded.updated_at
            """,
            (user_id, 1 if config.enabled else 0, config.interval_minutes, next_run_at, now_iso)
        )

        row = conn.execute(
            """
            SELECT id, user_id, enabled, interval_minutes, last_run_at, next_run_at, updated_at
            FROM scheduler_config
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()

    res = dict(row)
    res["enabled"] = bool(res["enabled"])
    res["scheduler_active"] = _scheduler_running
    res["system_message"] = (
        f"Scheduler {'enabled' if res['enabled'] else 'disabled'} (interval: {res['interval_minutes']}m)."
    )
    return res


@app.post("/pipeline/execute")
def trigger_manual_pipeline(
    req: PipelineExecuteRequest = PipelineExecuteRequest(),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Manually triggers automated ETL and data quality evaluation for the authenticated user.
    Enforces user isolation, atomic transactions, and records comprehensive telemetry.
    """
    user_id = current_user["id"]
    trigger_type = req.trigger_type or "manual"
    result = execute_automated_etl(user_id=user_id, trigger_type=trigger_type, records_to_process=req.records)
    return result


@app.get("/data-quality/summary")
def get_data_quality_summary(
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Returns latest Data Quality Score breakdown across four pillars (Completeness, Validity,
    Consistency, Uniqueness) along with recent quality report history.
    """
    user_id = current_user["id"]
    with get_connection() as conn:
        latest = conn.execute(
            """
            SELECT id, user_id, run_id, quality_score, total_records, valid_records,
                   error_count, warning_count, completeness_score, validity_score,
                   consistency_score, uniqueness_score, details_json, created_at
            FROM data_quality_reports
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (user_id,)
        ).fetchone()

        # If no report exists yet, run an automated evaluation
        if not latest:
            eval_res = execute_automated_etl(user_id=user_id, trigger_type="initial_evaluation")
            with get_connection() as conn2:
                latest = conn2.execute(
                    """
                    SELECT id, user_id, run_id, quality_score, total_records, valid_records,
                           error_count, warning_count, completeness_score, validity_score,
                           consistency_score, uniqueness_score, details_json, created_at
                    FROM data_quality_reports
                    WHERE user_id = ?
                    ORDER BY id DESC
                    LIMIT 1
                    """,
                    (user_id,)
                ).fetchone()

        history_rows = conn.execute(
            """
            SELECT id, run_id, quality_score, total_records, valid_records,
                   error_count, warning_count, created_at
            FROM data_quality_reports
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 10
            """,
            (user_id,)
        ).fetchall()

    result = dict(latest) if latest else {}
    if result.get("details_json"):
        try:
            result["details"] = json.loads(result["details_json"])
        except Exception:
            result["details"] = {}
    else:
        result["details"] = {}

    result["history"] = [dict(r) for r in history_rows]
    return result


@app.get("/data-quality/anomalies")
def get_data_quality_anomalies(
    limit: int = 50,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Returns explainable anomalies detected across steps, calories, protein, and water intake.
    """
    user_id = current_user["id"]
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, user_id, record_date, metric, value, baseline_mean, baseline_std,
                   method, severity, explanation, created_at
            FROM detected_anomalies
            WHERE user_id = ?
            ORDER BY record_date DESC, id DESC
            LIMIT ?
            """,
            (user_id, limit)
        ).fetchall()

    return [dict(r) for r in rows]


@app.get("/pipeline/monitoring")
def get_pipeline_monitoring(
    limit: int = 20,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Returns recent pipeline execution telemetry including execution duration, trigger type,
    quality score, and record counts.
    """
    user_id = current_user["id"]
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, run_id, user_id, filename, file_size_bytes, total_rows,
                   successful_rows, rejected_rows, duplicate_rows, status, error_summary,
                   started_at, completed_at, trigger_type, duration_ms, quality_score,
                   warning_count, records_examined, records_valid, records_invalid,
                   records_inserted, records_updated, records_skipped
            FROM pipeline_runs
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (user_id, limit)
        ).fetchall()

    return [dict(r) for r in rows]
