#main.py
"""
FitFlow — FastAPI Backend Service
Phase 2: Authentication & User-Specific Fitness Tracking
"""

from collections import OrderedDict, deque
from contextlib import asynccontextmanager
import asyncio
import csv
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
import hashlib
import hmac
import inspect
import io
import ipaddress
import json
import logging
import math
import mimetypes
import os
from pathlib import Path
import re
import secrets
import sqlite3
import statistics
import threading
import time
from typing import Any, Dict, List, Literal, Optional, Set, Tuple
from urllib.parse import urlparse
import uuid

import bcrypt
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator
from starlette.formparsers import MultiPartException, MultiPartParser
import turso_serverless

mimetypes.add_type("text/css", ".css")
mimetypes.add_type("text/javascript", ".js")

from db import (
    DEFAULT_DB_NAME,
    DatabaseConfigError,
    ManagedConnection,
    get_vercel_env,
    is_production_environment,
    is_vercel_deployment,
    open_connection,
    parse_bool_env,
    resolve_database_config,
)


# -----------------------------------------------------------------------------
# Logging & Secret Redaction
# -----------------------------------------------------------------------------
class ConfigError(RuntimeError):
    """Raised when application security or environment configuration is invalid."""


DEV_SECRET_KEY = "fitflow-dev-only-insecure-secret-key-do-not-use-in-production"
_INSECURE_SECRET_VALUES = frozenset({
    DEV_SECRET_KEY.lower(),
    "changeme",
    "change-me",
    "secret",
    "default",
    "dev-secret",
    "your-secret-key",
    "replace-me",
    "fitflow-secret",
})
DEV_DEFAULT_ORIGINS: Tuple[str, ...] = (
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
)
DEV_ORIGIN_REGEX = r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$"
_SENSITIVE_FIELD_NAMES = frozenset({
    "password",
    "confirm_password",
    "secret_key",
    "turso_auth_token",
    "auth_token",
    "cron_secret",
    "session_id",
    "token",
})


def _redact_sensitive_text(text: Any) -> str:
    """Scrub secret keys, auth tokens, bearer credentials, and passwords from text."""
    msg = "" if text is None else str(text)
    for env_key in ("SECRET_KEY", "TURSO_AUTH_TOKEN", "CRON_SECRET"):
        val = (os.environ.get(env_key) or "").strip()
        if val:
            msg = msg.replace(val, "[REDACTED]")
    settings = _RUNTIME_SETTINGS
    if settings is not None:
        if settings.secret_key and settings.secret_key != DEV_SECRET_KEY:
            msg = msg.replace(settings.secret_key, "[REDACTED]")
        if settings.cron_secret:
            msg = msg.replace(settings.cron_secret, "[REDACTED]")
    msg = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*", r"\1[REDACTED]", msg)
    msg = re.sub(r"://[^:/@\s]+:[^@\s]+@", "://[REDACTED]:[REDACTED]@", msg)
    return msg


class _SecretRedactingFilter(logging.Filter):
    """Ensure formatted application logs cannot leak configured secrets or tokens."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            redacted = _redact_sensitive_text(rendered)
            if redacted != rendered:
                record.msg = redacted
                record.args = ()
            if record.exc_info and record.exc_info[1] is not None:
                exc_type, exc_val, exc_tb = record.exc_info
                redacted_exc = _redact_sensitive_text(str(exc_val))
                if redacted_exc != str(exc_val):
                    try:
                        record.exc_info = (exc_type, exc_type(redacted_exc), exc_tb)
                    except Exception:
                        record.exc_info = None
        except Exception:
            pass
        return True


class _SecretRedactingFormatter(logging.Formatter):
    """Ensure the entire formatted log record (including tracebacks) redacts secrets."""

    def format(self, record: logging.LogRecord) -> str:
        return _redact_sensitive_text(super().format(record))


logger = logging.getLogger("fitflow")
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(_SecretRedactingFormatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    logger.addHandler(_handler)
logger.setLevel(logging.INFO)
if not any(isinstance(f, _SecretRedactingFilter) for f in logger.filters):
    logger.addFilter(_SecretRedactingFilter())


def _parse_positive_int_env(
    var_name: str,
    default: int,
    environ: Optional[Dict[str, str]] = None,
) -> int:
    env = os.environ if environ is None else environ
    raw = env.get(var_name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(
            f"Invalid integer value for environment variable {var_name}."
        ) from exc
    if value < 1:
        raise ConfigError(
            f"Environment variable {var_name} must be a positive integer (>= 1)."
        )
    return value


def parse_allowed_origins(
    raw_origins: Optional[str],
    is_production: bool,
) -> Tuple[List[str], Optional[str]]:
    """
    Validate and normalize the CORS ALLOWED_ORIGINS configuration.

    - Rejects `"null"` and any wildcard (`"*"`) origin when credentials are enabled.
    - Accepts an empty allowlist (`""`) cleanly for same-origin production deployments.
    - Preserves local dev origin matching only when ALLOWED_ORIGINS is unset in non-production.
    """
    if raw_origins is None:
        if is_production:
            return [], None
        return list(DEV_DEFAULT_ORIGINS), DEV_ORIGIN_REGEX

    stripped_raw = raw_origins.strip()
    if stripped_raw == "":
        return [], None

    parsed_origins: List[str] = []
    seen: Set[str] = set()
    for part in stripped_raw.split(","):
        candidate = part.strip()
        if not candidate:
            continue
        if candidate.lower() == "null":
            raise ConfigError("CORS origin 'null' is not allowed.")
        if "*" in candidate:
            raise ConfigError(
                "Wildcard CORS origins ('*') are not allowed with allow_credentials=True."
            )

        parsed = urlparse(candidate)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.netloc
            or parsed.path
            or parsed.params
            or parsed.query
            or parsed.fragment
            or parsed.username
            or parsed.password
        ):
            raise ConfigError(
                f"Invalid CORS origin {candidate!r}: expected exact scheme://host[:port] with no path, query, or wildcard."
            )

        normalized = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        if normalized not in seen:
            seen.add(normalized)
            parsed_origins.append(normalized)

    return parsed_origins, None


@dataclass(frozen=True)
class AppSettings:
    """Resolved runtime configuration with redacted string representation."""

    is_production: bool
    is_vercel: bool
    environment_name: str
    skip_startup_migrations: bool
    debug: bool
    secret_key: str
    cron_secret: Optional[str]
    cookie_secure: bool
    trust_proxy_headers: bool
    allowed_origins: Tuple[str, ...]
    allow_origin_regex: Optional[str]
    rate_limit_login_max: int
    rate_limit_login_ip_max: int
    rate_limit_login_window_seconds: int
    rate_limit_register_max: int
    rate_limit_register_account_max: int
    rate_limit_register_window_seconds: int
    rate_limit_max_entries: int
    scheduler_batch_size: int
    scheduler_time_budget_seconds: int
    scheduler_lease_seconds: int
    scheduler_max_attempts: int

    def __repr__(self) -> str:
        cron_redacted = "***" if self.cron_secret else None
        return (
            f"AppSettings(environment_name={self.environment_name!r}, "
            f"is_production={self.is_production!r}, is_vercel={self.is_vercel!r}, "
            f"skip_startup_migrations={self.skip_startup_migrations!r}, "
            f"debug={self.debug!r}, secret_key='***', cron_secret={cron_redacted!r}, "
            f"cookie_secure={self.cookie_secure!r}, "
            f"trust_proxy_headers={self.trust_proxy_headers!r}, "
            f"allowed_origins={self.allowed_origins!r})"
        )

    @classmethod
    def from_env(
        cls,
        environ: Optional[Dict[str, str]] = None,
        db_name: Optional[str] = None,
        validate_db: bool = False,
    ) -> "AppSettings":
        env = os.environ if environ is None else environ
        is_vercel = is_vercel_deployment(environ=env)
        vercel_env = get_vercel_env(environ=env)
        is_production = is_production_environment(environ=env)

        if is_vercel:
            env_name = f"vercel_{vercel_env}" if vercel_env in ("production", "preview") else "vercel_production"
        elif is_production:
            env_name = "production"
        elif vercel_env == "development":
            env_name = "vercel_development"
        else:
            env_name = (env.get("ENVIRONMENT") or "development").strip().lower() or "development"

        raw_debug = parse_bool_env("DEBUG", default=not is_production, environ=env)
        if is_production and raw_debug:
            logger.warning("DEBUG=true ignored in %s environment; forcing debug=False.", env_name)
            debug = False
        else:
            debug = False if is_production else raw_debug

        raw_secret = (env.get("SECRET_KEY") or "").strip()
        if is_production:
            if not raw_secret:
                raise ConfigError("SECRET_KEY environment variable is required in production.")
            if raw_secret.lower() in _INSECURE_SECRET_VALUES or len(raw_secret) < 32:
                raise ConfigError(
                    "SECRET_KEY is insecure or too short for production: provide a unique random secret of at least 32 characters."
                )
            secret_key = raw_secret
        else:
            secret_key = raw_secret or DEV_SECRET_KEY

        raw_cron_secret = (env.get("CRON_SECRET") or "").strip() or None

        cookie_secure = parse_bool_env("COOKIE_SECURE", default=is_production, environ=env)
        trust_proxy_headers = parse_bool_env(
            "TRUST_PROXY_HEADERS", default=is_production, environ=env
        )
        origins, origin_regex = parse_allowed_origins(env.get("ALLOWED_ORIGINS"), is_production)

        login_max = _parse_positive_int_env("RATE_LIMIT_LOGIN_MAX_ATTEMPTS", 5, env)
        login_ip_max = _parse_positive_int_env("RATE_LIMIT_LOGIN_IP_MAX_ATTEMPTS", 60, env)
        login_window = _parse_positive_int_env("RATE_LIMIT_LOGIN_WINDOW_SECONDS", 300, env)
        register_max = _parse_positive_int_env("RATE_LIMIT_REGISTER_MAX_ATTEMPTS", 40, env)
        register_acct_max = _parse_positive_int_env("RATE_LIMIT_REGISTER_ACCOUNT_MAX_ATTEMPTS", 5, env)
        register_window = _parse_positive_int_env("RATE_LIMIT_REGISTER_WINDOW_SECONDS", 600, env)
        max_entries = _parse_positive_int_env("RATE_LIMIT_MAX_ENTRIES", 10000, env)
        sched_batch = _parse_positive_int_env("SCHEDULER_BATCH_SIZE", 10, env)
        sched_budget = _parse_positive_int_env("SCHEDULER_TIME_BUDGET_SECONDS", 45, env)
        sched_lease = _parse_positive_int_env("SCHEDULER_LEASE_SECONDS", 120, env)
        sched_attempts = _parse_positive_int_env("SCHEDULER_MAX_ATTEMPTS", 3, env)

        if validate_db:
            resolve_database_config(
                db_name=db_name or DB_NAME,
                require_remote=is_production,
                environ=env,
            )

        return cls(
            is_production=is_production,
            is_vercel=is_vercel,
            environment_name=env_name,
            skip_startup_migrations=is_vercel,
            debug=debug,
            secret_key=secret_key,
            cron_secret=raw_cron_secret,
            cookie_secure=cookie_secure,
            trust_proxy_headers=trust_proxy_headers,
            allowed_origins=tuple(origins),
            allow_origin_regex=origin_regex,
            rate_limit_login_max=login_max,
            rate_limit_login_ip_max=login_ip_max,
            rate_limit_login_window_seconds=login_window,
            rate_limit_register_max=register_max,
            rate_limit_register_account_max=register_acct_max,
            rate_limit_register_window_seconds=register_window,
            rate_limit_max_entries=max_entries,
            scheduler_batch_size=sched_batch,
            scheduler_time_budget_seconds=sched_budget,
            scheduler_lease_seconds=sched_lease,
            scheduler_max_attempts=sched_attempts,
        )


_RUNTIME_SETTINGS: Optional[AppSettings] = None
_CORS_LOCK = threading.Lock()
_ACTIVE_CORS_SPEC: Tuple[Tuple[str, ...], Optional[str]] = (DEV_DEFAULT_ORIGINS, DEV_ORIGIN_REGEX)


def refresh_runtime_settings(validate_db: bool = False) -> AppSettings:
    """Resolve and cache validated runtime settings from current environment variables."""
    global _RUNTIME_SETTINGS, _ACTIVE_CORS_SPEC
    settings = AppSettings.from_env(db_name=DB_NAME, validate_db=validate_db)
    _RUNTIME_SETTINGS = settings
    with _CORS_LOCK:
        _ACTIVE_CORS_SPEC = (settings.allowed_origins, settings.allow_origin_regex)
    auth_rate_limiter.configure(max_entries=settings.rate_limit_max_entries)
    return settings


def get_runtime_settings() -> AppSettings:
    """Return active runtime settings, resolving from environment when needed."""
    return AppSettings.from_env(db_name=DB_NAME, validate_db=False)


# -----------------------------------------------------------------------------
# In-Process Thread-Safe Bounded Rate Limiter
# -----------------------------------------------------------------------------
class AuthRateLimiter:
    """
    Thread-safe in-process sliding-window rate limiter with expiration and LRU eviction.

    Limitation: Counters are stored in memory per worker process and reset on
    application restart or redeploy.
    """

    def __init__(self, max_entries: int = 10000) -> None:
        self._lock = threading.Lock()
        self._max_entries = max(1, max_entries)
        self._buckets: "OrderedDict[str, Tuple[int, deque[float]]]" = OrderedDict()

    def configure(self, max_entries: int) -> None:
        with self._lock:
            self._max_entries = max(1, max_entries)
            self._evict_overflow_locked(time.monotonic())

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()

    def size(self) -> int:
        with self._lock:
            return len(self._buckets)

    def _prune_bucket_locked(self, key: str, window_seconds: int, now: float) -> Optional[deque[float]]:
        entry = self._buckets.get(key)
        if entry is None:
            return None
        _win, dq = entry
        cutoff = now - window_seconds
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if not dq:
            del self._buckets[key]
            return None
        return dq

    def _purge_expired_locked(self, now: float) -> None:
        expired_keys = []
        for k, (win, dq) in self._buckets.items():
            cutoff = now - win
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                expired_keys.append(k)
        for k in expired_keys:
            del self._buckets[k]

    def _evict_overflow_locked(self, now: float) -> None:
        if len(self._buckets) < self._max_entries:
            return
        self._purge_expired_locked(now)
        while len(self._buckets) >= self._max_entries:
            self._buckets.popitem(last=False)

    def check_many(
        self,
        checks: List[Tuple[str, int, int]],
        now: Optional[float] = None,
    ) -> Tuple[bool, int]:
        """Check multiple `(key, limit, window_seconds)` buckets without incrementing counters."""
        ts = time.monotonic() if now is None else now
        max_retry = 0
        with self._lock:
            for key, limit, window_seconds in checks:
                dq = self._prune_bucket_locked(key, window_seconds, ts)
                if dq is not None and len(dq) >= limit:
                    retry_after = max(1, math.ceil((dq[0] + window_seconds) - ts))
                    if retry_after > max_retry:
                        max_retry = retry_after
                    self._buckets.move_to_end(key)
            if max_retry > 0:
                return False, max_retry
            return True, 0

    def record_many(
        self,
        checks: List[Tuple[str, int, int]],
        now: Optional[float] = None,
    ) -> None:
        """Record an event into each `(key, limit, window_seconds)` bucket."""
        ts = time.monotonic() if now is None else now
        with self._lock:
            for key, _limit, window_seconds in checks:
                dq = self._prune_bucket_locked(key, window_seconds, ts)
                if dq is None:
                    self._evict_overflow_locked(ts)
                    dq = deque()
                dq.append(ts)
                self._buckets[key] = (window_seconds, dq)
                self._buckets.move_to_end(key)

    def check_and_record_many(
        self,
        checks: List[Tuple[str, int, int]],
        now: Optional[float] = None,
    ) -> Tuple[bool, int]:
        """Atomically verify all limits before incrementing any bucket."""
        ts = time.monotonic() if now is None else now
        max_retry = 0
        with self._lock:
            for key, limit, window_seconds in checks:
                dq = self._prune_bucket_locked(key, window_seconds, ts)
                if dq is not None and len(dq) >= limit:
                    retry_after = max(1, math.ceil((dq[0] + window_seconds) - ts))
                    if retry_after > max_retry:
                        max_retry = retry_after
                    self._buckets.move_to_end(key)
            if max_retry > 0:
                return False, max_retry

            for key, _limit, window_seconds in checks:
                dq = self._prune_bucket_locked(key, window_seconds, ts)
                if dq is None:
                    self._evict_overflow_locked(ts)
                    dq = deque()
                dq.append(ts)
                self._buckets[key] = (window_seconds, dq)
                self._buckets.move_to_end(key)
            return True, 0

    def clear_key(self, key: str) -> None:
        with self._lock:
            self._buckets.pop(key, None)


class DatabaseAuthRateLimiter:
    """
    Shared database-backed authentication rate limiter using Turso / SQLite via db.py.

    Provides atomic cross-instance fixed-window rate limiting with expiry cleanup
    and bounded row storage. Fails closed with HTTP 503 if database storage cannot be
    reached rather than bypassing rate limiting or falling back to per-instance memory.
    """

    def __init__(self, max_entries: int = 10000, cleanup_interval_writes: int = 50) -> None:
        self._lock = threading.Lock()
        self._max_entries = max(1, max_entries)
        self._cleanup_interval_writes = max(1, cleanup_interval_writes)
        self._write_ops = 0

    def configure(self, max_entries: int) -> None:
        with self._lock:
            self._max_entries = max(1, max_entries)

    def _fail_closed(self, exc: Exception) -> None:
        logger.error(
            "Authentication rate-limiter storage unavailable: %s",
            _redact_sensitive_text(exc),
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is temporarily unavailable. Please try again shortly.",
        ) from None

    @staticmethod
    def _upsert_bucket_in_tx(
        conn: ManagedConnection,
        key: str,
        window_seconds: int,
        ts: float,
    ) -> None:
        conn.execute(
            """
            INSERT INTO auth_rate_limits (bucket_key, attempt_count, window_start, expires_at, updated_at)
            VALUES (?, 1, ?, ?, ?)
            ON CONFLICT(bucket_key) DO UPDATE SET
                attempt_count = CASE
                    WHEN auth_rate_limits.expires_at <= excluded.updated_at THEN 1
                    ELSE auth_rate_limits.attempt_count + 1
                END,
                window_start = CASE
                    WHEN auth_rate_limits.expires_at <= excluded.updated_at THEN excluded.window_start
                    ELSE auth_rate_limits.window_start
                END,
                expires_at = CASE
                    WHEN auth_rate_limits.expires_at <= excluded.updated_at THEN excluded.expires_at
                    ELSE auth_rate_limits.expires_at
                END,
                updated_at = excluded.updated_at
            """,
            (key, ts, ts + window_seconds, ts),
        )

    @staticmethod
    def _fetch_buckets_in_tx(
        conn: ManagedConnection,
        keys: List[str],
    ) -> Dict[str, Tuple[int, float]]:
        placeholders = ",".join("?" for _ in keys)
        rows = conn.execute(
            f"SELECT bucket_key, attempt_count, expires_at FROM auth_rate_limits WHERE bucket_key IN ({placeholders})",
            tuple(keys),
        ).fetchall()
        return {
            r["bucket_key"]: (int(r["attempt_count"]), float(r["expires_at"]))
            for r in rows
        }

    def _maybe_periodic_cleanup(self, ts: float) -> None:
        with self._lock:
            self._write_ops += 1
            interval = min(self._cleanup_interval_writes, max(1, self._max_entries))
            should_clean = (self._write_ops % interval) == 0
        if should_clean:
            try:
                self.cleanup_expired(now=ts)
            except Exception as exc:
                logger.warning(
                    "Rate-limiter periodic cleanup skipped: %s",
                    _redact_sensitive_text(exc),
                )

    def cleanup_expired(self, now: Optional[float] = None) -> int:
        """Delete expired buckets without touching active windows; cap total stored keys."""
        ts = time.time() if now is None else float(now)
        deleted = 0
        with get_connection() as conn:
            cur1 = conn.execute("DELETE FROM auth_rate_limits WHERE expires_at <= ?", (ts,))
            deleted += max(0, int(cur1.rowcount or 0))
            count_row = conn.execute("SELECT COUNT(*) AS cnt FROM auth_rate_limits").fetchone()
            total = int(count_row["cnt"]) if count_row else 0
            if total > self._max_entries:
                excess = total - self._max_entries
                cur2 = conn.execute(
                    """
                    DELETE FROM auth_rate_limits
                    WHERE bucket_key IN (
                        SELECT bucket_key FROM auth_rate_limits
                        ORDER BY updated_at ASC, bucket_key ASC
                        LIMIT ?
                    )
                    """,
                    (excess,),
                )
                deleted += max(0, int(cur2.rowcount or 0))
        return deleted

    def clear(self) -> None:
        """Clear local SQLite rate-limit rows for isolated test setup/teardown safely."""
        try:
            cfg = resolve_database_config(db_name=DB_NAME)
        except Exception:
            return
        if cfg.backend != "sqlite" or not cfg.db_name or not os.path.exists(cfg.db_name):
            return
        try:
            with get_connection() as conn:
                has_tbl = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='auth_rate_limits'"
                ).fetchone()
                if has_tbl:
                    conn.execute("DELETE FROM auth_rate_limits")
        except Exception:
            pass

    def size(self) -> int:
        with get_connection() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM auth_rate_limits").fetchone()
            return int(row["cnt"]) if row else 0

    def list_bucket_keys(self) -> List[str]:
        with get_connection() as conn:
            rows = conn.execute("SELECT bucket_key FROM auth_rate_limits").fetchall()
            return [str(r["bucket_key"]) for r in rows]

    def check_many(
        self,
        checks: List[Tuple[str, int, int]],
        now: Optional[float] = None,
    ) -> Tuple[bool, int]:
        """Verify rate-limit buckets without incrementing counters; fail closed on DB failure."""
        if not checks:
            return True, 0
        ts = time.time() if now is None else float(now)
        try:
            with get_connection() as conn:
                state = self._fetch_buckets_in_tx(conn, [k for k, _, _ in checks])
            max_retry = 0
            for key, limit, _window_seconds in checks:
                if key in state:
                    count, expires_at = state[key]
                    if expires_at > ts and count >= limit:
                        retry_after = max(1, math.ceil(expires_at - ts))
                        if retry_after > max_retry:
                            max_retry = retry_after
            if max_retry > 0:
                return False, max_retry
            return True, 0
        except HTTPException:
            raise
        except Exception as exc:
            self._fail_closed(exc)

    def record_many(
        self,
        checks: List[Tuple[str, int, int]],
        now: Optional[float] = None,
    ) -> None:
        """Atomically increment each rate-limit bucket; fail closed on DB failure."""
        if not checks:
            return
        ts = time.time() if now is None else float(now)
        try:
            with get_connection() as conn:
                for key, _limit, window_seconds in checks:
                    self._upsert_bucket_in_tx(conn, key, window_seconds, ts)
            self._maybe_periodic_cleanup(ts)
        except HTTPException:
            raise
        except Exception as exc:
            self._fail_closed(exc)

    def check_and_record_many(
        self,
        checks: List[Tuple[str, int, int]],
        now: Optional[float] = None,
    ) -> Tuple[bool, int]:
        """Atomically enforce and increment rate-limit buckets under DB write serialization."""
        if not checks:
            return True, 0
        ts = time.time() if now is None else float(now)
        try:
            with get_connection() as conn:
                for key, _limit, window_seconds in checks:
                    self._upsert_bucket_in_tx(conn, key, window_seconds, ts)
                state = self._fetch_buckets_in_tx(conn, [k for k, _, _ in checks])

                max_retry = 0
                for key, limit, _window_seconds in checks:
                    count, expires_at = state.get(key, (0, ts))
                    if count > limit:
                        retry_after = max(1, math.ceil(expires_at - ts))
                        if retry_after > max_retry:
                            max_retry = retry_after

                if max_retry > 0:
                    conn.rollback()
                    return False, max_retry

            self._maybe_periodic_cleanup(ts)
            return True, 0
        except HTTPException:
            raise
        except Exception as exc:
            self._fail_closed(exc)

    def clear_key(self, key: str) -> None:
        try:
            with get_connection() as conn:
                conn.execute("DELETE FROM auth_rate_limits WHERE bucket_key = ?", (key,))
        except HTTPException:
            raise
        except Exception as exc:
            self._fail_closed(exc)

    def clear_key_and_record(
        self,
        clear_bucket_key: str,
        checks: List[Tuple[str, int, int]],
        now: Optional[float] = None,
    ) -> None:
        """Clear failed-attempt bucket and record IP login event atomically."""
        ts = time.time() if now is None else float(now)
        try:
            with get_connection() as conn:
                conn.execute("DELETE FROM auth_rate_limits WHERE bucket_key = ?", (clear_bucket_key,))
                for key, _limit, window_seconds in checks:
                    self._upsert_bucket_in_tx(conn, key, window_seconds, ts)
            self._maybe_periodic_cleanup(ts)
        except HTTPException:
            raise
        except Exception as exc:
            self._fail_closed(exc)


auth_rate_limiter = DatabaseAuthRateLimiter(max_entries=10000)


def _hash_rate_limit_identifier(secret_key: str, raw_identifier: str) -> str:
    """One-way keyed digest so raw emails/credentials are never stored in rate-limiter memory."""
    normalized = (raw_identifier or "").strip().lower().encode("utf-8")
    return hmac.new(secret_key.encode("utf-8"), normalized, hashlib.sha256).hexdigest()[:32]


def _parse_valid_ip(raw_candidate: str) -> Optional[str]:
    """Validate and normalize an IPv4 or IPv6 address token, rejecting malformed inputs."""
    token = (raw_candidate or "").strip()
    if not token or len(token) > 100 or any(c.isspace() for c in token):
        return None
    if token.startswith("[") and "]" in token:
        inner, rest = token[1:].split("]", 1)
        if rest and not (rest.startswith(":") and rest[1:].isdigit()):
            return None
        token = inner
    elif token.count(":") == 1:
        host_part, port_part = token.split(":", 1)
        if port_part.isdigit():
            token = host_part
    try:
        return str(ipaddress.ip_address(token))
    except ValueError:
        return None


def _extract_valid_forwarded_ip(header_value: Optional[str]) -> Optional[str]:
    """Extract the first syntactically valid IP address from a forwarded-for header."""
    if not header_value:
        return None
    for part in header_value.split(","):
        parsed = _parse_valid_ip(part)
        if parsed is not None:
            return parsed
    return None


def get_client_ip(request: Request, settings: Optional[AppSettings] = None) -> str:
    """
    Resolve client IP safely.

    Only trusts forwarding headers when `trust_proxy_headers` is enabled (Vercel/Render
    deployments), checking Vercel's `x-vercel-forwarded-for` header before
    `x-forwarded-for`, and validating addresses to reject spoofed/malformed inputs.
    """
    cfg = settings or get_runtime_settings()
    if cfg.trust_proxy_headers:
        for hdr in ("x-vercel-forwarded-for", "x-forwarded-for"):
            ip_val = _extract_valid_forwarded_ip(request.headers.get(hdr))
            if ip_val is not None:
                return ip_val

    if request.client and request.client.host:
        peer_host = request.client.host.strip()
        if peer_host == "testclient":
            return peer_host
        parsed_peer = _parse_valid_ip(peer_host)
        if parsed_peer is not None:
            return parsed_peer
    return "unknown"


def _rate_limit_exceeded_exception(retry_after: int) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail="Too many authentication attempts. Please try again later.",
        headers={"Retry-After": str(max(1, retry_after))},
    )


class DynamicCORSMiddleware:
    """
    CORS middleware delegate wrapping Starlette's CORSMiddleware using validated
    runtime origins resolved on application startup.
    """

    def __init__(self, asgi_app: Any) -> None:
        self._asgi_app = asgi_app
        self._lock = threading.Lock()
        self._cached_spec: Optional[Tuple[Tuple[str, ...], Optional[str]]] = None
        self._delegate: Optional[CORSMiddleware] = None

    def _get_delegate(self) -> CORSMiddleware:
        with _CORS_LOCK:
            spec = _ACTIVE_CORS_SPEC
        with self._lock:
            if self._delegate is None or self._cached_spec != spec:
                origins, regex = spec
                self._delegate = CORSMiddleware(
                    app=self._asgi_app,
                    allow_origins=list(origins),
                    allow_origin_regex=regex,
                    allow_credentials=True,
                    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
                    allow_headers=["Authorization", "Content-Type", "X-Filename", "X-Session-ID"],
                )
                self._cached_spec = spec
            return self._delegate

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        delegate = self._get_delegate()
        if scope["type"] != "http":
            await delegate(scope, receive, send)
            return

        async def _send_guarded(message: Any) -> None:
            if message.get("type") == "http.response.start":
                raw_headers = message.get("headers", [])
                has_allow_origin = any(
                    k.lower() == b"access-control-allow-origin" for k, _ in raw_headers
                )
                if not has_allow_origin:
                    message = {
                        **message,
                        "headers": [
                            (k, v)
                            for k, v in raw_headers
                            if k.lower() != b"access-control-allow-credentials"
                        ],
                    }
            await send(message)

        await delegate(scope, receive, _send_guarded)


class SecurityHeadersMiddleware:
    """Attach baseline HTTP security headers without buffering ASGI request streams."""

    def __init__(self, asgi_app: Any) -> None:
        self._asgi_app = asgi_app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self._asgi_app(scope, receive, send)
            return

        path = scope.get("path", "")

        async def _send_with_headers(message: Any) -> None:
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers", []))
                existing_names = {k.lower() for k, _ in headers}
                defaults = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"strict-origin-when-cross-origin"),
                ]
                if path.startswith("/auth/"):
                    defaults.append((b"cache-control", b"no-store"))
                for name, value in defaults:
                    if name not in existing_names:
                        headers.append((name, value))
                message = {**message, "headers": headers}
            await send(message)

        await self._asgi_app(scope, receive, _send_with_headers)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Validate runtime security configuration, optionally initialize local schema and local scheduler."""
    settings = refresh_runtime_settings(validate_db=True)
    _app.debug = settings.debug
    auth_rate_limiter.configure(max_entries=settings.rate_limit_max_entries)
    if settings.skip_startup_migrations:
        logger.info(
            "Skipping automatic startup migrations and background scheduler in %s; "
            "run migrate.py before deploy and trigger scheduler via Vercel Schedules.",
            settings.environment_name,
        )
        if not settings.cron_secret:
            logger.warning(
                "CRON_SECRET is not configured in %s; scheduled requests to "
                "POST /internal/scheduler/tick will fail closed with HTTP 401.",
                settings.environment_name,
            )
    else:
        await asyncio.to_thread(init_and_migrate_database)
        await start_scheduler_service()
    try:
        yield
    finally:
        if _scheduler_running or _scheduler_task is not None:
            await stop_scheduler_service()


app = FastAPI(
    title="FitFlow API",
    description="Fitness Analytics, Automated ETL Pipeline & Data Quality Monitoring",
    version="5.0.0",
    debug=False,
    lifespan=lifespan,
)


def _sanitize_validation_value(val: Any) -> Any:
    """Recursively scrub sensitive dict keys, long strings, and non-finite floats for JSON 422 responses."""
    if isinstance(val, float):
        return str(val) if not math.isfinite(val) else val
    if isinstance(val, str):
        return f"<{len(val)} chars>" if len(val) > 200 else val
    if isinstance(val, dict):
        return {
            k: (
                "[REDACTED]"
                if str(k).lower() in _SENSITIVE_FIELD_NAMES
                else _sanitize_validation_value(v)
            )
            for k, v in val.items()
        }
    if isinstance(val, (list, tuple)):
        return [_sanitize_validation_value(item) for item in val]
    return val


def _sanitize_validation_errors(errors: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Strip sensitive input values (passwords/tokens), non-finite floats, and long strings from 422 errors."""
    sanitized: List[Dict[str, Any]] = []
    for err in errors:
        entry = dict(err)
        loc = entry.get("loc") or ()
        loc_lower = {str(part).lower() for part in loc}
        if loc_lower & _SENSITIVE_FIELD_NAMES:
            entry.pop("input", None)
        elif "input" in entry:
            entry["input"] = _sanitize_validation_value(entry["input"])
        if "ctx" in entry:
            entry["ctx"] = _sanitize_validation_value(entry["ctx"])
        sanitized.append(entry)
    return sanitized


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """Preserve readable field validation messages while protecting sensitive inputs."""
    encoded = jsonable_encoder(
        _sanitize_validation_errors(list(exc.errors())),
        custom_encoder={Exception: lambda err: _redact_sensitive_text(str(err))},
    )
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content={"detail": encoded},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    """Log sanitized server-side error details and return a generic 500 response without leaks."""
    logger.exception(
        "Unhandled server exception on %s %s: %s",
        request.method,
        request.url.path,
        _redact_sensitive_text(str(exc)),
    )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal server error occurred. Please try again later."},
    )


# -----------------------------------------------------------------------------
# CORS Configuration (Validated via DynamicCORSMiddleware on Startup)
# -----------------------------------------------------------------------------
try:
    _init_settings = AppSettings.from_env(validate_db=False)
    _ACTIVE_CORS_SPEC = (_init_settings.allowed_origins, _init_settings.allow_origin_regex)
except (ConfigError, DatabaseConfigError):
    # Strict startup validation runs during lifespan; keep safe empty default at import time.
    _ACTIVE_CORS_SPEC = ((), None)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(DynamicCORSMiddleware)

# -----------------------------------------------------------------------------
# Database Setup & Migration
# -----------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
DB_NAME = DEFAULT_DB_NAME

SESSION_COOKIE_NAME = "fitflow_session"
SESSION_DURATION_DAYS = 7


def get_connection() -> ManagedConnection:
    """Return a context-managed SQLite or Turso Serverless database connection."""
    return open_connection(db_name=DB_NAME)


def init_and_migrate_database():
    """
    Initializes tables and performs non-destructive schema migrations.
    Preserves all existing Phase 1 unowned records intact with user_id = NULL.
    """
    with get_connection() as conn:
        # 1. Users and Sessions tables
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);

            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
            CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
        """)

        cursor = conn.cursor()

        # 2. Fitness records table check & Phase 1 -> Phase 2 migration
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='fitness_records';")
        has_fitness_records = cursor.fetchone() is not None

        if not has_fitness_records:
            conn.executescript("""
                CREATE TABLE fitness_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                    record_date TEXT NOT NULL,
                    steps INTEGER NOT NULL DEFAULT 0,
                    calories INTEGER NOT NULL DEFAULT 0,
                    protein REAL NOT NULL DEFAULT 0,
                    water INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(user_id, record_date)
                );
                CREATE INDEX IF NOT EXISTS idx_fitness_records_user_date ON fitness_records(user_id, record_date);
            """)
        else:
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

        # 3. Remaining Phase 3-5 tables and indexes
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS user_goals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                steps_goal INTEGER NOT NULL DEFAULT 10000,
                calories_goal INTEGER NOT NULL DEFAULT 2500,
                protein_goal REAL NOT NULL DEFAULT 120,
                water_goal INTEGER NOT NULL DEFAULT 3000,
                updated_at TEXT NOT NULL DEFAULT (datetime('now')),
                UNIQUE(user_id)
            );
            CREATE INDEX IF NOT EXISTS idx_user_goals_user_id ON user_goals(user_id);

            CREATE TABLE IF NOT EXISTS user_achievements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                achievement_key TEXT NOT NULL,
                achievement_name TEXT NOT NULL,
                description TEXT NOT NULL,
                achieved_at TEXT NOT NULL,
                UNIQUE(user_id, achievement_key)
            );
            CREATE INDEX IF NOT EXISTS idx_user_achievements_user_id ON user_achievements(user_id);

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
                completed_at TEXT NOT NULL,
                trigger_type TEXT DEFAULT 'csv_import',
                duration_ms INTEGER DEFAULT 0,
                quality_score REAL DEFAULT 100.0,
                warning_count INTEGER DEFAULT 0,
                records_examined INTEGER DEFAULT 0,
                records_valid INTEGER DEFAULT 0,
                records_invalid INTEGER DEFAULT 0,
                records_inserted INTEGER DEFAULT 0,
                records_updated INTEGER DEFAULT 0,
                records_skipped INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_pipeline_runs_user_id ON pipeline_runs(user_id);
            CREATE INDEX IF NOT EXISTS idx_pipeline_runs_run_id ON pipeline_runs(run_id);

            CREATE TABLE IF NOT EXISTS pipeline_run_errors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL REFERENCES pipeline_runs(run_id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                row_number INTEGER NOT NULL,
                field_name TEXT,
                error_reason TEXT NOT NULL,
                raw_data TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_pipeline_run_errors_run_id ON pipeline_run_errors(run_id);
            CREATE INDEX IF NOT EXISTS idx_pipeline_run_errors_user_id ON pipeline_run_errors(user_id);

            CREATE TABLE IF NOT EXISTS scheduler_config (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
                enabled INTEGER NOT NULL DEFAULT 0,
                interval_minutes INTEGER NOT NULL DEFAULT 60,
                last_run_at TEXT,
                next_run_at TEXT,
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE INDEX IF NOT EXISTS idx_scheduler_config_user_id ON scheduler_config(user_id);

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
            );
            CREATE INDEX IF NOT EXISTS idx_data_quality_reports_user_id ON data_quality_reports(user_id);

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
            );
            CREATE INDEX IF NOT EXISTS idx_detected_anomalies_user_id ON detected_anomalies(user_id);
            CREATE INDEX IF NOT EXISTS idx_detected_anomalies_date ON detected_anomalies(record_date);

            CREATE TABLE IF NOT EXISTS auth_rate_limits (
                bucket_key TEXT PRIMARY KEY,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                window_start REAL NOT NULL,
                expires_at REAL NOT NULL,
                updated_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_auth_rate_limits_expires_at ON auth_rate_limits(expires_at);

            CREATE TABLE IF NOT EXISTS scheduler_job_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                scheduled_occurrence TEXT NOT NULL,
                execution_id TEXT,
                status TEXT NOT NULL,
                claim_token TEXT,
                lease_expires_at TEXT,
                attempts INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 3,
                last_error TEXT,
                pipeline_run_id TEXT,
                claimed_at TEXT,
                completed_at TEXT,
                updated_at TEXT NOT NULL DEFAULT (datetime('now')),
                UNIQUE(user_id, scheduled_occurrence)
            );
            CREATE INDEX IF NOT EXISTS idx_scheduler_job_runs_status ON scheduler_job_runs(status, lease_expires_at);
            CREATE INDEX IF NOT EXISTS idx_scheduler_job_runs_user ON scheduler_job_runs(user_id, id DESC);

            CREATE TABLE IF NOT EXISTS scheduler_trigger_deliveries (
                execution_id TEXT PRIMARY KEY,
                scheduled_at TEXT,
                status TEXT NOT NULL,
                claim_token TEXT,
                lease_expires_at TEXT,
                summary_json TEXT,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
        """)

        # 3b. Phase 4B: Safely upgrade existing scheduler_trigger_deliveries if created prior to claim_token
        cursor.execute("PRAGMA table_info(scheduler_trigger_deliveries);")
        existing_delivery_cols = {row["name"] for row in cursor.fetchall()}
        if "claim_token" not in existing_delivery_cols:
            cursor.execute("ALTER TABLE scheduler_trigger_deliveries ADD COLUMN claim_token TEXT;")

        # 4. Phase 5: Safely add telemetry columns to pipeline_runs if missing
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
        alter_stmts = [
            f"ALTER TABLE pipeline_runs ADD COLUMN {col_name} {col_type};"
            for col_name, col_type in new_cols.items()
            if col_name not in existing_cols
        ]
        if alter_stmts:
            conn.executescript("\n".join(alter_stmts))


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


def create_session(conn: ManagedConnection, user_id: int) -> str:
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


def delete_session(conn: ManagedConnection, session_id: str):
    """Deletes a session from the database."""
    conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))


def set_auth_cookie(response: Response, session_id: str, request: Request = None):
    """Sets HttpOnly session cookie with environment-aware Secure attribute."""
    settings = get_runtime_settings()
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session_id,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=SESSION_DURATION_DAYS * 86400,
        path="/",
    )


def clear_auth_cookie(response: Response):
    """Clears the HttpOnly session cookie using matching security attributes."""
    settings = get_runtime_settings()
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )


# -----------------------------------------------------------------------------
# Authentication Dependency
# -----------------------------------------------------------------------------
def get_current_user(request: Request) -> Dict[str, Any]:
    """
    Dependency that derives the authenticated user from the server-managed session.
    Checks HttpOnly cookie first, then Authorization Bearer header or X-Session-ID.
    Returns the user dict if valid; raises HTTP 401 otherwise.
    Synchronous function so FastAPI executes it in AnyIO's threadpool without
    blocking the event loop on remote Turso HTTP requests.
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

    @field_validator("protein")
    @classmethod
    def validate_finite_protein(cls, v: float) -> float:
        if not math.isfinite(v):
            raise ValueError("Protein value must be a finite number")
        return v


# -----------------------------------------------------------------------------
# Public & System Endpoints (Phase 1 Preserved at /api/info)
# -----------------------------------------------------------------------------
@app.get("/api/info")
def api_info():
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
    settings = get_runtime_settings()
    client_ip = get_client_ip(request, settings)
    acct_digest = _hash_rate_limit_identifier(settings.secret_key, data.email)
    reg_checks = [
        (f"reg:ip:{client_ip}", settings.rate_limit_register_max, settings.rate_limit_register_window_seconds),
        (f"reg:acct:{acct_digest}", settings.rate_limit_register_account_max, settings.rate_limit_register_window_seconds),
    ]
    allowed, retry_after = auth_rate_limiter.check_and_record_many(reg_checks)
    if not allowed:
        raise _rate_limit_exceeded_exception(retry_after)

    # Short read check before password hashing so neither SQLite locks nor remote
    # Turso streams remain open across CPU-heavy bcrypt hashing.
    with get_connection() as conn:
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

    try:
        with get_connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO users (full_name, email, password_hash, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (data.full_name, data.email, pwd_hash, now_str)
            )
            user_id = cursor.lastrowid
            session_id = create_session(conn, user_id)
    except (sqlite3.IntegrityError, turso_serverless.IntegrityError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An account with this email address already exists"
        ) from None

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
    settings = get_runtime_settings()
    client_ip = get_client_ip(request, settings)
    acct_digest = _hash_rate_limit_identifier(settings.secret_key, data.email)
    acct_key = f"login:acct:{client_ip}:{acct_digest}"
    ip_key = f"login:ip:{client_ip}"
    login_checks = [
        (acct_key, settings.rate_limit_login_max, settings.rate_limit_login_window_seconds),
        (ip_key, settings.rate_limit_login_ip_max, settings.rate_limit_login_window_seconds),
    ]
    allowed, retry_after = auth_rate_limiter.check_many(login_checks)
    if not allowed:
        raise _rate_limit_exceeded_exception(retry_after)

    # Fetch user record in a short read transaction before CPU-heavy bcrypt verification
    # so neither SQLite nor remote Turso streams stay open across password checks or limiter writes.
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id, full_name, email, password_hash, created_at FROM users WHERE email = ? COLLATE NOCASE",
            (data.email,)
        ).fetchone()
        user_record = dict(row) if row else None

    if not user_record or not verify_password(data.password, user_record["password_hash"]):
        recorded, retry_after = auth_rate_limiter.check_and_record_many(login_checks)
        if not recorded:
            raise _rate_limit_exceeded_exception(retry_after)
        # Clear generic error without revealing existence of user
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password"
        )

    auth_rate_limiter.clear_key_and_record(
        acct_key,
        [(ip_key, settings.rate_limit_login_ip_max, settings.rate_limit_login_window_seconds)],
    )

    with get_connection() as conn:
        session_id = create_session(conn, user_record["id"])
        set_auth_cookie(response, session_id, request)

    return {
        "message": "Login successful",
        "user": {
            "id": user_record["id"],
            "full_name": user_record["full_name"],
            "email": user_record["email"],
            "created_at": user_record["created_at"]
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
    record_date: Optional[date] = None,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """
    Returns fitness record for the authenticated user on the requested date.
    Returns 0-valued record if no log exists for this date.
    """
    user_id = current_user["id"]
    target_date = record_date or date.today()
    date_str = target_date.isoformat()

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
    limit: Optional[int] = Query(default=None, ge=1, le=5000),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Returns historical records for the authenticated user only.
    Sorted in chronological order (record_date ASC).
    """
    user_id = current_user["id"]

    with get_connection() as conn:
        if limit is not None:
            rows = conn.execute(
                """
                SELECT id, user_id, record_date, steps, calories, protein, water
                FROM fitness_records
                WHERE user_id = ?
                ORDER BY record_date ASC
                LIMIT ?
                """,
                (user_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, user_id, record_date, steps, calories, protein, water
                FROM fitness_records
                WHERE user_id = ?
                ORDER BY record_date ASC
                """,
                (user_id,),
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

    @field_validator("protein_goal")
    @classmethod
    def validate_finite_protein_goal(cls, v: float) -> float:
        if not math.isfinite(v):
            raise ValueError("Protein goal must be a finite number")
        return v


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
def _get_user_goals(conn: ManagedConnection, user_id: int) -> Dict[str, Any]:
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
    limit: int = Query(default=12, ge=1, le=100),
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
        achievements_to_insert = [
            (user_id, item["key"], item["name"], item["description"], now_str)
            for item in _ACHIEVEMENT_CATALOG
            if earned_keys.get(item["key"])
        ]
        if achievements_to_insert:
            conn.executemany(
                """
                INSERT OR IGNORE INTO user_achievements
                    (user_id, achievement_key, achievement_name, description, achieved_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                achievements_to_insert,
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

MAX_UPLOAD_SIZE_BYTES = 3_500_000  # Exact 3.5 MB raw CSV byte limit (Vercel compatible)
MAX_UPLOAD_METADATA_BYTES = 65_536  # 64 KB bound across form metadata fields
MAX_MULTIPART_REQUEST_BYTES = 4_000_000  # 4.0 MB total HTTP request body cap (< 4.5 MB Vercel Hobby limit)
MAX_PREVIEW_ROWS_LIMIT = 100
MAX_CSV_ROWS = 50000
MAX_CSV_COLUMNS = 50
ALLOWED_DEST_FIELDS = {"record_date", "steps", "calories", "protein", "water"}


async def _parse_bounded_multipart_upload(
    request: Request,
    *,
    max_file_bytes: int = MAX_UPLOAD_SIZE_BYTES,
    max_request_bytes: int = MAX_MULTIPART_REQUEST_BYTES,
    max_metadata_bytes: int = MAX_UPLOAD_METADATA_BYTES,
) -> Tuple[bytes, str, Dict[str, str]]:
    """
    Streamingly parse a `multipart/form-data` CSV upload while enforcing:
    - Complete HTTP request body cap (`max_request_bytes` < Vercel 4.5 MB edge limit)
    - Metadata field size cap (`max_metadata_bytes`)
    - Exact raw CSV file byte limit (`max_file_bytes` == 3,500,000 bytes)
    Raises HTTP 413 cleanly without buffering unbounded payloads into memory.
    """
    content_type = (request.headers.get("content-type") or "").lower()
    if "multipart/form-data" not in content_type:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="CSV upload must use multipart/form-data with a 'file' field.",
        )

    content_length_raw = request.headers.get("content-length")
    if content_length_raw is not None:
        try:
            content_length = int(content_length_raw.strip())
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid Content-Length header.")
        if content_length < 0:
            raise HTTPException(status_code=400, detail="Invalid Content-Length header.")
        if content_length > max_request_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Request size exceeds safe upload limit for 3.5 MB CSV uploads.",
            )

    total_streamed = 0

    async def _bounded_stream():
        nonlocal total_streamed
        async for chunk in request.stream():
            if not chunk:
                continue
            total_streamed += len(chunk)
            if total_streamed > max_request_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail="Request size exceeds safe upload limit for 3.5 MB CSV uploads.",
                )
            yield chunk

    parser = MultiPartParser(
        headers=request.headers,
        stream=_bounded_stream(),
        max_files=1,
        max_fields=20,
        max_part_size=max_metadata_bytes,
    )
    try:
        form = await parser.parse()
    except HTTPException:
        raise
    except MultiPartException as exc:
        err_msg = str(exc).lower()
        if "exceeded maximum size" in err_msg:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Upload metadata exceeds maximum allowed size limit.",
            ) from None
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid multipart/form-data upload payload.",
        ) from None

    try:
        upload = form.get("file")
        if upload is None or isinstance(upload, str) or not hasattr(upload, "read"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing required 'file' upload field in multipart/form-data.",
            )

        fields: Dict[str, str] = {}
        total_meta_bytes = 0
        for key, val in form.multi_items():
            if key == "file" or not isinstance(val, str):
                continue
            total_meta_bytes += len(val.encode("utf-8"))
            if total_meta_bytes > max_metadata_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail="Upload metadata exceeds maximum allowed size limit.",
                )
            fields[key] = val

        # Read at most max_file_bytes + 1 so 3,500,000 passes and 3,500,001 rejects cleanly
        file_chunks: List[bytes] = []
        file_total = 0
        while True:
            chunk = await upload.read(65536)
            if not chunk:
                break
            file_total += len(chunk)
            if file_total > max_file_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail="Maximum CSV file size is 3.5 MB (3,500,000 bytes).",
                )
            file_chunks.append(chunk)

        raw_filename = fields.get("filename") or getattr(upload, "filename", None) or request.headers.get("x-filename") or "uploaded_data.csv"
        filename = str(raw_filename).strip()[:255] or "uploaded_data.csv"
        return b"".join(file_chunks), filename, fields
    finally:
        await form.close()


def _decode_csv_bytes(file_bytes: bytes) -> str:
    """Decode uploaded CSV bytes strictly as UTF-8 (with optional BOM) and reject binary NULs."""
    if len(file_bytes) > MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Maximum CSV file size is 3.5 MB (3,500,000 bytes).",
        )
    if b"\x00" in file_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid CSV file: null bytes are not allowed.",
        )
    try:
        return file_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid file encoding: CSV file must be valid UTF-8 text.",
        ) from None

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


def _get_existing_record_dates(user_id: int) -> Set[str]:
    """Fetch existing fitness record dates for a user."""
    with get_connection() as conn:
        return {
            r["record_date"]
            for r in conn.execute(
                "SELECT record_date FROM fitness_records WHERE user_id = ?",
                (user_id,),
            ).fetchall()
        }


@app.post("/pipeline/preview")
async def pipeline_preview(
    request: Request,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Parses and inspects uploaded multipart CSV dataset without altering the database.
    Detects headers, auto-maps columns, validates sample rows, and identifies potential duplicates.
    """
    file_bytes, filename, fields = await _parse_bounded_multipart_upload(request)

    max_preview = 10
    if "max_preview_rows" in fields and fields["max_preview_rows"].strip() != "":
        raw_val = fields["max_preview_rows"].strip()
        try:
            parsed_max = int(raw_val)
        except ValueError:
            raise HTTPException(
                status_code=422,
                detail=f"max_preview_rows must be an integer between 1 and {MAX_PREVIEW_ROWS_LIMIT}.",
            ) from None
        if parsed_max < 1 or parsed_max > MAX_PREVIEW_ROWS_LIMIT:
            raise HTTPException(
                status_code=422,
                detail=f"max_preview_rows must be between 1 and {MAX_PREVIEW_ROWS_LIMIT}.",
            )
        max_preview = parsed_max

    csv_text = _decode_csv_bytes(file_bytes)

    if not csv_text or not csv_text.strip():
        raise HTTPException(status_code=400, detail="Uploaded CSV file is empty.")

    # Parse CSV structure
    try:
        f = io.StringIO(csv_text.strip(), newline="")
        reader = csv.reader(f)
        headers = next(reader, None)
    except csv.Error:
        raise HTTPException(status_code=400, detail="Failed to parse CSV content.")

    if not headers or len(headers) == 0:
        raise HTTPException(status_code=400, detail="CSV does not contain valid column headers.")

    # Clean headers
    headers = [h.strip() for h in headers if h.strip()]
    if not headers:
        raise HTTPException(status_code=400, detail="CSV header row is empty.")
    if len(headers) > MAX_CSV_COLUMNS:
        raise HTTPException(
            status_code=400,
            detail=f"CSV contains too many columns ({len(headers)}); maximum allowed is {MAX_CSV_COLUMNS}.",
        )

    detected_mapping = _detect_column_mapping(headers)

    # Read bounded CSV rows
    f.seek(0)
    dict_reader = csv.DictReader(f)
    all_rows: List[Dict[str, str]] = []
    for r in dict_reader:
        if len(all_rows) >= MAX_CSV_ROWS:
            raise HTTPException(
                status_code=413,
                detail=f"CSV dataset exceeds maximum allowed limit of {MAX_CSV_ROWS} rows.",
            )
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
    existing_db_dates = await asyncio.to_thread(_get_existing_record_dates, user_id)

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
                        if not math.isfinite(n):
                            raise ValueError("non-finite")
                        if n < 0:
                            row_has_error = True
                            if len(sample_errors) < 10:
                                sample_errors.append({
                                    "row_number": idx,
                                    "field_name": src,
                                    "error_reason": f"Negative value {n} is not permitted for {dest}"
                                })
                    except (ValueError, TypeError):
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


def _execute_csv_import_sync(
    user_id: int,
    filename: str,
    file_size_bytes: int,
    all_rows: List[Dict[str, Any]],
    column_mapping: Dict[str, str],
    duplicate_policy: str,
    src_date_col: str,
) -> Dict[str, Any]:
    """Run CSV validation and transactional DB import in a threadpool-safe sync function."""
    total_rows = len(all_rows)
    run_id = f"run_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}_{secrets.token_hex(4)}"
    started_at = datetime.now(timezone.utc).isoformat()

    rejected_rows = 0
    errors_to_store: List[Dict[str, Any]] = []
    valid_records: List[Tuple[int, str, int, int, float, int]] = []
    seen_dates_in_file: Set[str] = set()

    # Perform all CPU parsing and row validation in Python before acquiring a DB write lock.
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
                    raw_num = float(s_val)
                    if not math.isfinite(raw_num):
                        raise ValueError("non-finite")
                    if dest in ("steps", "calories", "water"):
                        num_val = int(raw_num)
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
                        prot_val = round(raw_num, 1)
                        if prot_val < 0:
                            row_errors.append((src, f"Negative value '{s_val}' for protein"))
                        elif prot_val > 1000.0:
                            row_errors.append((src, f"Value '{prot_val}' exceeds maximum protein (1,000 g)"))
                        else:
                            metrics["protein"] = prot_val
                except (ValueError, TypeError, OverflowError):
                    row_errors.append((src, f"Non-numeric value '{s_val}' for {dest}"))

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

        valid_records.append((
            user_id,
            parsed_date,
            metrics["steps"],
            metrics["calories"],
            metrics["protein"],
            metrics["water"],
        ))

    successful_rows = 0
    duplicate_rows = 0

    with get_connection() as conn:
        # Execute DML directly without an uncommitted prior SELECT so SQLite/libSQL never
        # faces a read-to-write lock upgrade race or redundant conflict checks.
        if valid_records:
            if duplicate_policy == "upsert":
                conn.executemany(
                    """
                    INSERT INTO fitness_records (user_id, record_date, steps, calories, protein, water)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(user_id, record_date) DO UPDATE SET
                        steps = excluded.steps,
                        calories = excluded.calories,
                        protein = excluded.protein,
                        water = excluded.water
                    """,
                    valid_records,
                )
                successful_rows = len(valid_records)
            else:  # skip
                cur = conn.executemany(
                    """
                    INSERT OR IGNORE INTO fitness_records (user_id, record_date, steps, calories, protein, water)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    valid_records,
                )
                inserted_now = max(0, int(cur.rowcount or 0))
                successful_rows = inserted_now
                duplicate_rows = max(0, len(valid_records) - inserted_now)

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


@app.post("/pipeline/import")
async def pipeline_import(
    request: Request,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Executes ETL Pipeline: Extracts multipart CSV bytes according to column_mapping,
    transforms/validates rows, and loads records into fitness_records atomically.
    Logs execution history into pipeline_runs and diagnostic details into pipeline_run_errors.
    """
    user_id = current_user["id"]
    file_bytes, filename, fields = await _parse_bounded_multipart_upload(request)
    csv_text = _decode_csv_bytes(file_bytes)

    raw_mapping_field = fields.get("column_mapping")
    if raw_mapping_field is None or raw_mapping_field.strip() == "":
        raw_mapping: Any = {}
    else:
        try:
            raw_mapping = json.loads(raw_mapping_field)
        except json.JSONDecodeError:
            raise HTTPException(status_code=422, detail="column_mapping must be valid JSON object.") from None

    if not isinstance(raw_mapping, dict):
        raise HTTPException(status_code=422, detail="column_mapping must be a dictionary.")
    if len(raw_mapping) > MAX_CSV_COLUMNS:
        raise HTTPException(status_code=400, detail="Too many columns in column_mapping.")

    column_mapping: Dict[str, str] = {
        str(k): str(v) if v is not None else "" for k, v in raw_mapping.items()
    }
    duplicate_policy = (fields.get("duplicate_policy") or "skip").strip() or "skip"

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

    # Parse bounded CSV rows
    try:
        f = io.StringIO(csv_text.strip(), newline="")
        dict_reader = csv.DictReader(f)
        all_rows: List[Dict[str, Any]] = []
        for row in dict_reader:
            if len(all_rows) >= MAX_CSV_ROWS:
                raise HTTPException(
                    status_code=413,
                    detail=f"CSV dataset exceeds maximum allowed limit of {MAX_CSV_ROWS} rows.",
                )
            all_rows.append(row)
    except csv.Error:
        raise HTTPException(status_code=400, detail="Malformed CSV payload.")

    total_rows = len(all_rows)
    if total_rows == 0:
        raise HTTPException(status_code=400, detail="CSV dataset contains 0 rows to import.")

    file_size_bytes = len(file_bytes)
    src_date_col = next(src for src, dest in column_mapping.items() if dest == "record_date")

    return await asyncio.to_thread(
        _execute_csv_import_sync,
        user_id,
        filename,
        file_size_bytes,
        all_rows,
        column_mapping,
        duplicate_policy,
        src_date_col,
    )


@app.get("/pipeline/runs")
def get_pipeline_runs(
    limit: int = Query(default=50, ge=1, le=200),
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
    limit: int = Query(default=200, ge=1, le=500),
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
    trigger_type: Optional[str] = Field(default="manual", min_length=1, max_length=64)
    records: Optional[List[Dict[str, Any]]] = Field(default=None, max_length=5000)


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
                    raw_f = float(raw_v)
                    if not math.isfinite(raw_f):
                        raise ValueError("non-finite")
                    num_v = vtype(raw_f)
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
                except (ValueError, TypeError, OverflowError):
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


def _deterministic_scheduler_run_id(user_id: int, scheduled_occurrence: str) -> str:
    """Derive a stable, collision-resistant run_id for a scheduled (user_id, occurrence)."""
    occ_hash = hashlib.sha256(f"{user_id}:{scheduled_occurrence}".encode("utf-8")).hexdigest()[:16]
    return f"sched_u{user_id}_{occ_hash}"


def _execute_automated_etl_on_conn(
    conn: ManagedConnection,
    user_id: int,
    trigger_type: str = "manual",
    records_to_process: Optional[List[Dict[str, Any]]] = None,
    run_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute automated ETL on an already-open caller transaction."""
    start_time_iso = datetime.now(timezone.utc).isoformat()
    start_perf = datetime.now()
    resolved_run_id = (
        run_id
        or f"run_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}_{secrets.token_hex(4)}"
    )

    if run_id is not None:
        existing_run = conn.execute(
            """
            SELECT run_id, trigger_type, status, duration_ms, quality_score, records_examined,
                   records_valid, warning_count, error_summary, started_at, completed_at
            FROM pipeline_runs
            WHERE run_id = ?
            """,
            (resolved_run_id,),
        ).fetchone()
        if existing_run:
            return {
                "run_id": existing_run["run_id"],
                "trigger_type": existing_run["trigger_type"],
                "status": existing_run["status"],
                "duration_ms": existing_run["duration_ms"],
                "quality_score": existing_run["quality_score"],
                "records_examined": existing_run["records_examined"],
                "records_valid": existing_run["records_valid"],
                "error_count": 0,
                "warning_count": existing_run["warning_count"],
                "anomalies_detected": 0,
                "anomalies": [],
                "quality_report": {},
                "started_at": existing_run["started_at"],
                "completed_at": existing_run["completed_at"],
                "message": existing_run["error_summary"],
                "deduplicated": True,
            }

    inserted_count = 0
    updated_count = 0
    skipped_count = 0
    invalid_count = 0

    # Pre-fetch existing record dates for this user
    existing_rows = conn.execute(
        "SELECT id, record_date FROM fitness_records WHERE user_id = ?",
        (user_id,)
    ).fetchall()
    existing_date_map = {r["record_date"]: r["id"] for r in existing_rows}

    # If explicit records are passed to ingest/process:
    if records_to_process is not None:
        records_to_upsert: List[Tuple[int, str, int, int, float, int]] = []
        for r in records_to_process:
            raw_date = r.get("record_date")
            parsed_date = _parse_date_str(raw_date)
            if not parsed_date:
                invalid_count += 1
                continue

            try:
                f_steps = float(r.get("steps") or 0)
                f_cals = float(r.get("calories") or 0)
                f_prot = float(r.get("protein") or 0.0)
                f_water = float(r.get("water") or 0)
                if not all(math.isfinite(x) for x in (f_steps, f_cals, f_prot, f_water)):
                    raise ValueError("non-finite")
                s_steps = int(f_steps)
                s_cals = int(f_cals)
                s_prot = round(f_prot, 1)
                s_water = int(f_water)

                if s_steps < 0 or s_cals < 0 or s_prot < 0 or s_water < 0:
                    invalid_count += 1
                    continue

                if parsed_date in existing_date_map:
                    updated_count += 1
                else:
                    existing_date_map[parsed_date] = True
                    inserted_count += 1

                records_to_upsert.append((user_id, parsed_date, s_steps, s_cals, s_prot, s_water))
            except (ValueError, TypeError, OverflowError):
                invalid_count += 1

        if records_to_upsert:
            conn.executemany(
                """
                INSERT INTO fitness_records (user_id, record_date, steps, calories, protein, water)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id, record_date) DO UPDATE SET
                    steps = excluded.steps,
                    calories = excluded.calories,
                    protein = excluded.protein,
                    water = excluded.water
                """,
                records_to_upsert,
            )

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
    if anomalies:
        conn.executemany(
            """
            INSERT INTO detected_anomalies (
                user_id, record_date, metric, value, baseline_mean, baseline_std, method, severity, explanation
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    user_id,
                    anom["record_date"],
                    anom["metric"],
                    anom["value"],
                    anom.get("baseline_mean"),
                    anom.get("baseline_std"),
                    anom["method"],
                    anom["severity"],
                    anom["explanation"],
                )
                for anom in anomalies
            ],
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
            resolved_run_id,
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
            resolved_run_id,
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
        "run_id": resolved_run_id,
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


def execute_automated_etl(
    user_id: int,
    trigger_type: str = "manual",
    records_to_process: Optional[List[Dict[str, Any]]] = None,
    conn: Optional[ManagedConnection] = None,
    run_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Reusable ETL pipeline execution service:
    1. Extracts records from input staging or current database tables for the given user.
    2. Validates and normalizes records inside an atomic SQLite/Turso transaction.
    3. Calculates four-pillar Data Quality score (Completeness, Validity, Consistency, Uniqueness).
    4. Runs statistical & domain-based Anomaly Detection.
    5. Stores quality reports and pipeline run telemetry in the database.

    When `conn` is supplied, executes directly within the caller's transaction so
    scheduled job completion and ETL side effects commit or roll back atomically.
    """
    if conn is not None:
        return _execute_automated_etl_on_conn(
            conn=conn,
            user_id=user_id,
            trigger_type=trigger_type,
            records_to_process=records_to_process,
            run_id=run_id,
        )

    with get_connection() as managed_conn:
        return _execute_automated_etl_on_conn(
            conn=managed_conn,
            user_id=user_id,
            trigger_type=trigger_type,
            records_to_process=records_to_process,
            run_id=run_id,
        )


# -----------------------------------------------------------------------------
# Durable Vercel & Local Scheduler Service (Phase 4B-2)
# -----------------------------------------------------------------------------
VERCEL_SCHEDULE_SPECVERSION = "1.0"
VERCEL_SCHEDULE_EVENT_TYPE = "com.vercel.schedule.v1beta"
VERCEL_SCHEDULE_NAME = "fitflow-etl-tick"
VERCEL_SCHEDULE_NAMESPACE = "default"
VERCEL_SCHEDULE_SOURCE = f"/schedule/{VERCEL_SCHEDULE_NAMESPACE}/{VERCEL_SCHEDULE_NAME}"
VERCEL_SCHEDULE_SOURCES = frozenset({"static"})
VERCEL_SCHEDULE_EXPRESSION = "*/15 * * * *"


@dataclass(frozen=True)
class _VercelScheduleMetadata:
    """Validated CloudEvents metadata for a Vercel Schedule path-target delivery."""

    specversion: str
    event_type: str
    source: str
    execution_id: str
    schedule_id: str
    schedule_name: str
    namespace: str
    scheduled_at_dt: datetime
    scheduled_at_iso: str
    schedule_source: str
    expression: str


def _parse_utc_datetime(raw_value: Optional[str]) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp into timezone-aware UTC datetime, or None if invalid."""
    if not raw_value or not isinstance(raw_value, str):
        return None
    text = raw_value.strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_utc_iso(raw_value: Optional[str]) -> Optional[str]:
    """Normalize an ISO-8601 timestamp to canonical UTC ISO string."""
    dt = _parse_utc_datetime(raw_value)
    return dt.isoformat() if dt is not None else None


def _sanitize_scheduler_error(err: Any, max_len: int = 300) -> str:
    """Redact secrets and normalize diagnostic text before persisting scheduler errors."""
    redacted = _redact_sensitive_text(err)
    collapsed = " ".join(redacted.split()).strip()
    if not collapsed:
        return "Scheduled ETL execution failed."
    if len(collapsed) > max_len:
        return collapsed[: max_len - 3] + "..."
    return collapsed


def _verify_cron_secret(request: Request, settings: AppSettings) -> None:
    """Enforce constant-time Bearer CRON_SECRET validation before any scheduler work."""
    expected_secret = settings.cron_secret
    if not expected_secret:
        logger.warning("Rejected /internal/scheduler/tick request: CRON_SECRET is not configured.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Scheduler credentials are not configured.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    auth_header = (request.headers.get("authorization") or "").strip()
    parts = auth_header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing scheduler authorization credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    provided_secret = parts[1].strip()
    if not secrets.compare_digest(
        provided_secret.encode("utf-8"),
        expected_secret.encode("utf-8"),
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing scheduler authorization credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )


def _require_clean_header_token(request: Request, header_name: str, max_len: int = 256) -> str:
    val = (request.headers.get(header_name) or "").strip()
    if not val or len(val) > max_len or any(ch.isspace() or ord(ch) < 32 for ch in val):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Missing or malformed scheduler header: {header_name}.",
        )
    return val


def _parse_vercel_schedule_metadata(request: Request) -> _VercelScheduleMetadata:
    """
    Validate CloudEvents headers dispatched by Vercel path-target Schedules
    (per vercel.com/docs/schedules/handle-runs).
    """
    specversion = (request.headers.get("ce-specversion") or "").strip()
    if specversion != VERCEL_SCHEDULE_SPECVERSION:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported or missing ce-specversion header.",
        )

    event_type = (request.headers.get("ce-type") or "").strip()
    if event_type != VERCEL_SCHEDULE_EVENT_TYPE:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or missing ce-type header.",
        )

    schedule_name = (request.headers.get("ce-vssschedulename") or "").strip()
    if schedule_name != VERCEL_SCHEDULE_NAME:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or missing ce-vssschedulename header.",
        )

    namespace = (request.headers.get("ce-vssnamespace") or "").strip()
    if namespace != VERCEL_SCHEDULE_NAMESPACE:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or missing ce-vssnamespace header.",
        )

    source = (request.headers.get("ce-source") or "").strip()
    if source != VERCEL_SCHEDULE_SOURCE:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or missing ce-source header.",
        )

    schedule_source = (request.headers.get("ce-vssschedulesource") or "").strip().lower()
    if schedule_source not in VERCEL_SCHEDULE_SOURCES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or missing ce-vssschedulesource header.",
        )

    expression = " ".join((request.headers.get("ce-vssexpression") or "").split())
    if expression != VERCEL_SCHEDULE_EXPRESSION:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or missing ce-vssexpression header.",
        )

    execution_id = _require_clean_header_token(request, "ce-id")
    schedule_id = _require_clean_header_token(request, "ce-vssscheduleid")

    raw_scheduled_at = (request.headers.get("ce-vssscheduledat") or "").strip()
    if not raw_scheduled_at or len(raw_scheduled_at) > 64:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing or malformed ce-vssscheduledat header.",
        )
    try:
        parsed_dt = datetime.fromisoformat(raw_scheduled_at)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed ISO-8601 timestamp in ce-vssscheduledat header.",
        ) from None
    if parsed_dt.tzinfo is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="ce-vssscheduledat timestamp must include an explicit timezone.",
        )
    utc_dt = parsed_dt.astimezone(timezone.utc)

    return _VercelScheduleMetadata(
        specversion=specversion,
        event_type=event_type,
        source=source,
        execution_id=execution_id,
        schedule_id=schedule_id,
        schedule_name=schedule_name,
        namespace=namespace,
        scheduled_at_dt=utc_dt,
        scheduled_at_iso=utc_dt.isoformat(),
        schedule_source=schedule_source,
        expression=expression,
    )


def _try_acquire_trigger_delivery(
    metadata: _VercelScheduleMetadata,
    now: datetime,
    lease_seconds: int,
) -> Tuple[bool, Optional[Dict[str, Any]], str]:
    """
    Atomically claim a trigger execution ID (`ce-id`) in `scheduler_trigger_deliveries`
    so duplicate or concurrent deliveries never double-execute, while allowing recovery
    after expired delivery leases.
    """
    now_iso = now.isoformat()
    lease_expires_iso = (now + timedelta(seconds=lease_seconds)).isoformat()
    delivery_claim_token = secrets.token_hex(16)

    with get_connection() as conn:
        # Execute DML first to acquire SQLite/libSQL write lock immediately
        conn.execute(
            """
            INSERT OR IGNORE INTO scheduler_trigger_deliveries (
                execution_id, scheduled_at, status, created_at, updated_at
            )
            VALUES (?, ?, 'pending', ?, ?)
            """,
            (metadata.execution_id, metadata.scheduled_at_iso, now_iso, now_iso),
        )
        row = conn.execute(
            """
            SELECT status, claim_token, lease_expires_at, summary_json
            FROM scheduler_trigger_deliveries
            WHERE execution_id = ?
            """,
            (metadata.execution_id,),
        ).fetchone()

        prior_status = row["status"] if row else "pending"
        if prior_status in ("completed", "completed_with_errors"):
            stored_summary: Dict[str, Any] = {}
            if row and row["summary_json"]:
                try:
                    stored_summary = json.loads(row["summary_json"])
                except Exception:
                    stored_summary = {}
            conn.rollback()
            return False, {
                "ok": True,
                "duplicate": True,
                "already_completed": True,
                "execution_id": metadata.execution_id,
                "scheduled_at": metadata.scheduled_at_iso,
                "previous_status": prior_status,
                "previous_summary": stored_summary,
                "jobs_claimed": 0,
                "jobs_completed": 0,
                "jobs_failed": 0,
                "jobs_recovered": 0,
                "jobs_skipped": 0,
                "jobs_remaining_due": stored_summary.get("jobs_remaining_due", 0),
            }, delivery_claim_token

        if prior_status == "running":
            lease_dt = _parse_utc_datetime(row["lease_expires_at"] if row else None)
            if lease_dt is not None and now < lease_dt:
                conn.rollback()
                return False, {
                    "ok": True,
                    "duplicate": True,
                    "in_progress": True,
                    "execution_id": metadata.execution_id,
                    "scheduled_at": metadata.scheduled_at_iso,
                    "jobs_claimed": 0,
                    "jobs_completed": 0,
                    "jobs_failed": 0,
                    "jobs_recovered": 0,
                    "jobs_skipped": 0,
                    "jobs_remaining_due": 0,
                }, delivery_claim_token

        conn.execute(
            """
            UPDATE scheduler_trigger_deliveries
            SET scheduled_at = ?,
                status = 'running',
                claim_token = ?,
                lease_expires_at = ?,
                updated_at = ?
            WHERE execution_id = ?
            """,
            (
                metadata.scheduled_at_iso,
                delivery_claim_token,
                lease_expires_iso,
                now_iso,
                metadata.execution_id,
            ),
        )

    return True, None, delivery_claim_token


def _finalize_trigger_delivery(
    execution_id: str,
    claim_token: str,
    summary: Dict[str, Any],
    now: datetime,
) -> None:
    final_status = "completed" if summary.get("ok") else "completed_with_errors"
    with get_connection() as conn:
        conn.execute(
            """
            UPDATE scheduler_trigger_deliveries
            SET status = ?,
                claim_token = NULL,
                lease_expires_at = NULL,
                summary_json = ?,
                updated_at = ?
            WHERE execution_id = ? AND claim_token = ?
            """,
            (
                final_status,
                json.dumps(summary),
                now.isoformat(),
                execution_id,
                claim_token,
            ),
        )


def _invoke_etl_for_scheduler(
    conn: ManagedConnection,
    user_id: int,
    scheduled_occurrence: str,
) -> Dict[str, Any]:
    """
    Invoke `execute_automated_etl` with shared transaction connection and deterministic
    scheduled run_id while remaining compatible with monkeypatched test doubles.
    """
    sched_run_id = _deterministic_scheduler_run_id(user_id, scheduled_occurrence)
    try:
        sig = inspect.signature(execute_automated_etl)
        params = sig.parameters
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        kwargs: Dict[str, Any] = {"trigger_type": "scheduled"}
        if has_var_kw or "conn" in params:
            kwargs["conn"] = conn
        if has_var_kw or "run_id" in params:
            kwargs["run_id"] = sched_run_id
        return execute_automated_etl(user_id=user_id, **kwargs)
    except (ValueError, TypeError):
        return execute_automated_etl(user_id=user_id, trigger_type="scheduled")


def _try_claim_scheduler_job(
    user_id: int,
    scheduled_occurrence: str,
    interval_minutes: int,
    execution_id: Optional[str],
    now: datetime,
    lease_seconds: int,
    max_attempts: int,
) -> Dict[str, Any]:
    """
    Atomically claim a `(user_id, scheduled_occurrence)` slot under SQLite/Turso
    database write locking, handling duplicates, active leases, expired lease recovery,
    retryable failures, and exhausted terminal failures safely.
    """
    now_iso = now.isoformat()
    lease_expires_iso = (now + timedelta(seconds=lease_seconds)).isoformat()
    claim_token = secrets.token_hex(16)

    with get_connection() as conn:
        # Start with DML so SQLite/libSQL acquires a write lock immediately
        conn.execute(
            """
            INSERT OR IGNORE INTO scheduler_job_runs (
                user_id, scheduled_occurrence, execution_id, status, attempts, max_attempts, updated_at
            )
            VALUES (?, ?, ?, 'pending', 0, ?, ?)
            """,
            (user_id, scheduled_occurrence, execution_id, max_attempts, now_iso),
        )

        row = conn.execute(
            """
            SELECT status, claim_token, lease_expires_at, attempts, max_attempts
            FROM scheduler_job_runs
            WHERE user_id = ? AND scheduled_occurrence = ?
            """,
            (user_id, scheduled_occurrence),
        ).fetchone()

        job_status = row["status"]
        attempts = int(row["attempts"] or 0)
        row_max = int(row["max_attempts"] or max_attempts)
        effective_max = max_attempts if attempts == 0 else row_max
        lease_dt = _parse_utc_datetime(row["lease_expires_at"])
        lease_active = (
            job_status == "running" and lease_dt is not None and now < lease_dt
        )

        if job_status == "completed":
            conn.rollback()
            return {"outcome": "skip_completed", "recovered": False}

        if lease_active:
            conn.rollback()
            return {"outcome": "skip_active", "recovered": False}

        is_expired_running = job_status == "running" and not lease_active

        if attempts >= effective_max:
            next_future_iso = (now + timedelta(minutes=interval_minutes)).isoformat()
            if is_expired_running:
                conn.execute(
                    """
                    UPDATE scheduler_job_runs
                    SET status = 'failed',
                        claim_token = NULL,
                        lease_expires_at = NULL,
                        last_error = COALESCE(last_error, ?),
                        updated_at = ?
                    WHERE user_id = ? AND scheduled_occurrence = ?
                    """,
                    (
                        "Scheduled job lease expired after reaching maximum retry attempts.",
                        now_iso,
                        user_id,
                        scheduled_occurrence,
                    ),
                )
            conn.execute(
                """
                UPDATE scheduler_config
                SET next_run_at = ?, updated_at = ?
                WHERE user_id = ?
                """,
                (next_future_iso, now_iso, user_id),
            )
            return {
                "outcome": "expired_exhausted" if is_expired_running else "skip_exhausted",
                "recovered": is_expired_running,
            }

        next_attempt = attempts + 1
        conn.execute(
            """
            UPDATE scheduler_job_runs
            SET execution_id = COALESCE(?, execution_id),
                status = 'running',
                claim_token = ?,
                lease_expires_at = ?,
                attempts = ?,
                max_attempts = ?,
                last_error = NULL,
                claimed_at = ?,
                updated_at = ?
            WHERE user_id = ? AND scheduled_occurrence = ?
            """,
            (
                execution_id,
                claim_token,
                lease_expires_iso,
                next_attempt,
                effective_max,
                now_iso,
                now_iso,
                user_id,
                scheduled_occurrence,
            ),
        )

    return {
        "outcome": "claimed",
        "recovered": is_expired_running,
        "claim_token": claim_token,
        "attempt_number": next_attempt,
        "max_attempts": effective_max,
    }


def _execute_claimed_scheduler_job(
    user_id: int,
    scheduled_occurrence: str,
    interval_minutes: int,
    claim_info: Dict[str, Any],
    now: datetime,
) -> bool:
    """
    Execute ETL for a claimed occurrence inside a CAS-guarded transaction, advancing
    `scheduler_config` only upon commit. On error, rolls back ETL writes, records sanitized
    diagnostics, and only advances `next_run_at` if max attempts are exhausted.
    """
    claim_token = claim_info["claim_token"]
    attempt_number = int(claim_info["attempt_number"])
    effective_max = int(claim_info["max_attempts"])
    now_iso = now.isoformat()
    next_run_iso = (now + timedelta(minutes=interval_minutes)).isoformat()

    try:
        with get_connection() as conn:
            # Verify claim ownership first via DML so SQLite/Turso locks writes immediately
            lock_cur = conn.execute(
                """
                UPDATE scheduler_job_runs
                SET updated_at = ?
                WHERE user_id = ? AND scheduled_occurrence = ? AND claim_token = ? AND status = 'running'
                """,
                (now_iso, user_id, scheduled_occurrence, claim_token),
            )
            if lock_cur.rowcount != 1:
                raise RuntimeError("Scheduler job lease lost before execution.")

            etl_result = _invoke_etl_for_scheduler(conn, user_id, scheduled_occurrence)
            pipeline_run_id = etl_result.get("run_id") or _deterministic_scheduler_run_id(
                user_id, scheduled_occurrence
            )

            done_cur = conn.execute(
                """
                UPDATE scheduler_job_runs
                SET status = 'completed',
                    pipeline_run_id = ?,
                    completed_at = ?,
                    claim_token = NULL,
                    lease_expires_at = NULL,
                    last_error = NULL,
                    updated_at = ?
                WHERE user_id = ? AND scheduled_occurrence = ? AND claim_token = ? AND status = 'running'
                """,
                (pipeline_run_id, now_iso, now_iso, user_id, scheduled_occurrence, claim_token),
            )
            if done_cur.rowcount != 1:
                raise RuntimeError("Scheduler job lease lost prior to completion commit.")

            conn.execute(
                """
                UPDATE scheduler_config
                SET last_run_at = ?, next_run_at = ?, updated_at = ?
                WHERE user_id = ?
                """,
                (now_iso, next_run_iso, now_iso, user_id),
            )
        return True
    except Exception as err:
        sanitized_err = _sanitize_scheduler_error(err)
        logger.error(
            "Scheduler failed automated ETL for user %s (attempt %s/%s): %s",
            user_id,
            attempt_number,
            effective_max,
            sanitized_err,
        )
        is_terminal = attempt_number >= effective_max
        with get_connection() as err_conn:
            err_cur = err_conn.execute(
                """
                UPDATE scheduler_job_runs
                SET status = 'failed',
                    claim_token = NULL,
                    lease_expires_at = NULL,
                    last_error = ?,
                    updated_at = ?
                WHERE user_id = ? AND scheduled_occurrence = ? AND claim_token = ? AND status = 'running'
                """,
                (sanitized_err, now_iso, user_id, scheduled_occurrence, claim_token),
            )
            if err_cur.rowcount == 1 and is_terminal:
                err_conn.execute(
                    """
                    UPDATE scheduler_config
                    SET next_run_at = ?, updated_at = ?
                    WHERE user_id = ?
                    """,
                    (next_run_iso, now_iso, user_id),
                )
        return False


def _resolve_candidate_occurrence(
    raw_next_run: Optional[str],
    now: datetime,
    fallback_occurrence: Optional[str] = None,
) -> Tuple[bool, str, Optional[datetime]]:
    """Determine if a scheduler_config row is due at `now` and its occurrence key."""
    if not raw_next_run:
        occ = fallback_occurrence or f"immediate:{now.replace(second=0, microsecond=0).isoformat()}"
        return True, occ, None
    parsed = _parse_utc_datetime(raw_next_run)
    if parsed is None:
        occ = fallback_occurrence or f"invalid:{now.replace(second=0, microsecond=0).isoformat()}"
        return True, occ, None
    return now >= parsed, parsed.isoformat(), parsed


def _count_remaining_due_jobs(now: datetime, fallback_occurrence: Optional[str] = None) -> int:
    """Count enabled configurations still due and awaiting execution/retry."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT user_id, next_run_at
            FROM scheduler_config
            WHERE enabled = 1
            """
        ).fetchall()
        due_candidates: List[Tuple[int, str]] = []
        for r in rows:
            is_due, occ, _ = _resolve_candidate_occurrence(
                r["next_run_at"], now, fallback_occurrence=fallback_occurrence
            )
            if is_due:
                due_candidates.append((int(r["user_id"]), occ))

        if not due_candidates:
            return 0

        remaining = 0
        for uid, occ in due_candidates:
            jr = conn.execute(
                """
                SELECT status, lease_expires_at
                FROM scheduler_job_runs
                WHERE user_id = ? AND scheduled_occurrence = ?
                """,
                (uid, occ),
            ).fetchone()
            if jr is None:
                remaining += 1
            elif jr["status"] == "completed":
                continue
            elif jr["status"] == "running":
                lease_dt = _parse_utc_datetime(jr["lease_expires_at"])
                if lease_dt is None or now >= lease_dt:
                    remaining += 1
            else:
                remaining += 1
        return remaining


def _process_due_scheduler_jobs(
    *,
    now: Optional[datetime] = None,
    execution_id: Optional[str] = None,
    fallback_occurrence: Optional[str] = None,
    batch_size: Optional[int] = None,
    time_budget_seconds: Optional[int] = None,
    lease_seconds: Optional[int] = None,
    max_attempts: Optional[int] = None,
    respect_local_stop_flag: bool = False,
) -> Dict[str, Any]:
    """
    Process a bounded batch of due automated ETL jobs with durable DB claims,
    expired-lease recovery, and atomic completion.
    """
    settings = get_runtime_settings()
    eval_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    eff_batch = batch_size if batch_size is not None else settings.scheduler_batch_size
    eff_budget = (
        time_budget_seconds
        if time_budget_seconds is not None
        else settings.scheduler_time_budget_seconds
    )
    eff_lease = lease_seconds if lease_seconds is not None else settings.scheduler_lease_seconds
    eff_max_attempts = (
        max_attempts if max_attempts is not None else settings.scheduler_max_attempts
    )

    with get_connection() as conn:
        configs = conn.execute(
            """
            SELECT user_id, interval_minutes, last_run_at, next_run_at
            FROM scheduler_config
            WHERE enabled = 1
            ORDER BY user_id ASC
            """
        ).fetchall()

    due_rows: List[Tuple[datetime, int, int, str]] = []
    jobs_not_due = 0
    for cfg in configs:
        uid = int(cfg["user_id"])
        interval_min = int(cfg["interval_minutes"])
        is_due, occ, nr_dt = _resolve_candidate_occurrence(
            cfg["next_run_at"], eval_now, fallback_occurrence=fallback_occurrence
        )
        if not is_due:
            jobs_not_due += 1
            continue
        sort_dt = nr_dt or datetime.min.replace(tzinfo=timezone.utc)
        due_rows.append((sort_dt, uid, interval_min, occ))

    due_rows.sort(key=lambda item: (item[0], item[1]))

    jobs_claimed = 0
    jobs_completed = 0
    jobs_failed = 0
    jobs_recovered = 0
    jobs_skipped_active_or_dup = 0
    budget_stopped = False
    batch_limited = False

    deadline = time.monotonic() + max(0.0, float(eff_budget))

    for _sort_dt, uid, interval_min, occ in due_rows:
        if respect_local_stop_flag and not _scheduler_running:
            break
        if jobs_claimed >= eff_batch:
            batch_limited = True
            break
        if time.monotonic() >= deadline:
            budget_stopped = True
            break

        claim_info = _try_claim_scheduler_job(
            user_id=uid,
            scheduled_occurrence=occ,
            interval_minutes=interval_min,
            execution_id=execution_id,
            now=eval_now,
            lease_seconds=eff_lease,
            max_attempts=eff_max_attempts,
        )
        outcome = claim_info["outcome"]
        if outcome in ("skip_completed", "skip_active", "skip_exhausted"):
            jobs_skipped_active_or_dup += 1
            continue
        if outcome == "expired_exhausted":
            jobs_recovered += 1
            jobs_failed += 1
            continue

        jobs_claimed += 1
        if claim_info.get("recovered"):
            jobs_recovered += 1

        succeeded = _execute_claimed_scheduler_job(
            user_id=uid,
            scheduled_occurrence=occ,
            interval_minutes=interval_min,
            claim_info=claim_info,
            now=eval_now,
        )
        if succeeded:
            jobs_completed += 1
        else:
            jobs_failed += 1

    jobs_remaining_due = _count_remaining_due_jobs(
        eval_now, fallback_occurrence=fallback_occurrence
    )
    return {
        "ok": jobs_failed == 0,
        "duplicate": False,
        "execution_id": execution_id,
        "scheduled_at": fallback_occurrence or eval_now.isoformat(),
        "jobs_due_found": len(due_rows),
        "jobs_claimed": jobs_claimed,
        "jobs_completed": jobs_completed,
        "jobs_failed": jobs_failed,
        "jobs_recovered": jobs_recovered,
        "jobs_skipped": jobs_not_due + jobs_skipped_active_or_dup,
        "jobs_not_due": jobs_not_due,
        "jobs_already_claimed": jobs_skipped_active_or_dup,
        "jobs_remaining_due": jobs_remaining_due,
        "budget_stopped": budget_stopped,
        "batch_limited": batch_limited,
    }


# -----------------------------------------------------------------------------
# Background Scheduler Loop & Lifecycle Handlers
# -----------------------------------------------------------------------------
_scheduler_task: Optional[asyncio.Task] = None
_scheduler_running: bool = False
_scheduler_stop_event: Optional[asyncio.Event] = None


def _run_scheduler_tick() -> None:
    """
    Execute one synchronous scheduler sweep across due user configurations.
    Uses the same durable claim/lease/retry logic as Vercel Schedules so failures
    never falsely advance next_run_at.
    """
    _process_due_scheduler_jobs(respect_local_stop_flag=True)


async def scheduler_background_loop():
    """
    In-process scheduler background loop.
    Checks user scheduler configurations periodically and triggers automated ETL runs
    when current time >= next_run_at.
    """
    global _scheduler_running, _scheduler_stop_event
    while _scheduler_running:
        try:
            await asyncio.to_thread(_run_scheduler_tick)
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.exception("Scheduler background loop error: %s", _redact_sensitive_text(e))

        if not _scheduler_running:
            break

        try:
            if _scheduler_stop_event is not None:
                await asyncio.wait_for(_scheduler_stop_event.wait(), timeout=10)
                break
            await asyncio.sleep(10)
        except asyncio.TimeoutError:
            continue
        except asyncio.CancelledError:
            break


async def start_scheduler_service():
    """Initializes and runs the background scheduler task on FastAPI startup."""
    global _scheduler_task, _scheduler_running, _scheduler_stop_event
    if not _scheduler_running:
        _scheduler_running = True
        _scheduler_stop_event = asyncio.Event()
        try:
            _scheduler_task = asyncio.create_task(scheduler_background_loop())
        except RuntimeError:
            _scheduler_running = False
            _scheduler_stop_event = None


async def stop_scheduler_service():
    """Gracefully halts the background scheduler task on FastAPI shutdown."""
    global _scheduler_task, _scheduler_running, _scheduler_stop_event
    _scheduler_running = False
    if _scheduler_stop_event is not None:
        _scheduler_stop_event.set()
    if _scheduler_task and not _scheduler_task.done():
        try:
            await asyncio.wait_for(_scheduler_task, timeout=10)
        except asyncio.TimeoutError:
            _scheduler_task.cancel()
            try:
                await _scheduler_task
            except (asyncio.CancelledError, Exception):
                pass
        except (asyncio.CancelledError, Exception):
            pass
    _scheduler_task = None
    _scheduler_stop_event = None


# -----------------------------------------------------------------------------
# Phase 5 & Phase 4B-2 Scheduler API Endpoints
# -----------------------------------------------------------------------------
def _build_scheduler_status_payload(
    conn: ManagedConnection,
    user_id: int,
    cfg_row: Any,
    settings: AppSettings,
) -> Dict[str, Any]:
    """Build consistent scheduler status payload preserving Phase 5 keys and exposing Phase 4B telemetry."""
    status_data = dict(cfg_row)
    status_data["enabled"] = bool(status_data["enabled"])
    status_data["scheduler_active"] = _scheduler_running

    latest_job_row = conn.execute(
        """
        SELECT execution_id, scheduled_occurrence, status, attempts, max_attempts,
               last_error, pipeline_run_id, claimed_at, completed_at, updated_at, lease_expires_at
        FROM scheduler_job_runs
        WHERE user_id = ?
        ORDER BY id DESC
        LIMIT 1
        """,
        (user_id,),
    ).fetchone()
    latest_job = dict(latest_job_row) if latest_job_row else None

    now = datetime.now(timezone.utc)
    next_run_dt = _parse_utc_datetime(status_data.get("next_run_at"))
    last_run_dt = _parse_utc_datetime(status_data.get("last_run_at"))
    config_updated_dt = _parse_utc_datetime(status_data.get("updated_at"))
    job_updated_dt = _parse_utc_datetime(latest_job["updated_at"]) if latest_job else None

    execution_mode = "vercel_schedule" if settings.is_vercel else "local_background"
    status_data["execution_mode"] = execution_mode
    status_data["external_scheduler_configured"] = settings.is_vercel
    status_data["schedule_precision"] = "approximate_15m_jitter"
    status_data["vercel_cron_expression"] = VERCEL_SCHEDULE_EXPRESSION
    status_data["latest_job"] = latest_job

    last_error: Optional[str] = None
    if not status_data["enabled"]:
        job_state = "disabled"
        if latest_job and latest_job["status"] == "failed" and (
            last_run_dt is None or (job_updated_dt is not None and job_updated_dt > last_run_dt)
        ):
            last_error = latest_job.get("last_error")
    elif latest_job and latest_job["status"] == "running":
        job_state = "running"
    elif (
        latest_job
        and latest_job["status"] == "failed"
        and (last_run_dt is None or (job_updated_dt is not None and job_updated_dt > last_run_dt))
        and not (
            config_updated_dt is not None
            and job_updated_dt is not None
            and config_updated_dt > job_updated_dt
        )
    ):
        job_state = "failed"
        last_error = latest_job.get("last_error")
    elif next_run_dt is not None and now >= next_run_dt:
        job_state = "pending"
    elif latest_job and latest_job["status"] == "completed":
        job_state = "completed"
    else:
        job_state = "pending"

    status_data["job_state"] = job_state
    status_data["last_error"] = last_error

    if status_data["enabled"]:
        if settings.is_vercel:
            msg = (
                f"Vercel schedule active (every {status_data['interval_minutes']}m target; "
                f"checked every 15m with up to 15m Hobby jitter)."
            )
        else:
            msg = (
                f"Scheduler active: running every {status_data['interval_minutes']} minutes "
                f"(local worker; production checks every ~15m via Vercel Schedules)."
            )
        if status_data.get("next_run_at"):
            msg += f" Next expected run: {status_data['next_run_at']} (approximate)."
        if job_state == "failed" and last_error:
            msg += f" Latest attempt failed: {last_error}"
    else:
        msg = "Scheduler is currently disabled. Manual execution via Run Pipeline Now remains available."

    status_data["system_message"] = msg
    return status_data


@app.post("/internal/scheduler/tick")
def trigger_vercel_scheduler_tick(request: Request):
    """
    Protected Vercel Schedules endpoint (`*/15 * * * *`).
    Validates CRON_SECRET first, enforces official CloudEvents metadata, deduplicates
    trigger deliveries by `ce-id`, claims bounded due jobs durably, and cleans expired
    rate-limit entries.
    """
    settings = get_runtime_settings()
    _verify_cron_secret(request, settings)
    metadata = _parse_vercel_schedule_metadata(request)

    now = max(datetime.now(timezone.utc), metadata.scheduled_at_dt)
    acquired, duplicate_payload, delivery_claim_token = _try_acquire_trigger_delivery(
        metadata=metadata,
        now=now,
        lease_seconds=settings.scheduler_lease_seconds,
    )
    if not acquired and duplicate_payload is not None:
        return duplicate_payload

    summary = _process_due_scheduler_jobs(
        now=now,
        execution_id=metadata.execution_id,
        fallback_occurrence=metadata.scheduled_at_iso,
        batch_size=settings.scheduler_batch_size,
        time_budget_seconds=settings.scheduler_time_budget_seconds,
        lease_seconds=settings.scheduler_lease_seconds,
        max_attempts=settings.scheduler_max_attempts,
        respect_local_stop_flag=False,
    )
    try:
        auth_rate_limiter.cleanup_expired(now=time.time())
    except Exception as exc:
        logger.warning(
            "Scheduler tick rate-limiter cleanup skipped: %s",
            _redact_sensitive_text(exc),
        )

    _finalize_trigger_delivery(
        execution_id=metadata.execution_id,
        claim_token=delivery_claim_token,
        summary=summary,
        now=now,
    )

    if not summary["ok"]:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=summary,
        )
    return summary


@app.get("/scheduler/status")
def get_scheduler_status(
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Returns current scheduler status and configuration for the authenticated user.
    """
    user_id = current_user["id"]
    settings = get_runtime_settings()
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT id, user_id, enabled, interval_minutes, last_run_at, next_run_at, updated_at
            FROM scheduler_config
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()

        if row is not None:
            return _build_scheduler_status_payload(conn, user_id, row, settings)

    # Start the cold-creation transaction directly with DML (after closing the read
    # connection) so concurrent first-time status requests avoid UNIQUE or lock-upgrade races.
    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO scheduler_config (user_id, enabled, interval_minutes)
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

        return _build_scheduler_status_payload(conn, user_id, row, settings)


@app.post("/scheduler/config")
def update_scheduler_config(
    config: SchedulerConfigUpdate,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Updates the scheduler configuration (enabled status, execution interval) for authenticated user.
    """
    user_id = current_user["id"]
    settings = get_runtime_settings()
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

        return _build_scheduler_status_payload(conn, user_id, row, settings)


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
        history_rows = (
            conn.execute(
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
            if latest
            else []
        )

    # If no report exists yet, run an automated evaluation after closing the read connection
    if not latest:
        execute_automated_etl(user_id=user_id, trigger_type="initial_evaluation")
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
    limit: int = Query(default=50, ge=1, le=200),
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
    limit: int = Query(default=20, ge=1, le=200),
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


# -----------------------------------------------------------------------------
# Isolated Same-Origin Frontend Mount (Registered After All API Routes)
# -----------------------------------------------------------------------------
STATIC_DIR = BASE_DIR / "static"
if STATIC_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")
