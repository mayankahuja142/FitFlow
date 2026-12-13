"""
FitFlow — Dual Database Adapter (Local SQLite & Remote Turso Serverless)

Selects:
- Remote Turso (`turso_serverless`) when both TURSO_DATABASE_URL and TURSO_AUTH_TOKEN
  are configured.
- Local SQLite (`sqlite3`) using `DB_NAME` when neither remote variable is set.
- Raises `DatabaseConfigError` on partial or malformed remote configuration so
  deployments fail loudly instead of silently writing to ephemeral local disk.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
import http.client
import json
import math
import os
from pathlib import Path
import re
import sqlite3
from typing import Any, Literal, Optional
import urllib.error
from urllib.parse import urlparse
import urllib.request

import turso_serverless
from turso_serverless.connection import Cursor as TursoCursor, _classify_error
from turso_serverless.dbapi import _is_dml
from turso_serverless.protocol import ProtocolError, build_batch_step
from turso_serverless.session import Session as TursoSession, _server_error

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB_NAME = str(BASE_DIR / "fitflow.db")

DEFAULT_PRAGMAS: tuple[str, ...] = ("PRAGMA foreign_keys = ON;",)
VALID_TURSO_SCHEMES = {"libsql", "turso", "https", "http"}
BATCH_CHUNK_SIZE = 100
DEFAULT_TURSO_HTTP_TIMEOUT_SECONDS = 15.0
APPROVED_STAGING_HOST = "fitflow-validation-mayankahuja142.aws-ap-south-1.turso.io"
STAGING_VALIDATION_ENV = "FITFLOW_STAGING_VALIDATION"
STAGING_EXPECTED_HOST_ENV = "FITFLOW_STAGING_EXPECTED_HOST"
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TRUE_ENV_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSE_ENV_VALUES = frozenset({"0", "false", "no", "off"})
_PROD_ENV_VALUES = frozenset({"production", "prod"})
_NON_PROD_ENV_VALUES = frozenset({"development", "dev", "local", "test"})
_VERCEL_DEPLOYED_ENVS = frozenset({"production", "preview"})
_VERCEL_ALL_ENVS = frozenset({"production", "preview", "development"})


class DatabaseConfigError(RuntimeError):
    """Raised when database environment configuration is incomplete or invalid."""


class StagingTargetError(DatabaseConfigError):
    """Raised when staging or migration target identity verification fails closed."""


def parse_bool_env(
    var_name: str,
    default: bool,
    environ: Optional[Mapping[str, str]] = None,
) -> bool:
    """
    Parse a boolean environment variable strictly.

    Recognizes true/false, 1/0, yes/no, on/off (case-insensitive).
    Raises DatabaseConfigError for invalid non-empty values so misconfigurations
    never silently coerce strings like "false" or "invalid" to True.
    """
    env = os.environ if environ is None else environ
    raw = env.get(var_name)
    if raw is None or raw.strip() == "":
        return default

    normalized = raw.strip().lower()
    if normalized in _TRUE_ENV_VALUES:
        return True
    if normalized in _FALSE_ENV_VALUES:
        return False
    raise DatabaseConfigError(
        f"Invalid boolean value for environment variable {var_name}. Expected true/false."
    )


def get_vercel_env(environ: Optional[Mapping[str, str]] = None) -> str:
    """Return validated VERCEL_ENV ('production', 'preview', 'development', or '')."""
    env = os.environ if environ is None else environ
    vercel_env = (env.get("VERCEL_ENV") or "").strip().lower()
    if vercel_env and vercel_env not in _VERCEL_ALL_ENVS:
        raise DatabaseConfigError(
            f"Invalid VERCEL_ENV value {vercel_env!r}. Expected 'development', 'preview', or 'production'."
        )
    return vercel_env


def is_vercel_deployment(environ: Optional[Mapping[str, str]] = None) -> bool:
    """
    Return True when running on Vercel Preview or Production deployments.

    Local `vercel dev` (`VERCEL_ENV=development`) is treated as local development
    unless overridden by explicit production flags.
    """
    env = os.environ if environ is None else environ
    vercel_flag = parse_bool_env("VERCEL", False, environ=env)
    vercel_env = get_vercel_env(environ=env)

    if vercel_env in _VERCEL_DEPLOYED_ENVS:
        return True
    if vercel_env == "development":
        return False
    return vercel_flag


def is_production_environment(environ: Optional[Mapping[str, str]] = None) -> bool:
    """
    Return True for deployed Vercel (Preview/Production), Render, or ENVIRONMENT=production.
    """
    env = os.environ if environ is None else environ
    if is_vercel_deployment(environ=env):
        return True

    render_enabled = parse_bool_env("RENDER", False, environ=env)
    raw_env = (env.get("ENVIRONMENT") or "").strip().lower()

    if raw_env:
        if raw_env in _PROD_ENV_VALUES:
            return True
        if raw_env not in _NON_PROD_ENV_VALUES:
            raise DatabaseConfigError(
                f"Invalid ENVIRONMENT value {raw_env!r}. Expected 'development', 'test', or 'production'."
            )

    return render_enabled


class DatabaseAdapterError(RuntimeError):
    """Raised when the database adapter encounters an invalid lifecycle state."""


@dataclass(frozen=True)
class DatabaseConfig:
    """Resolved database connection target with secret redaction."""

    backend: Literal["sqlite", "turso"]
    db_name: Optional[str] = None
    url: Optional[str] = None
    auth_token: Optional[str] = None
    http_timeout_seconds: float = DEFAULT_TURSO_HTTP_TIMEOUT_SECONDS

    def __repr__(self) -> str:
        redacted = "***" if self.auth_token else None
        return (
            f"DatabaseConfig(backend={self.backend!r}, db_name={self.db_name!r}, "
            f"url={self.url!r}, auth_token={redacted!r})"
        )


def _redact_secret(message: str, secret: Optional[str]) -> str:
    """Ensure secret credentials never appear in exception messages or logs."""
    if secret and secret in message:
        return message.replace(secret, "[REDACTED]")
    return message


def resolve_turso_http_timeout(
    environ: Optional[Mapping[str, str]] = None,
) -> float:
    """
    Resolve and validate the per-request HTTP timeout (seconds) for remote Turso
    calls from TURSO_HTTP_TIMEOUT_SECONDS, defaulting to 15.0 seconds.
    """
    env = os.environ if environ is None else environ
    raw = env.get("TURSO_HTTP_TIMEOUT_SECONDS")
    if raw is None or raw.strip() == "":
        return DEFAULT_TURSO_HTTP_TIMEOUT_SECONDS

    try:
        timeout_val = float(raw.strip())
    except ValueError:
        raise DatabaseConfigError(
            "Invalid TURSO_HTTP_TIMEOUT_SECONDS: expected a finite positive number of seconds."
        ) from None

    if not math.isfinite(timeout_val) or timeout_val <= 0:
        raise DatabaseConfigError(
            "Invalid TURSO_HTTP_TIMEOUT_SECONDS: timeout must be finite and greater than 0."
        )

    return timeout_val


class _BoundedTimeoutTursoSession(TursoSession):
    """Turso HTTP session that enforces an explicit per-request socket timeout."""

    def __init__(
        self,
        url: str,
        auth_token: Optional[str] = None,
        timeout: float = DEFAULT_TURSO_HTTP_TIMEOUT_SECONDS,
    ) -> None:
        super().__init__(url, auth_token=auth_token)
        self._timeout = float(timeout)

    def _post(self, path: str, body: dict) -> bytes:
        url = f"{self._base_url}{path}"
        data = json.dumps(body, allow_nan=False).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=self._headers(), method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            raw = ""
            try:
                raw = e.read().decode("utf-8", errors="replace")
            except (http.client.HTTPException, OSError):
                raise ProtocolError(f"HTTP status {e.code}") from None
            finally:
                self._reset_stream()
            message = None
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    for key in ("error", "message"):
                        if isinstance(parsed.get(key), str):
                            message = parsed[key]
                            break
            except ValueError:
                pass
            if message is not None:
                raise ProtocolError(f"HTTP status {e.code}: {message}") from None
            raise ProtocolError(f"HTTP status {e.code}") from None
        except urllib.error.URLError as e:
            self._reset_stream()
            raise ProtocolError(f"request to {url} failed: {e.reason}") from None
        except (http.client.HTTPException, OSError) as e:
            self._reset_stream()
            raise ProtocolError(f"request to {url} failed: {e!r}") from None


def resolve_database_config(
    db_name: Optional[str] = None,
    require_remote: Optional[bool] = None,
    environ: Optional[Mapping[str, str]] = None,
) -> DatabaseConfig:
    """
    Resolve active database configuration from environment variables and `db_name`.

    - Both TURSO_DATABASE_URL and TURSO_AUTH_TOKEN set -> remote Turso mode.
    - Exactly one set -> raise DatabaseConfigError.
    - Neither set -> local SQLite mode in development/test, OR raise DatabaseConfigError
      when production mode is active (`RENDER=true` or `ENVIRONMENT=production`).
    """
    env = os.environ if environ is None else environ
    http_timeout_seconds = resolve_turso_http_timeout(environ=env)
    must_require_remote = (
        is_production_environment(environ=env)
        if require_remote is None
        else bool(require_remote)
    )
    url = (env.get("TURSO_DATABASE_URL") or "").strip()
    token = (env.get("TURSO_AUTH_TOKEN") or "").strip()

    if bool(url) != bool(token):
        missing = "TURSO_AUTH_TOKEN" if url else "TURSO_DATABASE_URL"
        present = "TURSO_DATABASE_URL" if url else "TURSO_AUTH_TOKEN"
        raise DatabaseConfigError(
            f"Incomplete remote database configuration: {present} is set, "
            f"but {missing} is missing. Set both to enable Turso or unset both for local SQLite."
        )

    if url and token:
        if any(ch.isspace() for ch in url) or any(ch.isspace() for ch in token):
            raise DatabaseConfigError(
                "Invalid remote database credentials: whitespace is not allowed in TURSO_DATABASE_URL or TURSO_AUTH_TOKEN."
            )
        parsed = urlparse(url)
        if parsed.scheme not in VALID_TURSO_SCHEMES or not parsed.netloc:
            raise DatabaseConfigError(
                "Invalid TURSO_DATABASE_URL: expected libsql://, turso://, https://, or http:// URL with host."
            )
        return DatabaseConfig(
            backend="turso",
            url=url,
            auth_token=token,
            http_timeout_seconds=http_timeout_seconds,
        )

    if must_require_remote:
        raise DatabaseConfigError(
            "Deployed production/preview environment requires both TURSO_DATABASE_URL and TURSO_AUTH_TOKEN; "
            "refusing to fall back to local SQLite."
        )

    return DatabaseConfig(
        backend="sqlite",
        db_name=db_name or DEFAULT_DB_NAME,
        http_timeout_seconds=http_timeout_seconds,
    )


def validate_fqdn_hostname(raw_value: Optional[str], *, label: str) -> str:
    """
    Validate and normalize a bare FQDN staging/target hostname.

    Rejects missing/blank inputs, internal whitespace, schemes, ports, paths, queries,
    embedded userinfo (`@`), wildcards, trailing dots, and single-label slugs.
    """
    if raw_value is None:
        raise StagingTargetError(f"Missing {label}: explicit staging hostname is required.")

    stripped = raw_value.strip()
    if not stripped:
        raise StagingTargetError(f"Missing {label}: explicit staging hostname is required.")
    if any(ch.isspace() for ch in stripped):
        raise StagingTargetError(f"Malformed {label}: whitespace is not allowed inside hostname.")

    normalized = stripped.lower()
    if len(normalized) > 253 or any(
        token in normalized for token in ("://", "/", "\\", "?", "#", "@", ":", "[", "]", "*")
    ):
        raise StagingTargetError(
            f"Malformed {label}: expected a bare FQDN hostname without scheme, port, path, or userinfo."
        )

    labels = normalized.split(".")
    if len(labels) < 2 or any(not part or not _DNS_LABEL_RE.fullmatch(part) for part in labels):
        raise StagingTargetError(
            f"Malformed {label}: expected a valid dotted FQDN hostname (e.g. '<db>-<org>.turso.io')."
        )
    return normalized


def verify_staging_target(
    environ: Optional[Mapping[str, str]] = None,
    *,
    approved_host: Optional[str] = None,
) -> tuple[DatabaseConfig, str]:
    """
    Fail closed before opening any database connection unless:
    1. Explicit staging opt-in (`FITFLOW_STAGING_VALIDATION == '1'`) is set,
    2. `FITFLOW_STAGING_EXPECTED_HOST` is a valid dotted FQDN hostname,
    3. If `approved_host` is supplied, `FITFLOW_STAGING_EXPECTED_HOST` equals it,
    4. `TURSO_DATABASE_URL` + `TURSO_AUTH_TOKEN` resolve (`require_remote=True`) to `backend == 'turso'`, and
    5. The parsed URL hostname strictly equals `FITFLOW_STAGING_EXPECTED_HOST` (and `approved_host` if given).
    """
    env = os.environ if environ is None else environ
    if env.get(STAGING_VALIDATION_ENV) != "1":
        raise StagingTargetError(
            f"Staging target verification blocked: {STAGING_VALIDATION_ENV} must be exact '1'."
        )

    expected_host = validate_fqdn_hostname(
        env.get(STAGING_EXPECTED_HOST_ENV),
        label=STAGING_EXPECTED_HOST_ENV,
    )

    normalized_approved: Optional[str] = None
    if approved_host is not None:
        normalized_approved = validate_fqdn_hostname(approved_host, label="approved_host")
        if expected_host != normalized_approved:
            raise StagingTargetError(
                f"Staging target blocked: {STAGING_EXPECTED_HOST_ENV} {expected_host!r} "
                f"does not match approved staging hostname {normalized_approved!r}."
            )

    cfg = resolve_database_config(require_remote=True, environ=env)
    if cfg.backend != "turso" or not cfg.url:
        raise StagingTargetError("Staging validation requires remote Turso configuration (backend='turso').")

    parsed = urlparse(cfg.url)
    if parsed.username is not None or parsed.password is not None:
        raise StagingTargetError(
            "Malformed TURSO_DATABASE_URL: embedded userinfo credentials are not allowed."
        )
    try:
        _ = parsed.port
    except ValueError:
        raise StagingTargetError(
            "Malformed TURSO_DATABASE_URL: invalid port specified in URL."
        ) from None

    actual_host = validate_fqdn_hostname(
        parsed.hostname,
        label="TURSO_DATABASE_URL hostname",
    )
    if actual_host != expected_host:
        raise StagingTargetError(
            f"Staging target mismatch: configured hostname {actual_host!r} "
            f"does not match {STAGING_EXPECTED_HOST_ENV} {expected_host!r}."
        )
    if normalized_approved is not None and actual_host != normalized_approved:
        raise StagingTargetError(
            f"Staging target mismatch: configured hostname {actual_host!r} "
            f"does not match approved staging hostname {normalized_approved!r}."
        )

    return cfg, actual_host


def turso_row_factory(cursor: Any, row: Any) -> turso_serverless.Row:
    """
    Row factory for turso_serverless connections.

    In turso_serverless 0.1.0, `_apply_row_factory` already constructs a
    `turso_serverless.Row` before calling a custom callable factory; returning it
    directly avoids double-wrapping while still supporting raw tuple inputs.
    """
    if isinstance(row, turso_serverless.Row):
        return row
    return turso_serverless.Row(cursor, row)


def _is_pragma_sql(sql: str) -> bool:
    return sql.lstrip().upper().startswith("PRAGMA")


def _execute_turso_pipelined(
    raw_conn: Any,
    sql: str,
    params_list: list[Sequence[Any] | Mapping[str, Any]],
    chunk_size: int = BATCH_CHUNK_SIZE,
    secret_to_redact: Optional[str] = None,
) -> int:
    """
    Execute a DML statement across many parameter rows using `/v3/pipeline` batch
    requests instead of 1 HTTP call per row, preserving implicit transactions and
    error-halting semantics.
    """
    if not params_list:
        return 0

    if not _is_dml(sql):
        raise turso_serverless.ProgrammingError(
            "executemany() requires a single DML statement"
        )

    # Support future turso_serverless versions that expose public Connection.batch()
    if hasattr(raw_conn, "batch") and callable(raw_conn.batch):
        total = 0
        for start in range(0, len(params_list), chunk_size):
            chunk = params_list[start : start + chunk_size]
            results = raw_conn.batch([(sql, p) for p in chunk], mode=None)
            total += sum(max(0, int(r.rowcount or 0)) for r in results)
        return total

    session = getattr(raw_conn, "_session", None)
    if session is None or not hasattr(session, "execute_pipeline"):
        cur = raw_conn.executemany(sql, params_list)
        return int(cur.rowcount or 0)

    raw_conn._ensure_open()
    raw_conn._maybe_implicit_begin(sql)

    total_affected = 0
    for start in range(0, len(params_list), chunk_size):
        chunk = params_list[start : start + chunk_size]
        steps = []
        for idx, parameters in enumerate(chunk):
            args, named_args = TursoCursor._convert_params(parameters)
            condition = {"type": "ok", "step": idx - 1} if idx > 0 else None
            steps.append(
                build_batch_step(
                    sql,
                    args=args,
                    named_args=named_args,
                    want_rows=False,
                    condition=condition,
                )
            )

        try:
            results = session.execute_pipeline(
                [{"type": "batch", "batch": {"steps": steps}}],
                track_autocommit=True,
            )
        except RuntimeError as exc:
            classified = _classify_error(exc)
            raise type(classified)(_redact_secret(str(classified), secret_to_redact)) from None

        batch_entry = results[0]
        if batch_entry.get("type") == "error":
            classified = _classify_error(_server_error(batch_entry.get("error")))
            raise type(classified)(_redact_secret(str(classified), secret_to_redact)) from None

        batch_result = (batch_entry.get("response") or {}).get("result") or {}
        step_results = batch_result.get("step_results") or []
        step_errors = batch_result.get("step_errors") or []

        for step_res, step_err in zip(step_results, step_errors):
            if step_err is not None:
                classified = _classify_error(_server_error(step_err))
                raise type(classified)(
                    _redact_secret(str(classified), secret_to_redact)
                ) from None
            if step_res is not None:
                total_affected += int(step_res.get("affected_row_count") or 0)

    return total_affected


class ManagedCursor:
    """Cursor proxy that enforces connection PRAGMAs and batched Turso `executemany`."""

    def __init__(self, conn: "ManagedConnection", raw_cursor: Any) -> None:
        self._conn = conn
        self._raw = raw_cursor

    @property
    def description(self) -> Any:
        return self._raw.description

    @property
    def lastrowid(self) -> Optional[int]:
        return self._raw.lastrowid

    @property
    def rowcount(self) -> int:
        return self._raw.rowcount

    def execute(self, sql: str, parameters: Sequence[Any] | Mapping[str, Any] = ()) -> "ManagedCursor":
        self._conn._ensure_open()
        if not _is_pragma_sql(sql):
            self._conn._ensure_pragmas()
        try:
            self._raw.execute(sql, parameters)
        except Exception as exc:
            self._conn._handle_driver_exception(exc)
        return self

    def executemany(
        self,
        sql: str,
        seq_of_parameters: Iterable[Sequence[Any] | Mapping[str, Any]],
    ) -> "ManagedCursor":
        self._conn._ensure_open()
        self._conn._ensure_pragmas()
        params_list = list(seq_of_parameters)
        if not params_list:
            return self
        if self._conn.backend == "turso":
            try:
                affected = _execute_turso_pipelined(
                    self._conn._raw,
                    sql,
                    params_list,
                    secret_to_redact=self._conn._secret,
                )
                if hasattr(self._raw, "_rowcount"):
                    self._raw._rowcount = affected
                    self._raw._rows = []
                    self._raw._row_index = 0
                    self._raw._description = None
            except Exception as exc:
                self._conn._handle_driver_exception(exc)
            return self

        try:
            self._raw.executemany(sql, params_list)
        except Exception as exc:
            self._conn._handle_driver_exception(exc)
        return self

    def executescript(self, sql_script: str) -> "ManagedCursor":
        self._conn._ensure_open()
        self._conn._ensure_pragmas()
        try:
            self._raw.executescript(sql_script)
        except Exception as exc:
            self._conn._handle_driver_exception(exc)
        return self

    def fetchone(self) -> Any:
        return self._raw.fetchone()

    def fetchmany(self, size: Optional[int] = None) -> list[Any]:
        if size is None:
            return self._raw.fetchmany()
        return self._raw.fetchmany(size)

    def fetchall(self) -> list[Any]:
        return self._raw.fetchall()

    def close(self) -> None:
        self._raw.close()

    def __iter__(self):
        return iter(self._raw)

    def __next__(self) -> Any:
        return next(self._raw)


class ManagedConnection:
    """
    Unified DB-API context-managed connection wrapper for SQLite and Turso Serverless.

    Guarantees:
    - `__exit__` commits on normal completion, rolls back on error (without masking
      the original exception if rollback fails), and ALWAYS closes the connection
      in `finally` (crucial for releasing remote Turso stream batons).
    - Automatically reapplies connection-scoped PRAGMAs if a Turso stream resets.
    """

    def __init__(
        self,
        raw_conn: Any,
        backend: Literal["sqlite", "turso"],
        pragmas: tuple[str, ...] = DEFAULT_PRAGMAS,
        secret: Optional[str] = None,
    ) -> None:
        self._raw = raw_conn
        self._backend: Literal["sqlite", "turso"] = backend
        self._pragmas = pragmas
        self._secret = secret
        self._closed = False
        self._pragmas_applied = False

    @property
    def backend(self) -> Literal["sqlite", "turso"]:
        return self._backend

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def raw_connection(self) -> Any:
        return self._raw

    @property
    def in_transaction(self) -> bool:
        return bool(getattr(self._raw, "in_transaction", False))

    @property
    def row_factory(self) -> Any:
        return self._raw.row_factory

    @row_factory.setter
    def row_factory(self, factory: Any) -> None:
        self._raw.row_factory = factory

    def _ensure_open(self) -> None:
        if self._closed:
            raise DatabaseAdapterError("Cannot operate on a closed database connection.")

    def _handle_driver_exception(self, exc: Exception) -> None:
        """Sanitize any leaked secrets from driver exceptions while preserving exception type."""
        if self._backend == "turso":
            session = getattr(self._raw, "_session", None)
            if session is not None and getattr(session, "_baton", None) is None:
                self._pragmas_applied = False
        if self._secret:
            msg = _redact_secret(str(exc), self._secret)
            if msg != str(exc):
                raise type(exc)(msg) from None
        raise exc

    def _apply_pragmas(self) -> None:
        for pragma in self._pragmas:
            try:
                self._raw.execute(pragma)
            except Exception as exc:
                self._pragmas_applied = False
                self._handle_driver_exception(exc)
        self._pragmas_applied = True

    def _ensure_pragmas(self) -> None:
        if not self._pragmas:
            return
        if self._backend == "turso":
            session = getattr(self._raw, "_session", None)
            if session is not None:
                # If the remote stream has no baton (initial or reset after error),
                # PRAGMA state must be established on the new server stream.
                if getattr(session, "_baton", None) is None:
                    self._pragmas_applied = False
        if not self._pragmas_applied:
            self._apply_pragmas()

    def cursor(self) -> ManagedCursor:
        self._ensure_open()
        self._ensure_pragmas()
        return ManagedCursor(self, self._raw.cursor())

    def execute(
        self,
        sql: str,
        parameters: Sequence[Any] | Mapping[str, Any] = (),
    ) -> ManagedCursor:
        self._ensure_open()
        if not _is_pragma_sql(sql):
            self._ensure_pragmas()
        try:
            raw_cur = self._raw.execute(sql, parameters)
        except Exception as exc:
            self._handle_driver_exception(exc)
        return ManagedCursor(self, raw_cur)

    def executemany(
        self,
        sql: str,
        seq_of_parameters: Iterable[Sequence[Any] | Mapping[str, Any]],
    ) -> ManagedCursor:
        cur = self.cursor()
        return cur.executemany(sql, seq_of_parameters)

    def executescript(self, sql_script: str) -> ManagedCursor:
        self._ensure_open()
        self._ensure_pragmas()
        try:
            raw_cur = self._raw.executescript(sql_script)
        except Exception as exc:
            self._handle_driver_exception(exc)
        return ManagedCursor(self, raw_cur)

    def commit(self) -> None:
        self._ensure_open()
        try:
            self._raw.commit()
        except Exception as exc:
            self._handle_driver_exception(exc)

    def rollback(self) -> None:
        self._ensure_open()
        try:
            self._raw.rollback()
        except Exception as exc:
            self._handle_driver_exception(exc)

    def close(self) -> None:
        if self._closed:
            return
        try:
            self._raw.close()
        finally:
            self._closed = True
            self._pragmas_applied = False

    def __enter__(self) -> "ManagedConnection":
        self._ensure_open()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        try:
            if exc_type is None:
                self.commit()
            else:
                try:
                    self.rollback()
                except Exception:
                    pass
        finally:
            self.close()
        return False


def open_connection(db_name: Optional[str] = None) -> ManagedConnection:
    """
    Open a configured local SQLite or remote Turso Serverless connection wrapped
    in a ManagedConnection. Ensures cleanup if initial PRAGMA setup fails.
    """
    cfg = resolve_database_config(db_name=db_name)

    if cfg.backend == "turso":
        raw_conn = turso_serverless.connect(cfg.url, auth_token=cfg.auth_token)
        # Enforce bounded per-request HTTP timeout on real driver sessions without
        # mutating global socket defaults or interfering with mocked test sessions.
        if type(getattr(raw_conn, "_session", None)) is TursoSession:
            raw_conn._session = _BoundedTimeoutTursoSession(
                cfg.url,
                auth_token=cfg.auth_token,
                timeout=cfg.http_timeout_seconds,
            )
        raw_conn.row_factory = turso_row_factory
        conn = ManagedConnection(
            raw_conn,
            backend="turso",
            pragmas=DEFAULT_PRAGMAS,
            secret=cfg.auth_token,
        )
    else:
        raw_conn = sqlite3.connect(cfg.db_name, timeout=15.0)
        raw_conn.row_factory = sqlite3.Row
        conn = ManagedConnection(
            raw_conn,
            backend="sqlite",
            pragmas=DEFAULT_PRAGMAS,
        )

    try:
        conn._apply_pragmas()
    except Exception:
        try:
            conn.close()
        except Exception:
            pass
        raise

    return conn
