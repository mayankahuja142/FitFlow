"""
FitFlow — Explicit Database Migration Runner (Serverless Release Helper)

Run intentionally before deploying Vercel Preview or Production updates so
serverless cold starts never race on schema DDL/PRAGMA migrations.

Recommended release order:
  1. Provision clean staging/production Turso database (e.g., aws-ap-south-1).
  2. Set TURSO_DATABASE_URL and TURSO_AUTH_TOKEN in your release shell.
  3. Run `python migrate.py` once and verify success.
  4. Deploy Vercel Preview (`bom1`), test, then promote to Production.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
import os
from pathlib import Path
import sys
from typing import Optional

import db
import main

APPROVED_STAGING_HOST = db.APPROVED_STAGING_HOST


def verify_migration_target(
    sqlite_path: Optional[str] = None,
    environ: Optional[Mapping[str, str]] = None,
    *,
    db_name: Optional[str] = None,
) -> tuple[db.DatabaseConfig, str]:
    """
    Validate the explicit migration target BEFORE opening any connection or running SQL.

    - When `sqlite_path` is provided: rejects default workspace `fitflow.db` cleanly.
    - When `sqlite_path` is None: enforces remote Turso mode with no silent SQLite fallback
      and verifies FITFLOW_STAGING_VALIDATION == '1', valid FITFLOW_STAGING_EXPECTED_HOST,
      valid TURSO_DATABASE_URL / TURSO_AUTH_TOKEN, and exact match with APPROVED_STAGING_HOST.
    """
    env = os.environ if environ is None else environ

    if sqlite_path is not None:
        target_path = Path(sqlite_path).resolve()
        default_db_path = Path(db.DEFAULT_DB_NAME).resolve()
        if target_path == default_db_path:
            raise db.DatabaseConfigError(
                "Refusing to run explicit migration against default workspace fitflow.db; "
                "provide a dedicated --sqlite-path or configure Turso credentials."
            )
        return db.DatabaseConfig(backend="sqlite", db_name=str(target_path)), "sqlite"

    url = (env.get("TURSO_DATABASE_URL") or "").strip()
    token = (env.get("TURSO_AUTH_TOKEN") or "").strip()
    if not url and not token:
        raise db.DatabaseConfigError(
            "No remote database configured: set both TURSO_DATABASE_URL and TURSO_AUTH_TOKEN "
            "to migrate Turso, or pass --sqlite-path for an isolated SQLite database."
        )

    cfg, verified_host = db.verify_staging_target(
        environ=env,
        approved_host=APPROVED_STAGING_HOST,
    )
    resolved_check = db.resolve_database_config(
        db_name=db_name or db.DEFAULT_DB_NAME,
        require_remote=True,
        environ=env,
    )
    if resolved_check.backend != "turso" or cfg.backend != "turso":
        raise db.StagingTargetError(
            "Remote migration guard requires backend='turso'; refusing SQLite fallback."
        )
    return cfg, verified_host


def run_explicit_migrations(
    sqlite_path: Optional[str] = None,
    environ: Optional[Mapping[str, str]] = None,
) -> db.DatabaseConfig:
    """
    Validate target credentials/database path and execute idempotent migrations
    without opening or touching the workspace's default local `fitflow.db`.
    """
    env = os.environ if environ is None else environ
    cfg, _verified_host = verify_migration_target(
        sqlite_path=sqlite_path,
        environ=env,
        db_name=main.DB_NAME,
    )

    if sqlite_path is not None:
        Path(cfg.db_name).parent.mkdir(parents=True, exist_ok=True)

    original_db_name = main.DB_NAME
    saved_env: dict[str, Optional[str]] = {}
    keys_to_sync = (
        "TURSO_DATABASE_URL",
        "TURSO_AUTH_TOKEN",
        db.STAGING_VALIDATION_ENV,
        db.STAGING_EXPECTED_HOST_ENV,
        "ENVIRONMENT",
        "RENDER",
        "VERCEL",
        "VERCEL_ENV",
    )

    try:
        if sqlite_path is not None:
            for k in keys_to_sync:
                saved_env[k] = os.environ.pop(k, None)
            main.DB_NAME = cfg.db_name
        else:
            if environ is not None:
                for k in (
                    "TURSO_DATABASE_URL",
                    "TURSO_AUTH_TOKEN",
                    db.STAGING_VALIDATION_ENV,
                    db.STAGING_EXPECTED_HOST_ENV,
                ):
                    saved_env[k] = os.environ.get(k)
                    val = env.get(k)
                    if val is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = val
            effective_cfg, _effective_host = verify_migration_target(
                sqlite_path=None,
                environ=os.environ,
                db_name=main.DB_NAME,
            )
            if effective_cfg.backend != "turso" or effective_cfg.url != cfg.url:
                raise db.StagingTargetError(
                    "Effective migration environment diverged from verified remote Turso target."
                )
        main.init_and_migrate_database()
        return cfg
    finally:
        main.DB_NAME = original_db_name
        for k, prev_val in saved_env.items():
            if prev_val is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev_val


def _cli(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run FitFlow schema migrations explicitly against configured Turso or isolated SQLite."
    )
    parser.add_argument(
        "--sqlite-path",
        default=None,
        help="Optional explicit SQLite file path (cannot be default workspace fitflow.db).",
    )
    args = parser.parse_args(argv)

    try:
        cfg = run_explicit_migrations(sqlite_path=args.sqlite_path)
    except Exception as exc:
        redacted = db._redact_secret(str(exc), os.environ.get("TURSO_AUTH_TOKEN"))
        redacted = main._redact_sensitive_text(redacted)
        print(f"Migration failed ({type(exc).__name__}): {redacted}", file=sys.stderr)
        return 1

    target_desc = APPROVED_STAGING_HOST if cfg.backend == "turso" else cfg.db_name
    print(f"Migrations completed successfully (backend={cfg.backend}, target={target_desc}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
