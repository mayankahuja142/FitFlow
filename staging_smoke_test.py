r"""
FitFlow — Standalone Vercel-Preview Mode Staging Application Smoke Test

Run manually from a credential-loaded PowerShell session targeting the approved
staging Turso database (`fitflow-validation-mayankahuja142.aws-ap-south-1.turso.io`):

    $env:PYTHONDONTWRITEBYTECODE = '1'
    $env:FITFLOW_STAGING_VALIDATION = '1'
    $env:FITFLOW_STAGING_EXPECTED_HOST = 'fitflow-validation-mayankahuja142.aws-ap-south-1.turso.io'
    .\.venv\Scripts\python.exe .\staging_smoke_test.py

Safety Guarantees:
- Fails closed via db.verify_staging_target() before creating connections or starting FastAPI.
- Enforces VERCEL=1 and VERCEL_ENV=preview so startup skips migrations and background scheduler loops.
- Intercepts sqlite3.connect() to forbid any fallback to local fitflow.db or SQLite.
- Uses unique synthetic @example.com accounts only; never deletes existing tables or rows.
- Exercises only fail-closed 401 and 400 checks on POST /internal/scheduler/tick (no live dispatch).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, timedelta
import json
import os
import secrets
import sqlite3
import sys
from typing import Any, Callable, Optional
import uuid

APPROVED_HOST = "fitflow-validation-mayankahuja142.aws-ap-south-1.turso.io"


@dataclass
class _SmokeState:
    run_hex: str
    email_a: str
    email_b: str
    password: str
    today_iso: str
    yesterday_iso: str
    cookie_a: Optional[str] = None
    cookie_b: Optional[str] = None
    run_id: Optional[str] = None


@dataclass
class _SmokeRunner:
    redactor: Callable[[Exception], str]
    outcomes: list[str] = field(default_factory=list)
    passed: int = 0
    failed: int = 0
    skipped: int = 0

    def record_pass(self, name: str, detail: str = "") -> None:
        self.passed += 1
        suffix = f" ({detail})" if detail else ""
        self.outcomes.append(f"{name}: PASS{suffix}")

    def record_fail(self, name: str, exc: Exception) -> None:
        self.failed += 1
        self.outcomes.append(f"{name}: FAIL ({type(exc).__name__}: {self.redactor(exc)})")

    def record_skip(self, name: str, reason: str) -> None:
        self.skipped += 1
        self.outcomes.append(f"{name}: SKIPPED ({reason})")

    def run_step(self, name: str, fn: Callable[[], str]) -> bool:
        try:
            detail = fn() or ""
            self.record_pass(name, detail)
            return True
        except Exception as exc:
            self.record_fail(name, exc)
            return False


def _make_redactor(
    *,
    db_module: Any,
    main_module: Any,
    ephemeral_secrets: tuple[str, ...],
) -> Callable[[Exception], str]:
    def _redact(err: Exception) -> str:
        msg = str(err)
        for val in (
            os.environ.get("TURSO_AUTH_TOKEN"),
            os.environ.get("TURSO_DATABASE_URL"),
            *ephemeral_secrets,
        ):
            msg = db_module._redact_secret(msg, val)
        return main_module._redact_sensitive_text(msg)

    return _redact


def _check_public(client: Any) -> str:
    r_health = client.get("/health")
    assert r_health.status_code == 200 and r_health.json().get("status") == "healthy", r_health.text
    r_info = client.get("/api/info")
    assert r_info.status_code == 200 and r_info.json().get("status") == "Running", r_info.text
    return "GET /health & /api/info"


def _check_auth(client: Any, main_module: Any, state: _SmokeState) -> str:
    assert client.get("/auth/me").status_code == 401

    client.cookies.clear()
    r_a = client.post(
        "/auth/register",
        json={
            "full_name": f"Smoke A {state.run_hex}",
            "email": state.email_a,
            "password": state.password,
            "confirm_password": state.password,
        },
    )
    assert r_a.status_code == 201, r_a.text
    assert r_a.json()["user"]["email"] == state.email_a
    cookie_a = client.cookies.get(main_module.SESSION_COOKIE_NAME)
    assert cookie_a, "Missing session cookie for synthetic user A"
    state.cookie_a = cookie_a

    r_dup = client.post(
        "/auth/register",
        json={
            "full_name": "Duplicate Smoke User",
            "email": state.email_a,
            "password": state.password,
            "confirm_password": state.password,
        },
    )
    assert r_dup.status_code == 400, r_dup.text

    client.cookies.clear()
    r_b = client.post(
        "/auth/register",
        json={
            "full_name": f"Smoke B {state.run_hex}",
            "email": state.email_b,
            "password": state.password,
            "confirm_password": state.password,
        },
    )
    assert r_b.status_code == 201, r_b.text
    cookie_b = client.cookies.get(main_module.SESSION_COOKIE_NAME)
    assert cookie_b and cookie_b != cookie_a, "Missing or colliding session cookie for synthetic user B"
    state.cookie_b = cookie_b
    client.cookies.clear()

    r_me_a = client.get("/auth/me", cookies={main_module.SESSION_COOKIE_NAME: cookie_a})
    r_me_b = client.get("/auth/me", cookies={main_module.SESSION_COOKIE_NAME: cookie_b})
    assert r_me_a.status_code == 200 and r_me_a.json()["email"] == state.email_a
    assert r_me_b.status_code == 200 and r_me_b.json()["email"] == state.email_b
    return f"email_a={state.email_a}"


def _check_fitness(
    client: Any,
    cookies_a: dict[str, str],
    cookies_b: dict[str, str],
    state: _SmokeState,
) -> str:
    r_post = client.post(
        "/fitness",
        cookies=cookies_a,
        json={
            "record_date": state.today_iso,
            "steps": 12000,
            "calories": 2200,
            "protein": 130.5,
            "water": 3200,
        },
    )
    assert r_post.status_code == 200, r_post.text

    r_get_a = client.get(f"/fitness?record_date={state.today_iso}", cookies=cookies_a)
    assert r_get_a.status_code == 200 and r_get_a.json()["steps"] == 12000, r_get_a.text

    r_hist_a = client.get("/fitness/history", cookies=cookies_a)
    assert r_hist_a.status_code == 200 and len(r_hist_a.json()) == 1

    # Verify strict user data isolation against synthetic user B
    r_get_b = client.get(f"/fitness?record_date={state.today_iso}", cookies=cookies_b)
    assert r_get_b.status_code == 200 and r_get_b.json()["steps"] == 0
    r_hist_b = client.get("/fitness/history", cookies=cookies_b)
    assert r_hist_b.status_code == 200 and r_hist_b.json() == []
    return "user A write/read + user B isolated"


def _check_analytics(client: Any, cookies_a: dict[str, str]) -> str:
    r_sum = client.get("/analytics/summary?period=weekly", cookies=cookies_a)
    assert r_sum.status_code == 200, r_sum.text
    sum_json = r_sum.json()
    assert sum_json["total_steps"] == 12000
    assert sum_json["active_days"] == 1

    r_trends = client.get("/analytics/trends?period=weekly", cookies=cookies_a)
    assert r_trends.status_code == 200, r_trends.text
    buckets = r_trends.json()
    assert isinstance(buckets, list) and len(buckets) >= 1
    assert sum(b["total_steps"] for b in buckets) == 12000
    return "summary & weekly trends"


def _check_goals_achievements(client: Any, cookies_a: dict[str, str], state: _SmokeState) -> str:
    r_def = client.get("/goals", cookies=cookies_a)
    assert r_def.status_code == 200 and r_def.json()["steps_goal"] == 10000

    r_put = client.put(
        "/goals",
        cookies=cookies_a,
        json={
            "steps_goal": 10000,
            "calories_goal": 2200,
            "protein_goal": 120.0,
            "water_goal": 3000,
        },
    )
    assert r_put.status_code == 200 and r_put.json()["calories_goal"] == 2200, r_put.text

    r_prog = client.get(f"/goals/progress?record_date={state.today_iso}", cookies=cookies_a)
    assert r_prog.status_code == 200 and r_prog.json()["steps_progress"]["pct"] == 100

    r_ach = client.get("/achievements", cookies=cookies_a)
    assert r_ach.status_code == 200, r_ach.text
    earned = {a["key"] for a in r_ach.json() if a.get("is_earned")}
    expected = {"first_log", "step_goal_once", "calorie_goal_once", "hydration_goal_once"}
    assert expected.issubset(earned), earned
    return f"{len(earned)} achievements earned"


def _check_csv_pipeline(
    client: Any,
    cookies_a: dict[str, str],
    cookies_b: dict[str, str],
    state: _SmokeState,
) -> str:
    csv_bytes = (
        f"date,steps,calories,protein,water\n{state.yesterday_iso},8500,2000,110,2500\n"
    ).encode("utf-8")

    r_prev = client.post(
        "/pipeline/preview",
        cookies=cookies_a,
        files={"file": ("smoke.csv", csv_bytes, "text/csv")},
        data={"filename": "smoke.csv", "max_preview_rows": "5"},
    )
    assert r_prev.status_code == 200, r_prev.text
    prev_json = r_prev.json()
    assert prev_json["total_rows"] == 1
    assert prev_json["validation_summary"]["valid_rows"] == 1

    r_imp = client.post(
        "/pipeline/import",
        cookies=cookies_a,
        files={"file": ("smoke.csv", csv_bytes, "text/csv")},
        data={
            "filename": "smoke.csv",
            "column_mapping": json.dumps({
                "date": "record_date",
                "steps": "steps",
                "calories": "calories",
                "protein": "protein",
                "water": "water",
            }),
            "duplicate_policy": "skip",
        },
    )
    assert r_imp.status_code == 200, r_imp.text
    imp_json = r_imp.json()
    assert imp_json["successful_rows"] == 1 and imp_json["status"] == "completed", imp_json
    state.run_id = imp_json["run_id"]

    r_runs = client.get("/pipeline/runs", cookies=cookies_a)
    assert r_runs.status_code == 200
    assert any(r["run_id"] == state.run_id for r in r_runs.json())
    assert client.get(f"/pipeline/runs/{state.run_id}", cookies=cookies_a).status_code == 200
    assert client.get(f"/pipeline/runs/{state.run_id}", cookies=cookies_b).status_code == 404
    return f"run_id={state.run_id}"


def _check_manual_etl_and_dq(
    client: Any,
    cookies_a: dict[str, str],
    expected_min_records: int,
) -> str:
    r_exec = client.post("/pipeline/execute", cookies=cookies_a, json={})
    assert r_exec.status_code == 200, r_exec.text
    assert "quality_score" in r_exec.json()

    r_dq = client.get("/data-quality/summary", cookies=cookies_a)
    assert r_dq.status_code == 200, r_dq.text
    assert r_dq.json()["total_records"] >= expected_min_records

    r_anom = client.get("/data-quality/anomalies", cookies=cookies_a)
    assert r_anom.status_code == 200 and isinstance(r_anom.json(), list)

    r_mon = client.get("/pipeline/monitoring", cookies=cookies_a)
    assert r_mon.status_code == 200 and len(r_mon.json()) >= 1
    return f"quality_score={r_dq.json()['quality_score']}"


def _check_scheduler_negative_and_status(
    client: Any,
    cookies_a: dict[str, str],
    test_cron_secret: str,
) -> str:
    r_st = client.get("/scheduler/status", cookies=cookies_a)
    assert r_st.status_code == 200, r_st.text
    st_json = r_st.json()
    assert st_json["enabled"] is False
    assert st_json["execution_mode"] == "vercel_schedule"
    assert st_json["external_scheduler_configured"] is True
    assert st_json["scheduler_active"] is False

    # Fail-closed checks only (401/400 reject before any DB claim, dispatch, or cleanup)
    assert client.post("/internal/scheduler/tick").status_code == 401
    assert client.post(
        "/internal/scheduler/tick",
        headers={"Authorization": "Bearer wrong-cron-secret"},
    ).status_code == 401
    assert client.post(
        "/internal/scheduler/tick",
        headers={"Authorization": f"Bearer {test_cron_secret}"},
    ).status_code == 400
    return "status disabled + tick 401/400 verified"


def _check_logout_relogin(
    client: Any,
    main_module: Any,
    cookies_a: dict[str, str],
    state: _SmokeState,
) -> str:
    r_out = client.post("/auth/logout", cookies=cookies_a)
    assert r_out.status_code == 200, r_out.text
    assert client.get("/auth/me", cookies=cookies_a).status_code == 401

    client.cookies.clear()
    r_in = client.post(
        "/auth/login",
        json={"email": state.email_a, "password": state.password},
    )
    assert r_in.status_code == 200, r_in.text
    new_cookie = client.cookies.get(main_module.SESSION_COOKIE_NAME)
    assert new_cookie and new_cookie != state.cookie_a

    r_me2 = client.get("/auth/me", cookies={main_module.SESSION_COOKIE_NAME: new_cookie})
    assert r_me2.status_code == 200 and r_me2.json()["email"] == state.email_a
    client.cookies.clear()
    return "session revoked & re-issued"


def run_smoke_suite() -> int:
    sqlite_calls = 0

    def _forbid_sqlite(*_args: Any, **_kwargs: Any) -> Any:
        nonlocal sqlite_calls
        sqlite_calls += 1
        raise AssertionError("Unexpected fallback to local SQLite detected during staging smoke test.")

    # Guard sqlite3.connect and set ephemeral preview settings before importing db or main
    sqlite3.connect = _forbid_sqlite
    test_secret_key = secrets.token_urlsafe(48)
    test_cron_secret = secrets.token_urlsafe(32)
    os.environ["VERCEL"] = "1"
    os.environ["VERCEL_ENV"] = "preview"
    os.environ["SECRET_KEY"] = test_secret_key
    os.environ["CRON_SECRET"] = test_cron_secret

    current_dir = os.path.dirname(os.path.abspath(__file__))
    if current_dir not in sys.path:
        sys.path.insert(0, current_dir)

    from fastapi.testclient import TestClient

    import db
    import main

    runner = _SmokeRunner(
        redactor=_make_redactor(
            db_module=db,
            main_module=main,
            ephemeral_secrets=(test_secret_key, test_cron_secret),
        )
    )

    run_hex = uuid.uuid4().hex[:8]
    today = date.today()
    state = _SmokeState(
        run_hex=run_hex,
        email_a=f"smoke_a_{run_hex}@example.com",
        email_b=f"smoke_b_{run_hex}@example.com",
        password="SmokePassword123!",
        today_iso=today.isoformat(),
        yesterday_iso=(today - timedelta(days=1)).isoformat(),
    )

    dependent_steps = (
        "public_health_and_api_info",
        "auth_register_and_me",
        "fitness_crud_and_isolation",
        "analytics_summary_and_trends",
        "goals_and_achievements",
        "csv_preview_import_and_runs",
        "manual_pipeline_and_data_quality",
        "scheduler_status_and_tick",
        "logout_and_relogin",
    )

    preflight_ok = False
    verified_host = ""
    try:
        cfg, verified_host = db.verify_staging_target(approved_host=APPROVED_HOST)
        assert cfg.backend == "turso"
        assert verified_host == APPROVED_HOST
        assert db.resolve_database_config(db_name=main.DB_NAME, require_remote=True).backend == "turso"
        preflight_ok = True
    except Exception as exc:
        runner.record_fail("preflight_and_startup", exc)

    if not preflight_ok:
        for step_name in dependent_steps:
            runner.record_skip(step_name, "prerequisite preflight_and_startup failed")
    else:
        try:
            with TestClient(main.app, base_url="https://testserver") as client:
                settings = main.get_runtime_settings()
                assert settings.is_vercel is True
                assert settings.environment_name == "vercel_preview"
                assert settings.skip_startup_migrations is True
                assert settings.debug is False
                assert settings.cookie_secure is True
                runner.record_pass("preflight_and_startup", f"host={verified_host}")

                runner.run_step("public_health_and_api_info", lambda: _check_public(client))
                auth_ok = runner.run_step(
                    "auth_register_and_me",
                    lambda: _check_auth(client, main, state),
                )

                auth_dependent = (
                    "fitness_crud_and_isolation",
                    "analytics_summary_and_trends",
                    "goals_and_achievements",
                    "csv_preview_import_and_runs",
                    "manual_pipeline_and_data_quality",
                    "scheduler_status_and_tick",
                    "logout_and_relogin",
                )

                if not auth_ok:
                    for step_name in auth_dependent:
                        runner.record_skip(step_name, "prerequisite auth_register_and_me failed")
                else:
                    assert state.cookie_a is not None and state.cookie_b is not None
                    cookies_a = {main.SESSION_COOKIE_NAME: state.cookie_a}
                    cookies_b = {main.SESSION_COOKIE_NAME: state.cookie_b}

                    fitness_ok = runner.run_step(
                        "fitness_crud_and_isolation",
                        lambda: _check_fitness(client, cookies_a, cookies_b, state),
                    )
                    if fitness_ok:
                        runner.run_step(
                            "analytics_summary_and_trends",
                            lambda: _check_analytics(client, cookies_a),
                        )
                        runner.run_step(
                            "goals_and_achievements",
                            lambda: _check_goals_achievements(client, cookies_a, state),
                        )
                    else:
                        runner.record_skip(
                            "analytics_summary_and_trends",
                            "prerequisite fitness_crud_and_isolation failed",
                        )
                        runner.record_skip(
                            "goals_and_achievements",
                            "prerequisite fitness_crud_and_isolation failed",
                        )

                    csv_ok = runner.run_step(
                        "csv_preview_import_and_runs",
                        lambda: _check_csv_pipeline(client, cookies_a, cookies_b, state),
                    )
                    expected_min = (1 if fitness_ok else 0) + (1 if csv_ok else 0)
                    runner.run_step(
                        "manual_pipeline_and_data_quality",
                        lambda: _check_manual_etl_and_dq(client, cookies_a, expected_min),
                    )
                    runner.run_step(
                        "scheduler_status_and_tick",
                        lambda: _check_scheduler_negative_and_status(client, cookies_a, test_cron_secret),
                    )
                    runner.run_step(
                        "logout_and_relogin",
                        lambda: _check_logout_relogin(client, main, cookies_a, state),
                    )
        except Exception as exc:
            runner.record_fail("preflight_and_startup", exc)
            for step_name in dependent_steps:
                if not any(o.startswith(f"{step_name}:") for o in runner.outcomes):
                    runner.record_skip(step_name, "TestClient startup failed")

    if sqlite_calls == 0:
        runner.record_pass("zero_sqlite_fallback", "sqlite_calls=0")
    else:
        runner.record_fail("zero_sqlite_fallback", AssertionError(f"sqlite_calls={sqlite_calls}"))

    print("=== FitFlow Staging Application Smoke Results ===")
    for line in runner.outcomes:
        print(line)
    print(
        f"Summary: passed={runner.passed}, failed={runner.failed}, "
        f"skipped={runner.skipped}, synthetic_run_hex={run_hex}"
    )
    return 1 if (runner.failed > 0 or runner.passed == 0) else 0


if __name__ == "__main__":
    raise SystemExit(run_smoke_suite())
