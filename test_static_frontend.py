"""
Phase 2 Tests: Same-Origin Static Frontend & API Integration
Covers static serving, root/asset delivery, API isolation, traversal protection,
and cold-start/same-origin frontend module checks.
"""

from pathlib import Path
import re
import pytest
from fastapi.testclient import TestClient

import main

REPO_ROOT = Path(__file__).resolve().parent
STATIC_DIR = REPO_ROOT / "static"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """TestClient backed by an isolated temporary SQLite database."""
    monkeypatch.delenv("TURSO_DATABASE_URL", raising=False)
    monkeypatch.delenv("TURSO_AUTH_TOKEN", raising=False)
    test_db = tmp_path / "test_static_frontend.db"
    monkeypatch.setattr(main, "DB_NAME", str(test_db))
    with TestClient(main.app) as c:
        yield c


# -----------------------------------------------------------------------------
# 1 & 2. Root HTML & Static Asset Delivery
# -----------------------------------------------------------------------------

def test_root_serves_fitflow_frontend_html(client):
    """GET / serves the FitFlow single-origin HTML page."""
    res = client.get("/")
    assert res.status_code == 200
    assert "text/html" in res.headers.get("content-type", "")
    assert "<title>FitFlow" in res.text
    assert 'href="/style.css"' in res.text
    assert 'src="/api.js"' in res.text
    assert 'src="/script.js"' in res.text
    assert 'id="serverStatusBanner"' in res.text


def test_static_assets_served_with_expected_content_types(client):
    """CSS and JavaScript assets load over same origin with proper MIME types."""
    css_res = client.get("/style.css")
    assert css_res.status_code == 200
    assert "text/css" in css_res.headers.get("content-type", "")
    assert ".server-status-banner" in css_res.text

    api_res = client.get("/api.js")
    assert api_res.status_code == 200
    assert "javascript" in api_res.headers.get("content-type", "")
    assert "FitFlowAPI" in api_res.text

    script_res = client.get("/script.js")
    assert script_res.status_code == 200
    assert "javascript" in script_res.headers.get("content-type", "")
    assert "checkBackendHealthAndLoad" in script_res.text


# -----------------------------------------------------------------------------
# 3 & 6. Existing API Routes, /health, /api/info, and Unknown Routes
# -----------------------------------------------------------------------------

def test_health_and_api_info_endpoints(client):
    """Health check and moved service-info metadata endpoints respond cleanly."""
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "healthy"}

    info = client.get("/api/info")
    assert info.status_code == 200
    assert info.json() == {
        "message": "Welcome to FitFlow Backend!",
        "status": "Running",
    }


def test_unknown_api_and_nonexistent_routes_return_json_404_not_html(client):
    """Unknown API endpoints return JSON 404 rather than leaking index.html."""
    for path in ("/api/does-not-exist", "/api/v1/unknown", "/unknown-route"):
        res = client.get(path)
        assert res.status_code == 404
        assert "application/json" in res.headers.get("content-type", "")
        assert res.json() == {"detail": "Not Found"}
        assert "<!DOCTYPE html>" not in res.text


def test_same_origin_auth_and_fitness_roundtrip(client):
    """Existing session cookie auth and fitness API routes work alongside StaticFiles."""
    unauth = client.get("/auth/me")
    assert unauth.status_code == 401
    assert "application/json" in unauth.headers.get("content-type", "")

    reg = client.post(
        "/auth/register",
        json={
            "full_name": "Static Test User",
            "email": "static_user@fitflow.io",
            "password": "Password123!",
            "confirm_password": "Password123!",
        },
    )
    assert reg.status_code == 201
    assert "fitflow_session" in reg.cookies

    me = client.get("/auth/me")
    assert me.status_code == 200
    assert me.json()["email"] == "static_user@fitflow.io"

    save = client.post(
        "/fitness",
        json={
            "record_date": "2026-12-01",
            "steps": 8500,
            "calories": 2100,
            "protein": 140.0,
            "water": 2500,
        },
    )
    assert save.status_code == 200
    assert save.json() == {"message": "Fitness data saved successfully"}

    history = client.get("/fitness/history")
    assert history.status_code == 200
    assert len(history.json()) == 1
    assert history.json()[0]["steps"] == 8500


# -----------------------------------------------------------------------------
# 5. Sensitive File & Directory Boundary Protection
# -----------------------------------------------------------------------------

@pytest.mark.parametrize(
    "forbidden_path",
    [
        "/main.py",
        "/db.py",
        "/.env",
        "/.env.example",
        "/fitflow.db",
        "/requirements.txt",
        "/test_phase2.py",
        "/test_db_adapter.py",
        "/sample_fitness_import.csv",
        "/../main.py",
        "/%2e%2e/main.py",
        "/%2e%2e/db.py",
        "/..%2Fmain.py",
        "/static/main.py",
    ],
)
def test_sensitive_files_and_traversal_cannot_be_served(client, forbidden_path):
    """Backend code, databases, env files, and parent traversal paths stay inaccessible."""
    res = client.get(forbidden_path)
    assert res.status_code != 200
    assert "FastAPI" not in res.text
    assert "TURSO_AUTH_TOKEN" not in res.text


def test_static_directory_contains_only_frontend_assets():
    """Isolated static/ directory contains no backend scripts, DBs, or secrets."""
    assert STATIC_DIR.is_dir()
    files = {p.name for p in STATIC_DIR.iterdir() if p.is_file()}
    assert files == {"index.html", "style.css", "api.js", "script.js"}
    forbidden_suffixes = (".py", ".db", ".sqlite", ".sqlite3", ".env", ".pyc")
    for p in STATIC_DIR.rglob("*"):
        assert not p.name.startswith(".env")
        assert p.suffix.lower() not in forbidden_suffixes


# -----------------------------------------------------------------------------
# 7. Same-Origin Client & Cold-Start Handling Contract
# -----------------------------------------------------------------------------

def test_frontend_removes_localhost_and_clears_stale_localstorage():
    """Frontend files do not depend on localhost:8001 and clear fitflow_api_url."""
    api_js = (STATIC_DIR / "api.js").read_text(encoding="utf-8")
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    script_js = (STATIC_DIR / "script.js").read_text(encoding="utf-8")

    # No hardcoded localhost / 127.0.0.1 URLs or port probing in frontend
    url_pattern = re.compile(r"https?://(?:127\.0\.0\.1|localhost)(?::\d+)?")
    assert not url_pattern.search(api_js)
    assert not url_pattern.search(index_html)
    assert not url_pattern.search(script_js)
    assert "CANDIDATE_PORTS" not in api_js
    assert "8001" not in api_js
    assert "8001" not in index_html
    assert "8001" not in script_js

    # Stale localStorage API override is explicitly removed rather than honored
    assert 'localStorage.removeItem("fitflow_api_url")' in api_js
    assert 'localStorage.getItem("fitflow_api_url")' not in api_js
    assert 'localStorage.setItem("fitflow_api_url"' not in api_js

    # Relative same-origin endpoint paths preserved
    assert 'request("/health"' in api_js
    assert 'request("/auth/login"' in api_js
    assert 'request("/fitness"' in api_js
    assert 'credentials: "include"' in api_js


def test_frontend_handles_slow_render_cold_start_and_no_write_retries():
    """Cold-start timeout >= 60s, slow wakeup banner wired, and no write auto-retries."""
    api_js = (STATIC_DIR / "api.js").read_text(encoding="utf-8")
    script_js = (STATIC_DIR / "script.js").read_text(encoding="utf-8")

    # Extended Render cold-start timeouts (85s >= 60s) and wakeup delay timer
    assert "HEALTH_TIMEOUT_MS = 85000" in api_js
    assert "REQUEST_TIMEOUT_MS = 85000" in api_js
    assert "SLOW_WAKEUP_DELAY_MS" in api_js
    assert "setSlowWakeupHandler" in api_js
    assert "active: true" in api_js
    assert "wasSlow: lastRequestWasSlow" in api_js

    # Confirm api.js only runs a single fetch() inside request(), never retrying mutations
    assert api_js.count("await fetch(") == 1

    # Script wires slow wakeup banner and retry UI
    assert "FitFlowAPI.setSlowWakeupHandler" in script_js
    assert "Waking up FitFlow server. The first visit may take around a minute." in script_js
    assert "retryBackendConnection" in script_js
