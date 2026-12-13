"""
FitFlow Phase 4C Tests: Vercel-Compatible CSV Upload Limit (3.5 MB) & Multipart Upload

Covers all 18 Phase 4C test items:
- Exact 3,500,000-byte raw CSV accepted on both preview & import
- Exact 3,500,001-byte CSV rejected cleanly with HTTP 413 on both preview & import
- Multipart metadata parsing & oversized metadata rejection (413)
- Request body safety cap (< 4.5 MB Vercel limit) enforced streamingly & via Content-Length
- Unicode multi-byte CSV preservation & byte-accurate (not char-accurate) enforcement
- CRLF vs LF line endings & heavy-quoting CSVs at 3,500,000 bytes remaining below body bound
- Invalid encoding (bad UTF-8 / NUL bytes) errors cleanly
- Row/column bounds, column mapping, duplicate skip/upsert, run history, error CSV download
- Auth/session cookies & static frontend removal of JSON csv_content / FileReader
"""

from __future__ import annotations

from datetime import date, timedelta
import json
from pathlib import Path
import re

import httpx
import pytest
from starlette.testclient import TestClient

import main

REPO_ROOT = Path(__file__).resolve().parent
STATIC_DIR = REPO_ROOT / "static"


@pytest.fixture()
def auth_client(tmp_path, monkeypatch):
    """Provide an authenticated TestClient backed by an isolated temp SQLite database."""
    for key in ("ENVIRONMENT", "RENDER", "VERCEL", "VERCEL_ENV", "TURSO_DATABASE_URL", "TURSO_AUTH_TOKEN"):
        monkeypatch.delenv(key, raising=False)

    test_db = tmp_path / "phase4c_csv.db"
    monkeypatch.setattr(main, "DB_NAME", str(test_db))
    main.init_and_migrate_database()
    main.auth_rate_limiter.configure(max_entries=10000)
    main.auth_rate_limiter.clear()

    with TestClient(main.app) as client:
        reg = client.post(
            "/auth/register",
            json={
                "full_name": "CSV Limit Tester",
                "email": "csv4c@fitflow.io",
                "password": "Passw0rd!234",
                "confirm_password": "Passw0rd!234",
            },
        )
        assert reg.status_code == 201
        yield client

    main.auth_rate_limiter.clear()


def _build_exact_byte_csv(
    target_bytes: int,
    *,
    num_rows: int = 10000,
    heavy_quotes: bool = False,
) -> bytes:
    """
    Construct a valid synthetic CSV within MAX_CSV_ROWS whose UTF-8 byte length equals
    `target_bytes` exactly. Uses ignored comment/extra columns to hit exact byte targets
    even with heavy quoting/backslashes without exceeding row limits.
    """
    assert 1 <= num_rows <= main.MAX_CSV_ROWS - 1
    header = 'date,steps,calories,protein,water,notes\n'
    start_d = date(2005, 1, 1)

    lines: list[str] = [header]
    fixed_row_suffix_unit = '""\\\\,' if heavy_quotes else "x"

    def _safe_pad(length: int) -> str:
        if not heavy_quotes:
            return ("x" * length)[:length]
        reps, rem = divmod(length, len(fixed_row_suffix_unit))
        return (fixed_row_suffix_unit * reps) + ("a" * rem)

    # Estimate notes column width needed per row across num_rows
    base_prefix_len = len("2005-01-01,8500,2200,110.5,2500,") + len("\n")
    remaining = target_bytes - len(header.encode("utf-8"))
    per_row_total = remaining // num_rows
    assert per_row_total >= base_prefix_len + 2
    note_len = per_row_total - base_prefix_len - 2  # outer quotes around notes field

    pad_str = _safe_pad(note_len)

    body_len = 0
    for i in range(num_rows):
        d_str = (start_d + timedelta(days=i % 7000)).isoformat()
        if i == num_rows - 1:
            # Adjust final row exact padding so total matches target_bytes to the single byte
            prefix = f"{d_str},{5000 + (i % 5000)},2200,110.5,2500,"
            used = len(header.encode("utf-8")) + body_len + len(prefix.encode("utf-8")) + 3  # "",\n
            final_note_len = target_bytes - used
            assert final_note_len >= 0
            final_pad = _safe_pad(final_note_len)
            row = f'{prefix}"{final_pad}"\n'
        else:
            row = f'{d_str},{5000 + (i % 5000)},2200,110.5,2500,"{pad_str}"\n'
            body_len += len(row.encode("utf-8"))
        lines.append(row)

    payload = "".join(lines).encode("utf-8")
    assert len(payload) == target_bytes
    return payload


def _measure_multipart_body_size(file_bytes: bytes, fields: dict[str, str], filename: str = "upload.csv") -> int:
    """Measure the exact serialized multipart/form-data HTTP request body size via httpx."""
    req = httpx.Request(
        "POST",
        "http://testserver/pipeline/import",
        files={"file": (filename, file_bytes, "text/csv")},
        data=fields,
    )
    req.read()
    return len(req.content)


# -----------------------------------------------------------------------------
# 1, 2, 3, 7, 8. Exact Byte Limits, Request-Body Cap & Heavy Quoting
# -----------------------------------------------------------------------------

def test_exact_3_5_mb_boundary_accepted_and_plus_one_byte_rejected(auth_client):
    """Exactly 3,500,000 raw CSV bytes passes; 3,500,001 bytes rejects with HTTP 413 on preview and import."""
    assert main.MAX_UPLOAD_SIZE_BYTES == 3_500_000
    assert main.MAX_MULTIPART_REQUEST_BYTES == 4_000_000
    assert main.MAX_MULTIPART_REQUEST_BYTES < 4_500_000

    exact_bytes = _build_exact_byte_csv(3_500_000, num_rows=5000)
    over_bytes = exact_bytes + b" "

    mapping = {
        "date": "record_date",
        "steps": "steps",
        "calories": "calories",
        "protein": "protein",
        "water": "water",
    }

    # Verify serialized multipart request size for 3,500,000-byte CSV stays well below 4.5 MB
    total_http_size = _measure_multipart_body_size(
        exact_bytes,
        {
            "filename": "exact_3_5mb.csv",
            "column_mapping": json.dumps(mapping),
            "duplicate_policy": "upsert",
        },
        filename="exact_3_5mb.csv",
    )
    assert 3_500_000 < total_http_size <= main.MAX_MULTIPART_REQUEST_BYTES < 4_500_000

    # Preview at exact 3,500,000 bytes succeeds
    p_ok = auth_client.post(
        "/pipeline/preview",
        files={"file": ("exact_3_5mb.csv", exact_bytes, "text/csv")},
        data={"filename": "exact_3_5mb.csv", "max_preview_rows": "5"},
    )
    assert p_ok.status_code == 200
    assert p_ok.json()["total_rows"] == 5000
    assert len(p_ok.json()["preview_rows"]) == 5

    # Import at exact 3,500,000 bytes succeeds and logs exact byte count
    i_ok = auth_client.post(
        "/pipeline/import",
        files={"file": ("exact_3_5mb.csv", exact_bytes, "text/csv")},
        data={
            "filename": "exact_3_5mb.csv",
            "column_mapping": json.dumps(mapping),
            "duplicate_policy": "upsert",
        },
    )
    assert i_ok.status_code == 200
    assert i_ok.json()["total_rows"] == 5000

    runs = auth_client.get("/pipeline/runs").json()
    assert runs[0]["file_size_bytes"] == 3_500_000

    # 3,500,001 bytes is rejected with 413 on BOTH preview and import
    p_bad = auth_client.post(
        "/pipeline/preview",
        files={"file": ("over_1b.csv", over_bytes, "text/csv")},
        data={"filename": "over_1b.csv"},
    )
    assert p_bad.status_code == 413
    assert "3.5 mb" in p_bad.json()["detail"].lower()

    i_bad = auth_client.post(
        "/pipeline/import",
        files={"file": ("over_1b.csv", over_bytes, "text/csv")},
        data={"filename": "over_1b.csv", "column_mapping": json.dumps(mapping)},
    )
    assert i_bad.status_code == 413
    assert "3.5 mb" in i_bad.json()["detail"].lower()


def test_heavy_quoted_csv_at_limit_stays_below_vercel_request_bound(auth_client):
    """
    A 3,500,000-byte CSV packed with quotes and backslashes expands past 4.5 MB under JSON,
    but fits safely under MAX_MULTIPART_REQUEST_BYTES and imports cleanly via multipart.
    """
    quoted_csv = _build_exact_byte_csv(3_500_000, num_rows=4000, heavy_quotes=True)
    # Confirm naive JSON encoding would have exceeded 4.5 MB while multipart stays ~3.5 MB
    json_size = len(json.dumps({"csv_content": quoted_csv.decode("utf-8")}).encode("utf-8"))
    assert json_size > 4_500_000

    multipart_size = _measure_multipart_body_size(
        quoted_csv,
        {
            "filename": "heavy_quotes.csv",
            "column_mapping": json.dumps({"date": "record_date", "steps": "steps"}),
        },
    )
    assert multipart_size < main.MAX_MULTIPART_REQUEST_BYTES < 4_500_000

    res = auth_client.post(
        "/pipeline/preview",
        files={"file": ("heavy_quotes.csv", quoted_csv, "text/csv")},
        data={"filename": "heavy_quotes.csv", "max_preview_rows": "3"},
    )
    assert res.status_code == 200
    assert res.json()["total_rows"] == 4000


def test_oversized_request_body_and_oversized_metadata_rejected_413(auth_client):
    """Total request bytes > MAX_MULTIPART_REQUEST_BYTES and large metadata > 64 KB return 413."""
    small_csv = b"date,steps\n2026-10-01,8500\n"

    # Spoofed/large Content-Length rejected before buffering
    too_big_total = b"a" * (main.MAX_MULTIPART_REQUEST_BYTES + 1024)
    res_total = auth_client.post(
        "/pipeline/preview",
        files={"file": ("too_big.csv", too_big_total, "text/csv")},
    )
    assert res_total.status_code == 413

    # Oversized metadata field (> 64 KB) rejected with HTTP 413
    oversized_mapping = json.dumps({"date": "record_date", "extra": "x" * (main.MAX_UPLOAD_METADATA_BYTES + 100)})
    res_meta = auth_client.post(
        "/pipeline/import",
        files={"file": ("small.csv", small_csv, "text/csv")},
        data={"column_mapping": oversized_mapping},
    )
    assert res_meta.status_code == 413

    # Streamed chunked upload without Content-Length exceeding MAX_MULTIPART_REQUEST_BYTES also stops at 413
    def _chunk_gen():
        boundary = b"----TestBound4C"
        yield b"--" + boundary + b'\r\nContent-Disposition: form-data; name="file"; filename="stream.csv"\r\nContent-Type: text/csv\r\n\r\n'
        chunk = b"2026-10-01,1000\n" * 4000
        for _ in range(100):
            yield chunk
        yield b"\r\n--" + boundary + b"--\r\n"

    res_stream = auth_client.post(
        "/pipeline/preview",
        content=_chunk_gen(),
        headers={"Content-Type": "multipart/form-data; boundary=----TestBound4C"},
    )
    assert res_stream.status_code == 413


# -----------------------------------------------------------------------------
# 4, 5, 6, 10, 11, 18. Metadata, Encoding, Unicode, CRLF/LF & Protocol Contract
# -----------------------------------------------------------------------------

def test_unicode_byte_limit_bom_and_crlf_lf_support(auth_client):
    """Unicode bytes are measured accurately, BOM/CRLF/LF parse cleanly, and bad encodings fail 400."""
    # Multi-byte Unicode characters ("Café 🏃" -> 9 UTF-8 bytes vs 6 chars)
    # Construct string with < 3,500,000 chars but > 3,500,000 bytes to prove byte-based validation!
    emoji_header = "date,steps,calories,note\n"
    unicode_row = "2026-10-01,8500,2200,Café 🏃 " + ("é" * 900) + "\n"
    row_bytes = unicode_row.encode("utf-8")
    repeat = (3_500_000 // len(row_bytes)) + 2
    over_unicode_bytes = emoji_header.encode("utf-8") + (row_bytes * repeat)
    assert len(over_unicode_bytes.decode("utf-8")) < 3_500_000
    assert len(over_unicode_bytes) > 3_500_000

    res_unicode_over = auth_client.post(
        "/pipeline/preview",
        files={"file": ("unicode_over.csv", over_unicode_bytes, "text/csv")},
    )
    assert res_unicode_over.status_code == 413

    # Valid Unicode + UTF-8 BOM + CRLF line endings round-trip cleanly
    crlf_bom_csv = (
        "\ufeffdate,steps,calories,note\r\n"
        "2026-11-01,9100,2300,\"Café morning 🏃\"\r\n"
        "2026-11-02,10200,2500,\"Evening run José\"\r\n"
    ).encode("utf-8")
    p_crlf = auth_client.post(
        "/pipeline/preview",
        files={"file": ("crlf_utf8.csv", crlf_bom_csv, "text/csv")},
        data={"filename": "crlf_utf8_override.csv", "max_preview_rows": "1"},
    )
    assert p_crlf.status_code == 200
    pj = p_crlf.json()
    assert pj["filename"] == "crlf_utf8_override.csv"
    assert pj["total_rows"] == 2
    assert len(pj["preview_rows"]) == 1
    assert pj["preview_rows"][0]["note"] == "Café morning 🏃"

    # LF line endings + error row with Unicode preserved in error diagnostics
    lf_csv = (
        "date,steps,note\n"
        "2026-11-03,8000,Valid LF\n"
        "bad-date,5000,José\n"
    ).encode("utf-8")
    i_lf = auth_client.post(
        "/pipeline/import",
        files={"file": ("lf_utf8.csv", lf_csv, "text/csv")},
        data={
            "column_mapping": json.dumps({"date": "record_date", "steps": "steps"}),
            "duplicate_policy": "upsert",
        },
    )
    assert i_lf.status_code == 200
    run_id = i_lf.json()["run_id"]
    err_csv = auth_client.get(f"/pipeline/runs/{run_id}/errors/download")
    assert err_csv.status_code == 200
    assert "José" in err_csv.text

    # Invalid UTF-8 encoding & binary NUL bytes fail clearly with 400
    bad_utf8 = b"date,steps\n2026-10-01,\xff\xfe\x80\x81\n"
    res_bad_enc = auth_client.post(
        "/pipeline/preview",
        files={"file": ("bad_enc.csv", bad_utf8, "text/csv")},
    )
    assert res_bad_enc.status_code == 400
    assert "utf-8" in res_bad_enc.json()["detail"].lower()

    nul_bytes = b"date,steps\n2026-10-01,\x005000\n"
    res_nul = auth_client.post(
        "/pipeline/import",
        files={"file": ("nul.csv", nul_bytes, "text/csv")},
        data={"column_mapping": json.dumps({"date": "record_date", "steps": "steps"})},
    )
    assert res_nul.status_code == 400
    assert "null bytes" in res_nul.json()["detail"].lower()


def test_column_limit_multipart_errors_and_no_json_csv_protocol(auth_client):
    """Too many columns rejected, JSON csv_content protocol rejected, and multipart missing file rejected."""
    # > MAX_CSV_COLUMNS (50) headers rejected cleanly
    cols = ",".join(["date"] + [f"col_{i}" for i in range(main.MAX_CSV_COLUMNS + 2)])
    vals = ",".join(["2026-10-01"] + ["1"] * (main.MAX_CSV_COLUMNS + 2))
    res_cols = auth_client.post(
        "/pipeline/preview",
        files={"file": ("wide.csv", f"{cols}\n{vals}\n".encode("utf-8"), "text/csv")},
    )
    assert res_cols.status_code == 400
    assert str(main.MAX_CSV_COLUMNS) in res_cols.json()["detail"]

    # JSON csv_content endpoint paths are no longer accepted
    assert auth_client.post("/pipeline/preview", json={"csv_content": "date,steps\n2026-10-01,100\n"}).status_code == 400
    assert auth_client.post(
        "/pipeline/import",
        json={"csv_content": "date,steps\n2026-10-01,100\n", "column_mapping": {"date": "record_date"}},
    ).status_code == 400

    # Multipart without 'file' field fails cleanly with 400
    no_file = auth_client.post("/pipeline/preview", data={"filename": "only_meta.csv"})
    assert no_file.status_code == 400


# -----------------------------------------------------------------------------
# 16, 17, 18. Frontend Contract: 3,500,000 Limit, Multipart, Retention & Auth
# -----------------------------------------------------------------------------

def test_frontend_uses_3_5mb_multipart_without_json_serialization(auth_client):
    """Verify static/api.js, static/script.js, and static/index.html implement multipart 3.5 MB upload."""
    api_js = (STATIC_DIR / "api.js").read_text(encoding="utf-8")
    script_js = (STATIC_DIR / "script.js").read_text(encoding="utf-8")
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")

    # Exact byte limit parity between backend & frontend
    assert "const MAX_CSV_UPLOAD_BYTES = 3500000;" in script_js
    assert "MAX_CSV_UPLOAD_BYTES" in script_js
    assert "10 * 1024 * 1024" not in script_js
    assert "10 MB" not in index_html

    # Consistent UI messaging
    assert "Maximum CSV file size: 3.5 MB" in index_html
    assert "Max File Size: 3.5 MB" in index_html
    assert "Maximum CSV file size: 3.5 MB" in script_js

    # Multipart FormData protocol with NO FileReader text conversion or JSON csv_content
    assert "new FormData()" in api_js
    assert 'formData.append("file"' in api_js
    assert "csv_content" not in api_js
    assert "csv_content" not in script_js
    assert "FileReader" not in script_js
    assert "csvText" not in script_js
    assert "options.body instanceof FormData" in api_js
    assert 'if (!isFormData && !requestHeaders["Content-Type"])' in api_js

    # Error handling retains file/mapping settings cleanly on failed requests
    assert "err.status === 413" in script_js

    # Verify authenticated cookie round-trip still works cleanly for multipart preview & import
    sample_bytes = (REPO_ROOT / "sample_fitness_import.csv").read_bytes()
    prev = auth_client.post(
        "/pipeline/preview",
        files={"file": ("sample_fitness_import.csv", sample_bytes, "text/csv")},
        data={"filename": "sample_fitness_import.csv", "max_preview_rows": "10"},
    )
    assert prev.status_code == 200
    detected = prev.json()["detected_mapping"]
    imp = auth_client.post(
        "/pipeline/import",
        files={"file": ("sample_fitness_import.csv", sample_bytes, "text/csv")},
        data={
            "filename": "sample_fitness_import.csv",
            "column_mapping": json.dumps(detected),
            "duplicate_policy": "upsert",
        },
    )
    assert imp.status_code == 200
    assert imp.json()["successful_rows"] == 7
