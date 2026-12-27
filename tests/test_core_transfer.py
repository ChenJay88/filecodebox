# -*- coding: utf-8 -*-
"""Core transfer tests: legacy v0-v2, non-S3 v3/v4 streaming E2EE, Range, max_downloads, burn, migration."""
import io
import os
import sqlite3
import time

from werkzeug.security import generate_password_hash

from fcb import create_app
from fcb.cleanup import run_cleanup_once
from fcb.config import paths
from fcb.db import db


def test_health_and_public_config(client):
    r = client.get("/api/health")
    hj = r.get_json()
    assert r.status_code == 200 and hj["ok"] is True and hj["version"]

    # JSON error handlers on API routes return structured JSON instead of HTML
    r404 = client.get("/api/does-not-exist")
    assert r404.status_code == 404 and r404.get_json()["error"] == "not_found"
    r405 = client.delete("/api/health")
    assert r405.status_code == 405 and r405.get_json()["error"] == "method_not_allowed"

    # Verify performance indexes exist in SQLite
    with db() as conn:
        idxs = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    assert "idx_items_ip_created" in idxs
    assert "idx_collect_boxes_ip_created" in idxs

    cfg = client.get("/api/config").get_json()
    assert cfg["uploads_enabled"] is True
    assert cfg["p2p_enabled"] is True
    assert cfg["collect_enabled"] is True
    assert cfg["cli_enabled"] is False  # plaintext CLI is opt-in
    assert cfg["mcp_enabled"] is True
    assert 600 in cfg["expiry_options"]
    assert 86400 in cfg["expiry_options"]

    # PWA manifest, Service Worker, and offline QR script served cleanly
    assert client.get("/manifest.json").status_code == 200
    qr = client.get("/static/qr.js?v=22")
    assert qr.status_code == 200 and "must-revalidate" in qr.headers.get("Cache-Control", "")
    sw = client.get("/sw.js")
    assert sw.status_code == 200
    assert sw.headers.get("Service-Worker-Allowed") == "/"


def test_single_shot_upload_and_range_fetch(client):
    payload = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ" * 100
    r = client.post(
        "/api/upload",
        data={
            "blob": (io.BytesIO(payload), "cipher.bin"),
            "kind": "file",
            "expires_in": "3600",
            "kdf": "2",
        },
        content_type="multipart/form-data",
    )
    assert r.status_code == 200
    code = r.get_json()["code"]

    info = client.get(f"/api/item/{code}").get_json()
    assert info["size"] == len(payload)
    assert info["encrypted"] is True
    assert info["kdf"] == 2

    # Partial HTTP 206 Range request
    r2 = client.get(f"/api/fetch/{code}", headers={"Range": "bytes=10-29"})
    assert r2.status_code == 206
    assert r2.data == payload[10:30]
    assert r2.headers["Content-Range"] == f"bytes 10-29/{len(payload)}"

    # Full fetch
    r3 = client.get(f"/api/fetch/{code}")
    assert r3.status_code == 200
    assert r3.data == payload


def test_non_s3_v4_multifile_streaming_upload_and_range_download(client):
    """Non-S3 backends (local/WebDAV/FTP/SFTP) use /api/upload/v3/* and /api/fetch/<code>/file/<idx>."""
    file0_p0 = b"A" * 4096
    file0_p1 = b"B" * 2048
    file1_p0 = b"C" * 3000

    init = client.post(
        "/api/upload/v3/init",
        json={
            "expires_in": 3600,
            "kdf": 2,
            "crypto_ver": 4,
            "sizes": [len(file0_p0) + len(file0_p1), len(file1_p0)],
            "parts": [2, 1],
        },
    )
    assert init.status_code == 200, init.get_json()
    upload_id = init.get_json()["upload_id"]

    for fi, pi, data in [(0, 0, file0_p0), (0, 1, file0_p1), (1, 0, file1_p0)]:
        pr = client.post(
            "/api/upload/v3/part",
            data={
                "upload_id": upload_id,
                "file_index": str(fi),
                "part_index": str(pi),
                "chunk": (io.BytesIO(data), "part.bin"),
            },
            content_type="multipart/form-data",
        )
        assert pr.status_code == 200

    done = client.post("/api/upload/v3/complete", json={"upload_id": upload_id})
    assert done.status_code == 200, done.get_json()
    code = done.get_json()["code"]

    info = client.get(f"/api/item/{code}").get_json()
    assert info["v3"] is True
    assert info["crypto_ver"] == 4
    assert info["file_count"] == 2
    assert info["encrypted"] is True

    # Non-S3 /urls returns tokenized per-file Range URLs!
    urls_resp = client.get(f"/api/fetch/{code}/urls")
    assert urls_resp.status_code == 200
    uj = urls_resp.get_json()
    assert uj["direct"] is True
    assert uj["crypto_ver"] == 4
    assert len(uj["urls"]) == 2
    assert uj["urls"][0].startswith(f"/api/fetch/{code}/file/0?dl_token=")

    # Invalid token rejected
    assert client.get(f"/api/fetch/{code}/file/0?dl_token=forged").status_code == 403

    # Valid Range fetch on file 0
    r_part = client.get(uj["urls"][0], headers={"Range": "bytes=4090-4105"})
    assert r_part.status_code == 206
    assert r_part.data == (file0_p0 + file0_p1)[4090:4106]

    # Full fetch on file 1
    r_full = client.get(uj["urls"][1])
    assert r_full.status_code == 200
    assert r_full.data == file1_p0


def test_max_downloads_and_burn_after_read(client):
    payload = b"secret-ciphertext-bytes"
    r = client.post(
        "/api/upload",
        data={
            "blob": (io.BytesIO(payload), "c.bin"),
            "kind": "text",
            "expires_in": "3600",
            "max_downloads": "2",
            "kdf": "2",
        },
        content_type="multipart/form-data",
    )
    code = r.get_json()["code"]
    assert client.get(f"/api/item/{code}").get_json()["remaining_downloads"] == 2

    # 1st pickup
    r1 = client.get(f"/api/fetch/{code}")
    assert r1.status_code == 200 and r1.data == payload
    assert client.get(f"/api/item/{code}").get_json()["remaining_downloads"] == 1

    # 2nd pickup consumes final slot and destroys item after streaming completes
    r2 = client.get(f"/api/fetch/{code}")
    assert r2.status_code == 200 and r2.data == payload

    # 3rd pickup must be gone
    assert client.get(f"/api/item/{code}").status_code == 404
    assert client.get(f"/api/fetch/{code}").status_code == 404


def test_v4_burn_after_read_atomic_and_destroyed(client):
    data = b"Z" * 1024
    init = client.post(
        "/api/upload/v3/init",
        json={"expires_in": 3600, "burn": True, "sizes": [len(data)], "parts": [1]},
    ).get_json()
    client.post(
        "/api/upload/v3/part",
        data={
            "upload_id": init["upload_id"],
            "file_index": "0",
            "part_index": "0",
            "chunk": (io.BytesIO(data), "p.bin"),
        },
        content_type="multipart/form-data",
    )
    code = client.post("/api/upload/v3/complete", json={"upload_id": init["upload_id"]}).get_json()["code"]

    # First /urls succeeds and marks burn=True
    u1 = client.get(f"/api/fetch/{code}/urls")
    assert u1.status_code == 200 and u1.get_json()["burn"] is True

    # Second concurrent /urls fails with 404
    assert client.get(f"/api/fetch/{code}/urls").status_code == 404

    # Forged / missing dl_token cannot prematurely destroy active burn download
    assert client.post(f"/api/fetch/{code}/burned").status_code == 403
    assert client.post(f"/api/fetch/{code}/burned", json={"dl_token": "forged"}).status_code == 403

    # First issued download URL still works before authorized /burned
    dl_token = u1.get_json()["dl_token"]
    assert client.get(u1.get_json()["urls"][0]).data == data

    # Client confirms completion with valid dl_token -> physical blob & DB row deleted
    assert client.post(f"/api/fetch/{code}/burned", json={"dl_token": dl_token}).status_code == 200
    assert client.get(u1.get_json()["urls"][0]).status_code == 404


def test_plaintext_parcel_burn_tokenized_zip_and_no_double_consume(client):
    """Plaintext multi-file parcel with burn=True downloads cleanly via tokenized /zip without double-consuming."""
    import zipfile

    from fcb.db import set_settings
    set_settings({"mcp_require_token": "0"})
    p_res = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "share_parcel",
                "arguments": {
                    "title": "Burn Parcel",
                    "burn": True,
                    "items": [
                        {"filename": "one.txt", "text": "hello one"},
                        {"filename": "two.txt", "text": "hello two"},
                    ],
                },
            },
        },
    )
    assert p_res.status_code == 200
    code = p_res.get_json()["result"]["structuredContent"]["code"]

    # First /urls consumes the single burn slot and returns tokenized zip_url
    u1 = client.get(f"/api/fetch/{code}/urls")
    assert u1.status_code == 200
    uj = u1.get_json()
    assert uj["burn"] is True and uj["encrypted"] is False
    assert uj["zip_url"].startswith(f"/api/fetch/{code}/zip?dl_token=")

    # Second /urls is rejected (burn consumed)
    assert client.get(f"/api/fetch/{code}/urls").status_code == 404

    # Forged token on /zip rejected
    assert client.get(f"/api/fetch/{code}/zip?dl_token=forged").status_code == 403

    # Authorized tokenized /zip succeeds and contains all files intact
    zr = client.get(uj["zip_url"])
    assert zr.status_code == 200
    with zipfile.ZipFile(io.BytesIO(zr.data)) as zf:
        assert zf.read("one.txt") == b"hello one"
        assert zf.read("two.txt") == b"hello two"


def test_fetch_transient_storage_error_does_not_burn_item(client, monkeypatch):
    """If storage_stream fails with StorageError, a burn=1 item must NOT be consumed."""
    from fcb.routes import public as pub_mod
    from fcb.storage import StorageError

    up = client.post(
        "/api/upload",
        data={
            "blob": (io.BytesIO(b"precious-one-time"), "p.bin"),
            "kind": "text",
            "expires_in": "3600",
            "burn": "1",
            "kdf": "2",
        },
        content_type="multipart/form-data",
    )
    code = up.get_json()["code"]

    real_stream = pub_mod.storage_stream

    def failing_stream(*args, **kwargs):
        raise StorageError("transient upstream 503")

    monkeypatch.setattr(pub_mod, "storage_stream", failing_stream)
    assert client.get(f"/api/fetch/{code}").status_code == 502

    # Item must still have 0 downloads and succeed once storage recovers
    monkeypatch.setattr(pub_mod, "storage_stream", real_stream)
    assert client.get(f"/api/item/{code}").get_json()["downloads"] == 0
    ok = client.get(f"/api/fetch/{code}")
    assert ok.status_code == 200 and ok.data == b"precious-one-time"
    assert client.get(f"/api/fetch/{code}").status_code == 404


def test_upload_v3_part_after_abort_and_code_collision_cleanup(client):
    init = client.post(
        "/api/upload/v3/init",
        json={"expires_in": 3600, "sizes": [10], "parts": [1]},
    ).get_json()
    uid = init["upload_id"]
    assert client.post("/api/upload/v3/abort", json={"upload_id": uid}).status_code == 200
    part = client.post(
        "/api/upload/v3/part",
        data={"upload_id": uid, "file_index": "0", "part_index": "0", "chunk": (io.BytesIO(b"0123456789"), "p")},
        content_type="multipart/form-data",
    )
    assert part.status_code == 404 and part.get_json()["error"] == "no_session"

    # Code collision on single-shot upload returns 409 without leaking extra blobs
    r1 = client.post(
        "/api/upload",
        data={"blob": (io.BytesIO(b"first"), "a.bin"), "kind": "text", "expires_in": "3600", "code": "CUST23"},
        content_type="multipart/form-data",
    )
    assert r1.status_code == 200
    before = set(os.listdir(paths.blob_dir))
    r2 = client.post(
        "/api/upload",
        data={"blob": (io.BytesIO(b"second"), "b.bin"), "kind": "text", "expires_in": "3600", "code": "CUST23"},
        content_type="multipart/form-data",
    )
    assert r2.status_code == 409 and r2.get_json()["error"] == "code_taken"
    assert set(os.listdir(paths.blob_dir)) == before

    # Even if two requests pass validate_requested_code concurrently, DB IntegrityError cleans up blob!
    from fcb.routes.public import CodeTakenError, _store_and_insert

    tmp_dup = os.path.join(paths.tmp_dir, "race-dup.part")
    with open(tmp_dup, "wb") as fh:
        fh.write(b"raced-bytes")
    try:
        try:
            _store_and_insert(tmp_dup, "CUST23", "text", 11, 3600, 0, 2, "h")
            assert False, "expected CodeTakenError"
        except CodeTakenError:
            pass
    finally:
        if os.path.exists(tmp_dup):
            os.remove(tmp_dup)
    assert set(os.listdir(paths.blob_dir)) == before


def test_expired_item_and_cleanup_loop(client):
    r = client.post(
        "/api/upload",
        data={"blob": (io.BytesIO(b"old"), "old.bin"), "kind": "text", "expires_in": "3600", "kdf": "2"},
        content_type="multipart/form-data",
    )
    code = r.get_json()["code"]
    with db() as conn:
        row = conn.execute("SELECT storage_key FROM items WHERE code = ?", (code,)).fetchone()
        blob_path = os.path.join(paths.blob_dir, os.path.basename(row["storage_key"]))
        assert os.path.exists(blob_path)
        conn.execute("UPDATE items SET expires = ? WHERE code = ?", (int(time.time()) - 10, code))

    assert run_cleanup_once() is True
    assert not os.path.exists(blob_path)
    assert client.get(f"/api/item/{code}").status_code == 404


def test_legacy_v1_database_upgrade_preserves_password_and_items(tmp_path):
    """Upgrading from a v1.2.0 SQLite DB keeps existing admin password and old blobs intact."""
    db_path = tmp_path / "items.db"
    blob_dir = tmp_path / "blobs"
    blob_dir.mkdir(parents=True, exist_ok=True)
    (blob_dir / "ABC234.bin").write_bytes(b"legacy-v1-ciphertext")

    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """CREATE TABLE items (
            code TEXT PRIMARY KEY, kind TEXT NOT NULL, size INTEGER NOT NULL,
            created INTEGER NOT NULL, expires INTEGER NOT NULL, burn INTEGER NOT NULL DEFAULT 0,
            downloads INTEGER NOT NULL DEFAULT 0, backend TEXT NOT NULL DEFAULT 'local',
            storage_key TEXT, ip_hash TEXT, kdf INTEGER NOT NULL DEFAULT 2, files TEXT
        )"""
    )
    conn.execute("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    now = int(time.time())
    conn.execute(
        "INSERT INTO items VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        ("ABC234", "text", 20, now, now + 3600, 0, 0, "local", "ABC234.bin", "h", 2, None),
    )
    conn.execute(
        "INSERT INTO settings VALUES ('admin_password_hash', ?)",
        (generate_password_hash("LegacyAdmin999"),),
    )
    conn.commit()
    conn.close()

    upgraded = create_app(data_dir=str(tmp_path), start_cleanup=False)
    c = upgraded.test_client()

    # Existing password -> NOT needs_setup, login works seamlessly
    me = c.get("/api/admin/me").get_json()
    assert me["needs_setup"] is False
    assert c.post("/api/admin/login", json={"password": "LegacyAdmin999"}).status_code == 200

    # Old item still accessible with encrypted=True, crypto_ver=0
    info = c.get("/api/item/ABC234").get_json()
    assert info["encrypted"] is True and info["crypto_ver"] == 0 and info["kdf"] == 2
    assert c.get("/api/fetch/ABC234").data == b"legacy-v1-ciphertext"
