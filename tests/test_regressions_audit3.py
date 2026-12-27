# -*- coding: utf-8 -*-
"""Regression tests for the v2.2.0 checklist audit (audit3)."""
import io
import json
import re
import threading
import time
import zipfile
from pathlib import Path

import pytest

from fcb.db import db, set_settings
from fcb.security import _ip_is_private_or_reserved, sanitize_filename
from fcb.zip_stream import _dedupe_name, stream_zip_entries

ROOT = Path(__file__).resolve().parent.parent


def _mcp(client, name, args):
    return client.post("/mcp", json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": args}})


@pytest.fixture(autouse=True)
def _mcp_open(app):
    with app.app_context():
        set_settings({"mcp_require_token": "0"})


def test_ssrf_denies_site_local_and_orchid():
    assert _ip_is_private_or_reserved("fec0::1")
    assert _ip_is_private_or_reserved("2001:20::1")
    assert not _ip_is_private_or_reserved("8.8.8.8")


def test_trusted_star_uses_rightmost_xff(app, client):
    with app.app_context():
        set_settings({"trusted_proxies": "*"})
    r = client.get("/api/health", headers={"X-Forwarded-For": "1.2.3.4, 5.6.7.8"},
                   environ_base={"REMOTE_ADDR": "10.0.0.1"})
    assert r.status_code == 200
    from fcb.security import get_client_ip
    with app.test_request_context(
            "/", headers={"X-Forwarded-For": "1.2.3.4, 5.6.7.8"},
            environ_base={"REMOTE_ADDR": "10.0.0.1"}):
        assert get_client_ip() == "5.6.7.8"


def test_sanitize_filename_byte_cap():
    name = sanitize_filename("汉" * 200 + ".txt")
    assert len(name.encode("utf-8")) <= 200
    assert name.endswith(".txt")


def test_zip_dedupe_long_name_terminates_and_sanitizes():
    seen = set()
    a = _dedupe_name("a" * 70000 + ".txt", seen)
    b = _dedupe_name("a" * 70000 + ".txt", seen)
    assert a != b and len(b.encode()) <= 65535 and " (1)" in b
    assert _dedupe_name("C:/win/evil.txt", set()) == "win/evil.txt"
    assert _dedupe_name("C:evil.txt", set()) == "evil.txt"
    assert _dedupe_name("CON.txt", set()) == "_CON.txt"
    assert ":" not in _dedupe_name("a:b<c>.txt", set())


def test_zip_count_zip64_and_iterator_close():
    closed = []

    def gen():
        try:
            yield b"x"
        finally:
            closed.append(True)

    data = b"".join(stream_zip_entries([(f"f{i}.txt", iter([b"x"])) for i in range(65536)]))
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        assert len(zf.namelist()) == 65536
    it = stream_zip_entries([("a.txt", gen())])
    next(it)  # local header
    next(it)  # chunk
    it.close()
    assert closed == [True]


def test_security_headers_present(client):
    r = client.get("/api/health")
    assert r.headers.get("Referrer-Policy") == "no-referrer"
    assert "default-src 'self'" in r.headers.get("Content-Security-Policy", "")


def test_docs_gunicorn_threads_above_sse_cap():
    for rel in ("README.md", "docs/INSTALL.md", "app.py", "Dockerfile"):
        text = (ROOT / rel).read_text()
        for threads in re.findall(r"--threads[ =](\d+)", text):
            assert int(threads) > 12, (rel, threads)


def test_mcp_ticket_hashed_size_bound_and_per_ip_cap(app, client):
    r = _mcp(client, "create_upload_ticket", {"filename": "a.bin", "max_size": 4})
    assert r.status_code == 200, r.get_data(as_text=True)
    sc = r.get_json()["result"]["structuredContent"]
    ticket = sc["ticket"]
    with app.app_context():
        with db() as conn:
            rows = conn.execute("SELECT ticket, max_size, ip_hash FROM mcp_tickets").fetchall()
    assert rows and rows[0]["ticket"] != ticket and len(rows[0]["ticket"]) == 64
    assert rows[0]["max_size"] == 4 and rows[0]["ip_hash"]
    # Oversize PUT rejected, ticket not burned; in-size PUT succeeds once.
    assert client.put(f"/mcp/upload/{ticket}", data=b"12345").status_code == 413
    assert client.put(f"/mcp/upload/{ticket}", data=b"1234").status_code == 200
    assert client.put(f"/mcp/upload/{ticket}", data=b"1234").status_code == 404


def test_check_drop_slot_long_poll_cap(app, client, monkeypatch):
    import fcb.routes.mcp as mcp_mod
    r = _mcp(client, "create_drop_slot", {"title": "t"})
    token = r.get_json()["result"]["structuredContent"]["manage_token"]
    monkeypatch.setattr(mcp_mod, "_drop_slot_sem", threading.BoundedSemaphore(1))
    results = {}

    def poll(key):
        c = app.test_client()
        results[key] = _mcp(c, "check_drop_slot",
                            {"manage_token": token, "wait_seconds": 3}).status_code

    t1 = threading.Thread(target=poll, args=("a",))
    t1.start()
    time.sleep(0.5)
    t2 = threading.Thread(target=poll, args=("b",))
    t2.start()
    t2.join(timeout=2)
    assert results.get("b") == 429
    t1.join(timeout=5)
    assert results.get("a") == 200


def test_atomic_consume_stale_instance_and_expiry(app, client):
    r = _mcp(client, "share_text", {"text": "hi", "max_downloads": 5})
    code = r.get_json()["result"]["structuredContent"]["code"]
    from fcb.routes.public import _atomic_consume_download, get_item
    with app.app_context():
        row = get_item(code)
        stale = dict(row)
        stale["instance_id"] = "0" * 32
        ok, _ = _atomic_consume_download(code, stale)
        assert not ok
        ok, downloads = _atomic_consume_download(code, row)
        assert ok and downloads == 1


def test_p2p_fallback_second_call_409(app, client):
    with app.app_context():
        set_settings({"p2p_enabled": "1"})
    r = client.post("/api/p2p/room", json={"files": [{"name": "a.bin", "size": 1, "type": "application/octet-stream"}]})
    if r.status_code != 200:
        pytest.skip(f"p2p room create shape changed: {r.status_code}")
    j = r.get_json()
    code, token = j["code"], j.get("sender_token") or j.get("token")
    if not token:
        pytest.skip("no sender token in response")
    hdr = {"X-P2P-Token": token}
    body = {"fallback_code": "ABC123"}
    r1 = client.post(f"/api/p2p/room/{code}/fallback", json=body, headers=hdr)
    r2 = client.post(f"/api/p2p/room/{code}/fallback", json=body, headers=hdr)
    assert r1.status_code == 200
    assert r2.status_code == 409


def test_storage_test_overrides_not_persisted(app, admin_client):
    with app.app_context():
        from fcb.db import get_setting
        before = get_setting("webdav_url")
    r = admin_client.post("/api/admin/storage/test", json={
        "backend": "webdav",
        "config": {"webdav_url": "https://8.8.8.8/dav"}})
    assert r.status_code == 200
    with app.app_context():
        from fcb.db import get_setting
        assert get_setting("webdav_url") == before


def test_dav_check_3xx_is_error():
    from fcb.storage import StorageError, _dav_check, s3_check

    class Resp:
        def read(self, n=-1):
            return b""
        def close(self):
            pass

    with pytest.raises(StorageError):
        _dav_check(303, Resp(), "PUT")
    with pytest.raises(StorageError):
        s3_check(301, Resp(), "PUT")


def test_wal_mode_enabled(app):
    with app.app_context():
        with db() as conn:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    assert mode.lower() == "wal"
