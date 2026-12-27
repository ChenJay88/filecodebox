# -*- coding: utf-8 -*-
"""Regression tests for the 2026-12-28 bug audit: public + CLI routes.

Covers H1 (fallback_code leak), H3 (header-first captcha / pre-parse
size caps), H4 (zip missing entry), M1 (code_taken must not lock
pickup), M2 (HEAD must not consume), M3 (download token bound to item
instance), M4 (atomic complete claiming / idempotency), M5 (code
reservation at init), M6 (max_single bypass), M10 (no ICE in config),
M19/L1 (strict burn/max_downloads, JSON type confusion), L14 (CLI raw
Range counting), L18 (grace expiry direction).
"""
import io
import json
import os
import threading
import time

from fcb.config import paths
from fcb.db import db, set_settings


# ---- helpers ---------------------------------------------------------------

def _single(client, code=None, payload=b"cipher-bytes" * 10, headers=None, **extra):
    data = {
        "blob": (io.BytesIO(payload), "cipher.bin"),
        "kind": "file",
        "expires_in": "3600",
        "kdf": "2",
    }
    if code:
        data["code"] = code
    data.update(extra)
    return client.post(
        "/api/upload", data=data, content_type="multipart/form-data", headers=headers or {}
    )


def _chunked_init(client, code=None, total=100, chunks=1, **extra):
    body = {"kind": "file", "expires_in": 3600, "total_size": total, "chunks": chunks, "kdf": 2}
    if code:
        body["code"] = code
    body.update(extra)
    return client.post("/api/upload/init", json=body)


def _chunked_part(client, upload_id, payload, index=0):
    return client.post(
        "/api/upload/part",
        data={"upload_id": upload_id, "index": str(index),
              "chunk": (io.BytesIO(payload), "part.bin")},
        content_type="multipart/form-data",
    )


def _v3_init(client, sizes, code=None, **extra):
    body = {"expires_in": 3600, "kdf": 2, "crypto_ver": 4,
            "sizes": sizes, "parts": [1] * len(sizes)}
    if code:
        body["code"] = code
    body.update(extra)
    return client.post("/api/upload/v3/init", json=body)


def _v3_upload(client, payloads, code=None, **extra):
    init = _v3_init(client, [len(p) for p in payloads], code=code, **extra)
    assert init.status_code == 200, init.get_data(as_text=True)
    upload_id = init.get_json()["upload_id"]
    for fi, payload in enumerate(payloads):
        r = client.post(
            "/api/upload/v3/part",
            data={"upload_id": upload_id, "file_index": str(fi), "part_index": "0",
                  "chunk": (io.BytesIO(payload), "part.bin")},
            content_type="multipart/form-data",
        )
        assert r.status_code == 200, r.get_data(as_text=True)
    done = client.post("/api/upload/v3/complete", json={"upload_id": upload_id})
    assert done.status_code == 200, done.get_data(as_text=True)
    return done.get_json()["code"]


def _downloads(code):
    with db() as conn:
        row = conn.execute("SELECT downloads FROM items WHERE code = ?", (code,)).fetchone()
    return row["downloads"] if row else None


# ---- H1 / M10: no secret material in public metadata -----------------------

def test_item_info_never_exposes_fallback_code(app, client):
    now = int(time.time())
    with app.app_context():
        with db() as conn:
            conn.execute(
                "INSERT INTO p2p_rooms (code, sender_token_hash, files_json, total_size,"
                " state, fallback_code, created, expires) VALUES (?,?,?,?,?,?,?,?)",
                ("P2P234", "hash", "[]", 0, "fallback", "FBK234.super-secret-key", now, now + 3600),
            )
    r = client.get("/api/item/P2P234")
    assert r.status_code == 200
    assert "fallback_code" not in r.get_json()
    assert b"super-secret-key" not in r.data


def test_public_config_has_no_ice_servers(app, client):
    with app.app_context():
        set_settings({"p2p_ice_servers": "turn:alice:s3cret-turn-pass@turn.example.com"})
    r = client.get("/api/config")
    assert r.status_code == 200
    assert "p2p_ice_servers" not in r.get_json()
    assert b"s3cret-turn-pass" not in r.data


# ---- M2: HEAD must not consume ---------------------------------------------

def test_head_urls_and_url_do_not_consume(client):
    code = _v3_upload(client, [b"A" * 100], code="HED234", burn=True)
    assert client.head(f"/api/fetch/{code}/urls").status_code == 405
    assert _downloads(code) == 0
    # The burn slot is still there for the real GET.
    r = client.get(f"/api/fetch/{code}/urls")
    assert r.status_code == 200 and r.get_json()["burn"] is True
    assert _downloads(code) == 1

    r = _single(client, code="HED235", burn="1")
    assert r.status_code == 200
    assert client.head("/api/fetch/HED235/url").status_code == 405
    assert client.head("/api/fetch/HED235").status_code == 200  # headers only
    assert _downloads("HED235") == 0
    assert client.get("/api/fetch/HED235").status_code == 200
    # Burn item is destroyed after the one real download.
    assert _downloads("HED235") is None


# ---- M3: download token bound to the item instance -------------------------

def test_download_token_rejected_for_new_item_reusing_code(app, client):
    code = _v3_upload(client, [b"first-item" * 10], code="TKB234")
    urls = client.get(f"/api/fetch/{code}/urls").get_json()
    old_url = urls["urls"][0]
    # Repeated use for the SAME item within the TTL is allowed.
    assert client.get(old_url).data == b"first-item" * 10
    assert client.get(old_url).data == b"first-item" * 10

    with app.app_context():
        from fcb.cleanup import delete_item
        assert delete_item(code)
    code2 = _v3_upload(client, [b"second-item" * 10], code="TKB234")
    assert code2 == code
    # The old token must not unlock the new item that reused the code.
    assert client.get(old_url).status_code == 403
    assert client.post(f"/api/fetch/{code}/burned",
                       json={"dl_token": urls["dl_token"]}).status_code == 403
    # A fresh token for the new instance works.
    urls2 = client.get(f"/api/fetch/{code}/urls").get_json()
    assert client.get(urls2["urls"][0]).data == b"second-item" * 10


# ---- M6: max_single cannot be bypassed via chunked/direct init -------------

def test_max_single_bypass_blocked(app, client):
    with app.app_context():
        set_settings({"max_single_mb": "1", "max_file_size_mb": "30720"})
    over = 1 * 1024 * 1024 + 16 * 1024 * 1024 + 1  # single cap + tolerance + 1
    r = _chunked_init(client, total=over, chunks=3)
    assert r.status_code == 413
    # Direct init enforces the same cap (before any presigning).
    with app.app_context():
        set_settings({"default_backend": "s3", "s3_bucket": "b",
                      "s3_access_key": "ak", "s3_secret_key": "sk",
                      "s3_endpoint": "https://s3.example.com"})
    r = client.post("/api/upload/direct/init", json={
        "kind": "file", "expires_in": 3600, "total_size": over, "kdf": 2})
    assert r.status_code == 413


# ---- M19 / L1: strict params, JSON type confusion --------------------------

def test_burn_false_string_does_not_burn_and_invalid_params_400(client):
    # JSON burn="false" is False, not burn.
    code = _v3_upload(client, [b"data" * 10], code="BRN234", burn="false")
    info = client.get(f"/api/item/{code}").get_json()
    assert info["burn"] is False
    # Form burn="false" likewise.
    assert _single(client, code="BRN235", burn="false").status_code == 200
    assert client.get("/api/item/BRN235").get_json()["burn"] is False

    for bad in ("yes", "maybe", 2, ["x"]):
        r = _v3_init(client, [10], burn=bad)
        assert r.status_code == 400, (bad, r.get_data(as_text=True))
    assert _single(client, code="BRN236", burn="yes").status_code == 400

    for bad in ("abc", -1, "-5", 1.5, "1.5", True, [1]):
        r = _v3_init(client, [10], max_downloads=bad)
        assert r.status_code == 400, (bad, r.get_data(as_text=True))
    assert _single(client, code="BRN237", max_downloads="abc").status_code == 400
    assert _single(client, code="BRN237", max_downloads="-1").status_code == 400
    # Valid values still work, incl. form-encoded "1"/"0" burn.
    assert _single(client, code="BRN238", burn="1").status_code == 200
    assert client.get("/api/item/BRN238").get_json()["burn"] is True
    assert _single(client, code="BRN239", burn="0", max_downloads="3").status_code == 200
    assert client.get("/api/item/BRN239").get_json()["max_downloads"] == 3


def test_json_array_body_is_400_not_500(client):
    for url in ("/api/upload/init", "/api/upload/v3/init", "/api/upload/complete",
                "/api/upload/abort", "/api/upload/v3/complete", "/api/upload/v3/abort",
                "/api/upload/direct/init", "/api/upload/direct3/init",
                "/api/upload/direct/complete", "/api/upload/direct/abort",
                "/api/upload/direct3/complete", "/api/upload/direct3/abort",
                "/api/fetch/ABC234/burned"):
        for payload in (["x"], "text", 42):
            r = client.post(url, json=payload)
            assert r.status_code == 400, (url, payload, r.status_code)


# ---- M5: code reservation at init ------------------------------------------

def test_code_reservation_blocks_second_init_and_snipe(client):
    init = _chunked_init(client, code="RSV234", total=50)
    assert init.status_code == 200
    upload_id = init.get_json()["upload_id"]
    # A second init / single-shot / v3 init with the same code is refused
    # while the first session holds the reservation.
    assert _chunked_init(client, code="RSV234", total=50).status_code == 409
    assert _single(client, code="RSV234").status_code == 409
    assert _v3_init(client, [10], code="RSV234").status_code == 409
    # The reserving session still completes with its code.
    assert _chunked_part(client, upload_id, b"x" * 50).status_code == 200
    done = client.post("/api/upload/complete", json={"upload_id": upload_id})
    assert done.status_code == 200 and done.get_json()["code"] == "RSV234"

    # Abort releases the reservation so the code can be reused.
    init = _chunked_init(client, code="RSV235", total=50)
    assert init.status_code == 200
    uid = init.get_json()["upload_id"]
    assert client.post("/api/upload/abort", json={"upload_id": uid}).status_code == 200
    init2 = _chunked_init(client, code="RSV235", total=50)
    assert init2.status_code == 200
    client.post("/api/upload/abort", json={"upload_id": init2.get_json()["upload_id"]})


# ---- M1: code_taken does not lock pickup ------------------------------------

def test_code_taken_attempts_do_not_lock_pickup(client):
    assert _single(client, code="KCK234").status_code == 200
    for _ in range(25):
        assert _single(client, code="KCK234").status_code == 409
    # Legitimate pickup of the existing item is not throttled.
    assert client.get("/api/item/KCK234").status_code == 200


# ---- M4: atomic complete claiming, idempotency ------------------------------

def test_concurrent_complete_single_item_object_intact(app, client):
    payload = b"concurrent-payload" * 100
    init = _chunked_init(client, code="CCM234", total=len(payload))
    upload_id = init.get_json()["upload_id"]
    assert _chunked_part(client, upload_id, payload).status_code == 200

    barrier = threading.Barrier(2)
    results = []

    def complete():
        c = app.test_client()
        barrier.wait(timeout=10)
        r = c.post("/api/upload/complete", json={"upload_id": upload_id})
        results.append((r.status_code, r.get_json() or {}))

    threads = [threading.Thread(target=complete) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    statuses = sorted(s for s, _ in results)
    # One winner; the loser is 409 in-progress or the idempotent result.
    assert statuses[0] == 200 and statuses[1] in (200, 409), results
    codes = {body.get("code") for s, body in results if s == 200}
    assert codes == {"CCM234"}
    with app.app_context():
        with db() as conn:
            n = conn.execute("SELECT COUNT(*) AS c FROM items WHERE code = 'CCM234'").fetchone()["c"]
    assert n == 1
    assert client.get("/api/fetch/CCM234").data == payload
    # Sequential retry is idempotent, and aborting the tombstone does
    # not delete the live item.
    again = client.post("/api/upload/complete", json={"upload_id": upload_id})
    assert again.status_code == 200 and again.get_json()["code"] == "CCM234"
    assert client.post("/api/upload/abort", json={"upload_id": upload_id}).status_code == 200
    assert client.get("/api/item/CCM234").status_code == 200
    assert client.get("/api/fetch/CCM234").data == payload


def test_complete_and_abort_respect_claim(client):
    init = _chunked_init(client, code="CKM234", total=10)
    upload_id = init.get_json()["upload_id"]
    assert _chunked_part(client, upload_id, b"x" * 10).status_code == 200
    # Simulate a complete already in progress.
    claim = os.path.join(paths.tmp_dir, "up-" + upload_id, ".claimed")
    with open(claim, "w") as fh:
        fh.write("held")
    assert client.post("/api/upload/complete", json={"upload_id": upload_id}).status_code == 409
    assert client.post("/api/upload/abort", json={"upload_id": upload_id}).status_code == 409
    assert _chunked_part(client, upload_id, b"x" * 10).status_code == 409
    os.remove(claim)
    done = client.post("/api/upload/complete", json={"upload_id": upload_id})
    assert done.status_code == 200 and done.get_json()["code"] == "CKM234"


def test_concurrent_direct_complete_loser_never_deletes_object(app, client, monkeypatch):
    from fcb.routes import public as public_mod

    with app.app_context():
        set_settings({"default_backend": "s3", "s3_bucket": "b",
                      "s3_access_key": "ak", "s3_secret_key": "sk",
                      "s3_endpoint": "https://s3.example.com"})
    deleted = []
    monkeypatch.setattr(public_mod, "s3_head", lambda cfg, key: (64, "etag"))
    monkeypatch.setattr(public_mod, "rotate_key_async", lambda cfg, key, size, **kw: key)
    monkeypatch.setattr(public_mod, "storage_delete",
                        lambda backend, key: deleted.append((backend, key)) or True)

    init = client.post("/api/upload/direct/init", json={
        "kind": "file", "expires_in": 3600, "total_size": 64, "kdf": 2, "code": "DCC234"})
    assert init.status_code == 200 and init.get_json()["direct"] is True
    session_id = init.get_json()["session_id"]
    # Reservation blocks a snipe while the direct upload is in flight.
    assert _single(client, code="DCC234").status_code == 409

    barrier = threading.Barrier(2)
    results = []

    def complete():
        c = app.test_client()
        barrier.wait(timeout=10)
        r = c.post("/api/upload/direct/complete", json={"session_id": session_id})
        results.append((r.status_code, r.get_json() or {}))

    threads = [threading.Thread(target=complete) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    statuses = sorted(s for s, _ in results)
    assert statuses[0] == 200 and statuses[1] in (200, 409), results
    assert deleted == []  # loser never deletes the shared object
    with app.app_context():
        with db() as conn:
            n = conn.execute("SELECT COUNT(*) AS c FROM items WHERE code = 'DCC234'").fetchone()["c"]
    assert n == 1
    # Abort after completion clears only the tombstone.
    assert client.post("/api/upload/direct/abort", json={"session_id": session_id}).status_code == 200
    assert deleted == []
    assert client.get("/api/item/DCC234").status_code == 200


# ---- H3: header-first captcha, pre-parse size caps --------------------------

def test_upload_header_captcha_required_when_turnstile_enabled(app, client):
    r = _single(client, code="HDR234")
    assert r.status_code == 200
    ticket = r.get_json()["upload_ticket"]
    assert ticket
    with app.app_context():
        set_settings({"turnstile_site_key": "site", "turnstile_secret_key": "secret"})
    # Form-field ticket no longer works: credentials must arrive in
    # headers so the body is never parsed before auth.
    assert _single(client, code="HDR235", upload_ticket=ticket).status_code == 403
    # Header ticket works, exactly once.
    ok = _single(client, code="HDR235", headers={"X-Upload-Ticket": ticket})
    assert ok.status_code == 200, ok.get_data(as_text=True)
    again = _single(client, code="HDR236", headers={"X-Upload-Ticket": ticket})
    assert again.status_code == 403
    # No credentials at all: rejected before parsing.
    assert _single(client, code="HDR237").status_code == 403


def test_upload_oversized_rejected_before_captcha_and_parse(app, client):
    r = _single(client, code="BGG234")
    ticket = r.get_json()["upload_ticket"]
    with app.app_context():
        set_settings({"turnstile_site_key": "site", "turnstile_secret_key": "secret",
                      "max_single_mb": "1", "max_file_size_mb": "1"})
    big = b"y" * (3 * 1024 * 1024)
    # Oversized body: 413 from Content-Length, ticket not consumed.
    r = _single(client, code="BGG235", payload=big, headers={"X-Upload-Ticket": ticket})
    assert r.status_code == 413
    ok = _single(client, code="BGG235", headers={"X-Upload-Ticket": ticket})
    assert ok.status_code == 200, ok.get_data(as_text=True)


def test_part_oversized_body_rejected_before_parse(client):
    init = _chunked_init(client, total=20 * 1024 * 1024, chunks=3)
    assert init.status_code == 200
    upload_id = init.get_json()["upload_id"]
    r = _chunked_part(client, upload_id, b"z" * (11 * 1024 * 1024))
    assert r.status_code == 413
    # Session survives for a correctly-sized retry.
    assert _chunked_part(client, upload_id, b"z" * 100).status_code == 200
    client.post("/api/upload/abort", json={"upload_id": upload_id})


# ---- H4: zip missing entry is an error before streaming/consuming -----------

def _insert_parcel(app, code, entries, burn=1):
    now = int(time.time())
    with app.app_context():
        with db() as conn:
            conn.execute(
                "INSERT INTO items (code, kind, size, created, expires, burn, backend,"
                " storage_key, encrypted, files) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (code, "file", sum(e["size"] for e in entries), now, now + 3600, burn,
                 "local", entries[0]["key"], 0, json.dumps(entries)),
            )


def test_zip_missing_entry_errors_before_consume(app, client):
    with app.app_context():
        set_settings({"cli_enabled": "1"})
    key_a, key_b = "ZAP234-aaaa.bin", "ZAP234-bbbb.bin"
    with open(os.path.join(paths.blob_dir, key_a), "wb") as fh:
        fh.write(b"hello-a")
    entries = [{"key": key_a, "size": 7, "name": "a.txt"},
               {"key": key_b, "size": 7, "name": "b.txt"}]
    _insert_parcel(app, "ZAP234", entries, burn=1)
    # Missing blob: error, and the burn slot is NOT consumed.
    assert client.get("/raw/ZAP234").status_code == 404
    assert _downloads("ZAP234") == 0
    assert client.head("/raw/ZAP234").status_code == 404
    assert _downloads("ZAP234") == 0
    # Once the blob exists the parcel downloads as a complete ZIP.
    with open(os.path.join(paths.blob_dir, key_b), "wb") as fh:
        fh.write(b"hello-b")
    r = client.get("/raw/ZAP234")
    assert r.status_code == 200
    assert b"hello-a" in r.data and b"hello-b" in r.data
    assert _downloads("ZAP234") is None  # burn parcel destroyed after download


def test_public_zip_missing_entry_is_error_not_truncated_200(app, client):
    key_a = "ZAP235-aaaa.bin"
    with open(os.path.join(paths.blob_dir, key_a), "wb") as fh:
        fh.write(b"hello-a")
    entries = [{"key": key_a, "size": 7, "name": "a.txt"},
               {"key": "ZAP235-missing.bin", "size": 7, "name": "b.txt"}]
    _insert_parcel(app, "ZAP235", entries, burn=0)
    urls = client.get("/api/fetch/ZAP235/urls").get_json()
    assert urls["direct"] is True
    assert client.get(urls["zip_url"]).status_code == 404


# ---- L14: CLI /raw Range counting -------------------------------------------

def test_cli_raw_range_counts_once(app, client):
    with app.app_context():
        set_settings({"cli_enabled": "1"})
    payload = bytes(range(100))
    r = client.put("/upload/data.bin", data=payload)
    assert r.status_code in (200, 201), r.get_data(as_text=True)
    code = None
    for line in r.get_data(as_text=True).splitlines():
        if line.startswith("code:"):
            code = line.split(":", 1)[1].strip()
    if code is None:
        code = r.get_json()["code"]
    r = client.get(f"/raw/{code}", headers={"Range": "bytes=0-9"})
    assert r.status_code == 206 and r.data == payload[:10]
    assert _downloads(code) == 1
    r = client.get(f"/raw/{code}", headers={"Range": "bytes=10-19"})
    assert r.status_code == 206 and r.data == payload[10:20]
    assert _downloads(code) == 1  # resume does not recount
    r = client.get(f"/raw/{code}", headers={"Range": "bytes=20-"})
    assert r.status_code == 206 and r.data == payload[20:]
    assert _downloads(code) == 1
    assert client.get(f"/raw/{code}").data == payload
    assert _downloads(code) == 2


def test_cli_strict_burn_and_max_downloads(app, client):
    with app.app_context():
        set_settings({"cli_enabled": "1"})
    assert client.put("/upload/x.txt?burn=yes", data=b"hi").status_code == 400
    assert client.put("/upload/x.txt?max_downloads=abc", data=b"hi").status_code == 400
    assert client.put("/upload/x.txt?max_downloads=-1", data=b"hi").status_code == 400
    r = client.put("/upload/x.txt?burn=false", data=b"hello-cli")
    assert r.status_code in (200, 201)
    code = None
    for line in r.get_data(as_text=True).splitlines():
        if line.startswith("code:"):
            code = line.split(":", 1)[1].strip()
    if code is None:
        code = r.get_json()["code"]
    assert client.get(f"/api/item/{code}").get_json()["burn"] is False
    assert client.get(f"/raw/{code}").data == b"hello-cli"
    assert client.get(f"/raw/{code}").data == b"hello-cli"  # not burned


# ---- L18: grace expiry covers the signed window, never shortens -------------

def test_limited_download_grace_extends_short_expiry(app, client):
    _v3_upload(client, [b"grace" * 10], code="GRC234", max_downloads=1)
    now = int(time.time())
    with app.app_context():
        with db() as conn:
            conn.execute("UPDATE items SET expires = ? WHERE code = 'GRC234'", (now + 60,))
    assert client.get("/api/fetch/GRC234/urls").status_code == 200
    with app.app_context():
        with db() as conn:
            expires = conn.execute(
                "SELECT expires FROM items WHERE code = 'GRC234'").fetchone()["expires"]
    # Transfer window (ttl 1800 + 60) is covered despite the short expiry.
    assert expires >= now + 1800
    assert expires <= now + 1800 + 300


def test_limited_download_grace_never_shortens_long_expiry(app, client):
    _v3_upload(client, [b"grace" * 10], code="GRC235", max_downloads=1)
    with app.app_context():
        with db() as conn:
            before = conn.execute(
                "SELECT expires FROM items WHERE code = 'GRC235'").fetchone()["expires"]
    assert client.get("/api/fetch/GRC235/urls").status_code == 200
    with app.app_context():
        with db() as conn:
            after = conn.execute(
                "SELECT expires FROM items WHERE code = 'GRC235'").fetchone()["expires"]
    assert after >= before
