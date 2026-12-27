# -*- coding: utf-8 -*-
"""Regression tests for bug-audit 2026-12-28 route fixes:
admin / collect / inbox / mcp / p2p (H1 H2 H4 H6, M1 M4 M8-M10 M12 M13
M17-M20, L1 L9 L12 L15 L16 L24 L25)."""
import base64
import io
import json
import os
import threading

import pytest

from fcb.config import paths
from fcb.db import db, get_setting, set_settings


@pytest.fixture(autouse=True)
def _mcp_token_opt_out(app):
    with app.app_context():
        set_settings({"mcp_require_token": "0"})


def _mcp(client, name, arguments=None):
    return client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
              "params": {"name": name, "arguments": arguments or {}}},
    )


def _sc(resp):
    return resp.get_json()["result"]["structuredContent"]


def _concurrent(app, n, fn):
    """Run fn(client, i) from n threads released simultaneously."""
    barrier = threading.Barrier(n)
    results = [None] * n
    errors = []

    def run(i):
        try:
            c = app.test_client()
            barrier.wait(timeout=10)
            results[i] = fn(c, i)
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert not errors, errors
    return results


def _make_collect(client, **kw):
    body = {"title": "Box", "expires_in": 3600}
    body.update(kw)
    r = client.post("/api/collect/create", json=body)
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()


def _make_inbox(client):
    r = client.post("/api/inbox/create", json={
        "name": "Inbox", "note": "", "expires_in": 604800,
        "max_file_bytes": 104857600, "pubkey": "B" + "A" * 86,
    })
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()


_CRYPTO = {"wrapped_key": "d3JhcA", "eph_pub": "ZXBo", "wrap_iv": "aXY",
           "meta_ct": "bWV0YQ", "meta_iv": "bWl2"}


def _inbox_submit(client, code, payload=b"ciphertext"):
    fd = dict(_CRYPTO)
    fd["file"] = (io.BytesIO(payload), "cipher.bin")
    return client.post(f"/api/inbox/{code}/submit", data=fd,
                       content_type="multipart/form-data")


def _make_room(client):
    r = client.post("/api/p2p/room",
                    json={"files": [{"name": "a.bin", "size": 10}]})
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()


# ---------------------------------------------------------------- H1 / M20
def test_p2p_fallback_code_not_leaked_to_third_party(client):
    room = _make_room(client)
    code, s_tok = room["code"], room["sender_token"]
    j = client.post(f"/api/p2p/room/{code}/join")
    assert j.status_code == 200
    r_tok = j.get_json()["receiver_token"]
    fb = client.post(f"/api/p2p/room/{code}/fallback",
                     json={"fallback_code": "XYZ234.supersecret"},
                     headers={"X-P2P-Token": s_tok})
    assert fb.status_code == 200

    # Third party with only the room code: no fallback_code, no secret.
    third = client.post(f"/api/p2p/room/{code}/join")
    assert third.status_code == 409
    assert "supersecret" not in third.get_data(as_text=True)
    assert "fallback_code" not in third.get_json()
    # Sender token does not unlock it via join either (receiver-only).
    as_sender = client.post(f"/api/p2p/room/{code}/join",
                            headers={"X-P2P-Token": s_tok})
    assert as_sender.status_code == 409
    assert "supersecret" not in as_sender.get_data(as_text=True)
    # Paired receiver proving its token may retrieve it.
    as_receiver = client.post(f"/api/p2p/room/{code}/join",
                              headers={"X-P2P-Token": r_tok})
    assert as_receiver.status_code == 200
    assert as_receiver.get_json()["fallback_code"] == "XYZ234.supersecret"


def test_p2p_disabled_blocks_signal_events_fallback(client):
    room = _make_room(client)
    code, s_tok = room["code"], room["sender_token"]
    j = client.post(f"/api/p2p/room/{code}/join")
    r_tok = j.get_json()["receiver_token"]
    set_settings({"p2p_enabled": "0"})
    assert client.post(f"/api/p2p/room/{code}/signal",
                       json={"type": "offer", "data": {}},
                       headers={"X-P2P-Token": s_tok}).status_code == 403
    assert client.post(f"/api/p2p/room/{code}/fallback",
                       json={"fallback_code": "XYZ234"},
                       headers={"X-P2P-Token": s_tok}).status_code == 403
    assert client.post(f"/api/p2p/room/{code}/events-ticket",
                       headers={"X-P2P-Token": r_tok}).status_code == 403
    assert client.get(f"/api/p2p/room/{code}/events?once=1",
                      headers={"X-P2P-Token": r_tok}).status_code == 403
    assert client.post(f"/api/p2p/room/{code}/join").status_code == 403
    # Close stays available as cleanup.
    assert client.delete(f"/api/p2p/room/{code}",
                         headers={"X-P2P-Token": s_tok}).status_code == 200


def test_p2p_sse_connection_cap_per_room(client):
    from fcb.routes import p2p as p2p_mod

    room = _make_room(client)
    code, s_tok = room["code"], room["sender_token"]
    acquired = 0
    try:
        for _ in range(p2p_mod.MAX_SSE_PER_ROOM):
            assert p2p_mod._sse_acquire(code, "test-ip")
            acquired += 1
        assert not p2p_mod._sse_acquire(code, "test-ip")
        over = client.get(f"/api/p2p/room/{code}/events?once=1",
                          headers={"X-P2P-Token": s_tok})
        assert over.status_code == 429
    finally:
        for _ in range(acquired):
            p2p_mod._sse_release(code, "test-ip")
    # Slots are released: a fresh stream is admitted again.
    ok = client.get(f"/api/p2p/room/{code}/events?once=1",
                    headers={"X-P2P-Token": s_tok})
    assert ok.status_code == 200


# --------------------------------------------------------------------- M10
def test_turn_structured_validation_and_no_leak(client, admin_client):
    # Structured form accepted, issued only at create/join.
    r = admin_client.post("/api/admin/settings", json={
        "p2p_ice_servers": [
            {"urls": "turn:turn.example.com:3478", "username": "u1",
             "credential": "s3cret-turn"},
            "stun:stun.example.com:19302",
        ]})
    assert r.status_code == 200, r.get_data(as_text=True)
    room = _make_room(client)
    ice = room["ice_servers"]
    assert {"urls": "turn:turn.example.com:3478", "username": "u1",
            "credential": "s3cret-turn"} in ice
    assert {"urls": "stun:stun.example.com:19302"} in ice
    # Never in the public config.
    cfg = client.get("/api/config")
    assert "s3cret-turn" not in cfg.get_data(as_text=True)

    # Legacy userinfo URL is converted to structured form, never echoed raw.
    r = admin_client.post("/api/admin/settings", json={
        "p2p_ice_servers": "turn:alice:wonderland@turn.example.com:3478?transport=udp"})
    assert r.status_code == 200
    stored = get_setting("p2p_ice_servers")
    assert "alice:wonderland@" not in stored
    room2 = _make_room(client)
    assert room2["ice_servers"] == [{
        "urls": "turn:turn.example.com:3478?transport=udp",
        "username": "alice", "credential": "wonderland"}]

    # Plain legacy list keeps comma storage (backward compat).
    r = admin_client.post("/api/admin/settings", json={
        "p2p_ice_servers": "stun:a.example.com:19302, stun:b.example.com:19302"})
    assert r.status_code == 200
    assert get_setting("p2p_ice_servers") == \
        "stun:a.example.com:19302,stun:b.example.com:19302"

    # Invalid entries rejected.
    for bad in ("https://evil.example.com",
                [{"urls": "turn:turn.example.com", "username": 123}],
                [{"urls": "turn:turn.example.com", "bogus": "x"}],
                [{"urls": ["turn:turn.example.com", "https://x.example.com"]}],
                42):
        r = admin_client.post("/api/admin/settings",
                              json={"p2p_ice_servers": bad})
        assert r.status_code == 400, bad


# ---------------------------------------------------------------------- H2
def test_mcp_burn_binary_not_consumed_without_base64(client):
    raw = bytes(range(256)) * 3  # binary, not valid UTF-8 text
    share = _sc(_mcp(client, "share_file", {
        "filename": "blob.bin", "burn": True,
        "content_base64": base64.b64encode(raw).decode()}))
    code = share["code"]

    picked = _sc(_mcp(client, "pickup_code", {"code": code}))
    assert picked["ok"] is False
    assert picked["error"] == "needs_base64"
    assert picked["consumed"] is False
    # Item untouched: still pickable, downloads not consumed.
    info = client.get(f"/api/item/{code}")
    assert info.status_code == 200 and info.get_json()["downloads"] == 0

    picked2 = _sc(_mcp(client, "pickup_code",
                       {"code": code, "include_binary_base64": True}))
    assert base64.b64decode(picked2["content_base64"]) == raw
    assert picked2["consumed"] is True
    # Burned now.
    assert _mcp(client, "pickup_code",
                {"code": code, "include_binary_base64": True}).status_code == 404


def test_mcp_burn_parcel_binary_not_consumed(client):
    raw = b"\x00\x01\x02binary\xff" * 40
    share = _sc(_mcp(client, "share_parcel", {
        "burn": True,
        "items": [{"filename": "note.txt", "text": "hi"},
                  {"filename": "b.bin",
                   "content_base64": base64.b64encode(raw).decode()}]}))
    code = share["code"]
    picked = _sc(_mcp(client, "pickup_code", {"code": code}))
    assert picked["error"] == "needs_base64" and picked["consumed"] is False
    picked2 = _sc(_mcp(client, "pickup_code",
                       {"code": code, "include_binary_base64": True}))
    by_name = {i["filename"]: i for i in picked2["items"]}
    assert base64.b64decode(by_name["b.bin"]["content_base64"]) == raw
    assert by_name["note.txt"]["text_preview"] == "hi"
    assert _mcp(client, "pickup_code", {"code": code}).status_code == 404


def test_mcp_burn_large_text_delivered_in_full(client):
    text = "x" * (768 * 1024)  # > old 512KiB preview cap
    share = _sc(_mcp(client, "share_file", {
        "filename": "big.txt", "burn": True,
        "content_base64": base64.b64encode(text.encode()).decode()}))
    picked = _sc(_mcp(client, "pickup_code", {"code": share["code"]}))
    assert picked["text_preview"] == text
    assert picked["truncated"] is False
    assert _mcp(client, "pickup_code",
                {"code": share["code"]}).status_code == 404


def test_mcp_burn_too_large_binary_not_consumed(client):
    raw = b"\xff" * (4 * 1024 * 1024 + 1)
    share = _sc(_mcp(client, "share_file", {
        "filename": "huge.bin", "burn": True,
        "content_base64": base64.b64encode(raw).decode()}))
    picked = _sc(_mcp(client, "pickup_code",
                      {"code": share["code"], "include_binary_base64": True}))
    assert picked["error"] == "too_large_for_mcp"
    assert picked["consumed"] is False
    assert client.get(f"/api/item/{share['code']}").status_code == 200


def test_mcp_raw_url_only_when_cli_enabled(client):
    share = _sc(_mcp(client, "share_text", {"text": "hello"}))
    assert "raw_url" not in share and share["pickup_url"].endswith("#" + share["code"])
    set_settings({"cli_enabled": "1"})
    share2 = _sc(_mcp(client, "share_text", {"text": "hello2"}))
    assert share2["raw_url"].endswith("/raw/" + share2["code"])


def test_mcp_burn_string_false_and_strict_types(client):
    share = _sc(_mcp(client, "share_text", {"text": "keep", "burn": "false"}))
    for _ in range(2):
        picked = _sc(_mcp(client, "pickup_code", {"code": share["code"]}))
        assert picked["content"] == "keep"
    # Invalid privacy semantics are 400, never silently inverted.
    for args in ({"text": "x", "burn": "yes"},
                 {"text": "x", "burn": ["false"]},
                 {"text": "x", "max_downloads": -1},
                 {"text": "x", "max_downloads": "abc"},
                 {"text": 123},
                 {"text": "x", "expires_in": "soon"}):
        assert _mcp(client, "share_text", args).status_code == 400, args
    assert _mcp(client, "pickup_code", {"code": 123}).status_code == 400
    assert _mcp(client, "pickup_code",
                {"code": share["code"], "include_binary_base64": "maybe"}
                ).status_code == 400


def test_mcp_ticket_not_burned_on_validation_failure(client):
    ticket = _sc(_mcp(client, "create_upload_ticket",
                      {"filename": "a.bin"}))["ticket"]
    assert client.put(f"/mcp/upload/{ticket}", data=b"").status_code == 400
    ok = client.put(f"/mcp/upload/{ticket}", data=b"payload")
    assert ok.status_code == 200, ok.get_data(as_text=True)
    assert client.put(f"/mcp/upload/{ticket}", data=b"replay").status_code == 404


def test_mcp_drop_slot_expired_and_collect_disabled(client):
    slot = _sc(_mcp(client, "create_drop_slot", {"title": "Drop"}))
    assert client.post(f"/api/collect/{slot['drop_code']}/submit",
                       data={"text": "secret submission"}).status_code == 200
    with db() as conn:
        conn.execute("UPDATE collect_boxes SET expires = 1 WHERE drop_code = ?",
                     (slot["drop_code"],))
    r = _mcp(client, "check_drop_slot", {"manage_token": slot["manage_token"]})
    assert r.status_code == 410
    assert "secret submission" not in r.get_data(as_text=True)

    slot2 = _sc(_mcp(client, "create_drop_slot", {"title": "Drop2"}))
    set_settings({"collect_enabled": "0"})
    r = _mcp(client, "check_drop_slot", {"manage_token": slot2["manage_token"]})
    assert r.status_code == 403


# --------------------------------------------------------------- M12 / L25
def test_collect_submit_blocked_when_uploads_disabled(client):
    box = _make_collect(client)
    set_settings({"uploads_enabled": "0"})
    assert client.post(f"/api/collect/{box['drop_code']}/submit",
                       data={"text": "hi"}).status_code == 403
    fd = {"file": (io.BytesIO(b"data"), "a.txt")}
    assert client.post(f"/api/collect/{box['drop_code']}/submit", data=fd,
                       content_type="multipart/form-data").status_code == 403
    set_settings({"uploads_enabled": "1"})
    assert client.post(f"/api/collect/{box['drop_code']}/submit",
                       data={"text": "hi"}).status_code == 200


def test_site_limits_ceiling_collect_and_inbox(client):
    box = _make_collect(client, max_files=20)  # no box size limit
    inbox = _make_inbox(client)
    set_settings({"max_single_mb": "1", "max_file_size_mb": "1",
                  "max_text_chars": "10000000"})
    big = b"x" * (2 * 1024 * 1024)
    fd = {"file": (io.BytesIO(big), "big.bin")}
    assert client.post(f"/api/collect/{box['drop_code']}/submit", data=fd,
                       content_type="multipart/form-data").status_code == 413
    assert client.post(f"/api/collect/{box['drop_code']}/submit",
                       data={"text": "y" * (1536 * 1024)}).status_code == 413
    assert _inbox_submit(client, inbox["code"], big).status_code == 413
    # Under the ceiling still works.
    assert client.post(f"/api/collect/{box['drop_code']}/submit",
                       data={"text": "small"}).status_code == 200
    assert _inbox_submit(client, inbox["code"], b"small").status_code == 200


def test_header_upload_ticket_checked_pre_parse(client, app):
    box = _make_collect(client)
    inbox = _make_inbox(client)
    # Mint real upload tickets (bound to this client IP) before enabling
    # Turnstile; each successful inbox submit returns the next ticket.
    ticket1 = _inbox_submit(client, inbox["code"]).get_json()["upload_ticket"]
    ticket2 = _inbox_submit(client, inbox["code"]).get_json()["upload_ticket"]
    assert ticket1 and ticket2 and ticket1 != ticket2
    set_settings({"turnstile_site_key": "site", "turnstile_secret_key": "secret"})
    # No ticket anywhere -> captcha required.
    assert client.post(f"/api/collect/{box['drop_code']}/submit",
                       data={"text": "hi"}).status_code == 403
    assert _inbox_submit(client, inbox["code"]).status_code == 403
    # Bogus header ticket -> rejected.
    assert client.post(f"/api/collect/{box['drop_code']}/submit",
                       data={"text": "hi"},
                       headers={"X-Upload-Ticket": "bogus"}).status_code == 403
    # Valid header ticket passes without body fields.
    assert client.post(f"/api/collect/{box['drop_code']}/submit",
                       data={"text": "hi"},
                       headers={"X-Upload-Ticket": ticket1}).status_code == 200
    fd = dict(_CRYPTO)
    fd["file"] = (io.BytesIO(b"cipher"), "cipher.bin")
    assert client.post(f"/api/inbox/{inbox['code']}/submit", data=fd,
                       content_type="multipart/form-data",
                       headers={"X-Upload-Ticket": ticket2}).status_code == 200


# --------------------------------------------------------------------- M13
def test_expired_inbox_manage_url_stream_410(client):
    inbox = _make_inbox(client)
    sub = _inbox_submit(client, inbox["code"])
    assert sub.status_code == 200
    fid = sub.get_json()["id"]
    with db() as conn:
        conn.execute("UPDATE inboxes SET expires = 1 WHERE code = ?",
                     (inbox["code"],))
    hdr = {"X-Inbox-Token": inbox["token"]}
    assert client.get(f"/api/inbox/{inbox['code']}/manage",
                      headers=hdr).status_code == 410
    assert client.get(f"/api/inbox/{inbox['code']}/files/{fid}/url",
                      headers=hdr).status_code == 410
    assert client.get(f"/api/inbox/{inbox['code']}/files/{fid}",
                      headers=hdr).status_code == 410
    assert _inbox_submit(client, inbox["code"]).status_code == 410


# ----------------------------------------------------------------- M17 / H4
def test_delete_failures_surface_502(client, admin_client, monkeypatch):
    from fcb.routes import admin as admin_mod
    from fcb.routes import collect as collect_mod

    monkeypatch.setattr(admin_mod, "delete_item", lambda code: False)
    assert admin_client.delete("/api/admin/items/ABC234").status_code == 502
    monkeypatch.setattr(admin_mod, "delete_inbox", lambda code: False)
    assert admin_client.delete("/api/admin/inboxes/ABC234").status_code == 502
    monkeypatch.setattr(admin_mod, "delete_collect_box", lambda bid: False)
    box = _make_collect(client)
    assert admin_client.delete(
        f"/api/admin/collect/{box['drop_code']}").status_code == 502

    monkeypatch.setattr(collect_mod, "delete_collect_box", lambda bid: False)
    assert client.delete(f"/api/collect/manage/{box['drop_code']}",
                         headers={"X-Collect-Token": box["manage_token"]}
                         ).status_code == 502


def test_collect_sub_delete_storage_failure_restores(client, monkeypatch):
    from fcb.routes import collect as collect_mod

    box = _make_collect(client)
    fd = {"file": (io.BytesIO(b"hello"), "a.txt")}
    sub = client.post(f"/api/collect/{box['drop_code']}/submit", data=fd,
                      content_type="multipart/form-data").get_json()
    monkeypatch.setattr(collect_mod, "storage_delete",
                        lambda backend, key: False)
    hdr = {"X-Collect-Token": box["manage_token"]}
    r = client.delete(
        f"/api/collect/manage/{box['drop_code']}/sub/{sub['submission_id']}",
        headers=hdr)
    assert r.status_code == 502
    mgr = client.get(f"/api/collect/manage/{box['drop_code']}", headers=hdr)
    assert len(mgr.get_json()["submissions"]) == 1
    assert mgr.get_json()["box"]["submitted_count"] == 1


def test_collect_zip_missing_entry_is_error(client):
    box = _make_collect(client)
    fd = {"file": (io.BytesIO(b"hello"), "a.txt")}
    assert client.post(f"/api/collect/{box['drop_code']}/submit", data=fd,
                       content_type="multipart/form-data").status_code == 200
    with db() as conn:
        key = conn.execute(
            "SELECT storage_key FROM collect_submissions").fetchone()[0]
    os.remove(os.path.join(paths.blob_dir, key))
    r = client.get(f"/api/collect/manage/{box['drop_code']}/zip",
                   headers={"X-Collect-Token": box["manage_token"]})
    assert r.status_code == 502
    assert r.get_json()["error"] == "missing_entry"


# ---------------------------------------------------------------------- M9
def test_collect_delete_counters_exactly_once(app, client):
    box = _make_collect(client, max_files=20)
    ids = []
    for i in range(3):
        r = client.post(f"/api/collect/{box['drop_code']}/submit",
                        data={"text": f"note-{i}"})
        ids.append(r.get_json()["submission_id"])
    hdr = {"X-Collect-Token": box["manage_token"]}
    url = f"/api/collect/manage/{box['drop_code']}/sub/{ids[0]}"
    statuses = _concurrent(
        app, 2, lambda c, i: c.delete(url, headers=hdr).status_code)
    assert sorted(statuses) == [200, 404]
    # Sequential second delete also 404, counters decremented once.
    assert client.delete(url, headers=hdr).status_code == 404
    mgr = client.get(f"/api/collect/manage/{box['drop_code']}", headers=hdr)
    assert mgr.get_json()["box"]["submitted_count"] == 2
    assert mgr.get_json()["box"]["total_size"] == len("note-1") + len("note-2")


# ---------------------------------------------------------------------- H6
def test_collect_submit_parent_deleted_mid_upload(client, monkeypatch):
    from fcb.cleanup import delete_collect_box
    from fcb.routes import collect as collect_mod

    box = _make_collect(client)
    real_save = collect_mod.storage_save
    saved = {}

    def save_then_delete(backend, code, tmp_path, **kw):
        key = real_save(backend, code, tmp_path, **kw)
        saved["key"] = key
        with db() as conn:
            bid = conn.execute(
                "SELECT id FROM collect_boxes WHERE drop_code = ?",
                (box["drop_code"],)).fetchone()[0]
        delete_collect_box(bid)
        return key

    monkeypatch.setattr(collect_mod, "storage_save", save_then_delete)
    fd = {"file": (io.BytesIO(b"data"), "a.txt")}
    r = client.post(f"/api/collect/{box['drop_code']}/submit", data=fd,
                    content_type="multipart/form-data")
    assert r.status_code in (404, 410)
    with db() as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM collect_submissions").fetchone()[0] == 0
    # Just-uploaded blob was removed, not orphaned.
    assert not os.path.exists(os.path.join(paths.blob_dir, saved["key"]))


def test_inbox_submit_parent_deleted_mid_upload(client, monkeypatch):
    from fcb.cleanup import delete_inbox
    from fcb.routes import inbox as inbox_mod

    inbox = _make_inbox(client)
    real_save = inbox_mod.storage_save
    saved = {}

    def save_then_delete(backend, code, tmp_path, **kw):
        key = real_save(backend, code, tmp_path, **kw)
        saved["key"] = key
        delete_inbox(inbox["code"])
        return key

    monkeypatch.setattr(inbox_mod, "storage_save", save_then_delete)
    r = _inbox_submit(client, inbox["code"])
    assert r.status_code in (404, 410)
    with db() as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM inbox_files").fetchone()[0] == 0
    assert not os.path.exists(os.path.join(paths.blob_dir, saved["key"]))


# ---------------------------------------------------------------------- M4
def test_inbox_direct_complete_claim_race(app, client, monkeypatch):
    from fcb.routes import inbox as inbox_mod

    inbox = _make_inbox(client)
    session_id = "0123456789abcdef"
    meta = {"type": "inbox", "inbox": inbox["code"], "size": 3,
            "key": "prefix/inbox-test.bin", "multipart": False,
            "s3_upload_id": "", "num_parts": 1, "crypto": dict(_CRYPTO),
            "ip_hash": "x", "created": 0}
    with open(os.path.join(paths.tmp_dir, f"dup-{session_id}.json"), "w") as fh:
        json.dump(meta, fh)
    deleted = []
    monkeypatch.setattr(inbox_mod, "s3_head", lambda cfg, key: (3, "etag"))
    monkeypatch.setattr(inbox_mod, "rotate_key_async",
                        lambda cfg, key, size, **kw: key)
    monkeypatch.setattr(inbox_mod, "storage_delete",
                        lambda backend, key: deleted.append(key) or True)

    url = f"/api/inbox/{inbox['code']}/submit/complete"
    statuses = _concurrent(
        app, 2,
        lambda c, i: c.post(url, json={"session_id": session_id}).status_code)
    # Loser sees 409 (claimed) or 404 (winner already finished/removed).
    assert statuses.count(200) == 1 and all(s in (404, 409) for s in statuses if s != 200)
    with db() as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM inbox_files").fetchone()[0] == 1
    assert deleted == []  # loser never deleted the winner's object
    # Abort after complete is a no-op, still no object deletion.
    r = client.post(f"/api/inbox/{inbox['code']}/submit/abort",
                    json={"session_id": session_id})
    assert r.status_code == 200 and deleted == []


# ---------------------------------------------------------------------- M8
def test_login_rate_limit_race(app, client):
    r = client.post("/api/admin/setup", json={"password": "StrongPassword!2026"})
    assert r.status_code == 200
    statuses = _concurrent(
        app, 30,
        lambda c, i: c.post("/api/admin/login",
                            json={"password": "wrong-password"}).status_code)
    assert statuses.count(403) == 10
    assert statuses.count(429) == 20


def test_p2p_rooms_per_ip_race(app):
    statuses = _concurrent(
        app, 30,
        lambda c, i: c.post(
            "/api/p2p/room",
            json={"files": [{"name": "a.bin", "size": 1}]}).status_code)
    assert statuses.count(200) == 20
    assert statuses.count(429) == 10


def test_collect_per_ip_daily_race(app, client):
    set_settings({"collect_submit_per_ip_day": "1"})
    box = _make_collect(client, max_files=20)
    statuses = _concurrent(
        app, 8,
        lambda c, i: c.post(f"/api/collect/{box['drop_code']}/submit",
                            data={"text": f"n{i}"}).status_code)
    assert statuses.count(200) == 1
    assert all(s == 429 for s in statuses if s != 200)
    mgr = client.get(f"/api/collect/manage/{box['drop_code']}",
                     headers={"X-Collect-Token": box["manage_token"]})
    assert mgr.get_json()["box"]["submitted_count"] == 1


def test_inbox_spool_per_ip_daily_race(app, client):
    set_settings({"inbox_submit_per_ip_day": "1"})
    inbox = _make_inbox(client)
    statuses = _concurrent(
        app, 8, lambda c, i: _inbox_submit(c, inbox["code"]).status_code)
    assert statuses.count(200) == 1
    assert all(s == 429 for s in statuses if s != 200)
    with db() as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM inbox_files").fetchone()[0] == 1


# ---------------------------------------------------------------------- M1
def test_pickup_namespace_isolation(client):
    box = _make_collect(client)
    code = box["drop_code"]
    # Hammer the collect code through the p2p namespace.
    for _ in range(25):
        client.post(f"/api/p2p/room/{code}/join")
    assert client.post(f"/api/p2p/room/{code}/join").status_code == 429
    # Collect lookup/submit and unified item lookup are unaffected.
    assert client.get(f"/api/collect/{code}").status_code == 200
    assert client.post(f"/api/collect/{code}/submit",
                       data={"text": "still works"}).status_code == 200
    assert client.get(f"/api/item/{code}").status_code == 200


# --------------------------------------------------------------------- M18
def test_collect_mime_spoof_blocked_and_download_type(client):
    box = _make_collect(client, allowed_exts=["image/*"], max_files=20)
    fd = {"file": (io.BytesIO(b"<html>evil</html>"), "evil.html", "image/png")}
    r = client.post(f"/api/collect/{box['drop_code']}/submit", data=fd,
                    content_type="multipart/form-data")
    assert r.status_code == 403
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    fd = {"file": (io.BytesIO(png), "pic.png", "application/octet-stream")}
    assert client.post(f"/api/collect/{box['drop_code']}/submit", data=fd,
                       content_type="multipart/form-data").status_code == 200

    txt_box = _make_collect(client, allowed_exts=[".txt"], max_files=20)
    fd = {"file": (io.BytesIO(b"hello"), "note.txt", "text/html")}
    sub = client.post(f"/api/collect/{txt_box['drop_code']}/submit", data=fd,
                      content_type="multipart/form-data")
    assert sub.status_code == 200
    dl = client.get(
        f"/api/collect/manage/{txt_box['drop_code']}/file/{sub.get_json()['submission_id']}",
        headers={"X-Collect-Token": txt_box["manage_token"]})
    assert dl.status_code == 200
    assert dl.content_type.startswith("text/plain")
    assert "text/html" not in dl.content_type


# ---------------------------------------------------------------------- L1
def test_json_type_confusion_400s(client, admin_client):
    box = _make_collect(client)
    inbox = _make_inbox(client)
    hdr = {"X-Collect-Token": box["manage_token"]}

    # Non-object JSON bodies.
    assert client.post("/api/collect/create", json=["x"]).status_code == 400
    assert client.post("/api/inbox/create", json=["x"]).status_code == 400
    assert client.post("/api/p2p/room", json=["x"]).status_code == 400
    assert client.post("/api/admin/login",
                       json={"password": ["x"]}).status_code == 400
    assert admin_client.post("/api/admin/settings",
                             json=["x"]).status_code == 400
    assert admin_client.post("/api/admin/settings",
                             json={"uploads_enabled": ["1"]}).status_code == 400
    assert admin_client.post("/api/admin/settings",
                             json={"max_files": {"n": 1}}).status_code == 400
    assert admin_client.post("/api/admin/webhook/test",
                             json={"webhook_url": ["x"]}).status_code == 400
    assert admin_client.post("/api/admin/webhook/test",
                             json={"webhook_allow_private": "maybe"}
                             ).status_code == 400
    assert admin_client.post("/api/admin/storage/test",
                             json={"backend": ["local"]}).status_code == 400
    assert admin_client.post("/api/admin/token",
                             json={"action": ["revoke"]}).status_code == 400

    # Collect toggle: list body must not toggle; bad is_closed type 400.
    assert client.post(f"/api/collect/manage/{box['drop_code']}/toggle",
                       json=["x"], headers=hdr).status_code == 400
    assert client.get(f"/api/collect/{box['drop_code']}"
                      ).get_json()["is_closed"] is False
    assert client.post(f"/api/collect/manage/{box['drop_code']}/toggle",
                       json={"is_closed": ["x"]}, headers=hdr).status_code == 400
    r = client.post(f"/api/collect/manage/{box['drop_code']}/toggle",
                    json={"is_closed": "true"}, headers=hdr)
    assert r.status_code == 200 and r.get_json()["is_closed"] is True
    r = client.post(f"/api/collect/manage/{box['drop_code']}/toggle",
                    json={"is_closed": "false"}, headers=hdr)
    assert r.status_code == 200 and r.get_json()["is_closed"] is False

    # Inbox / p2p field types.
    assert client.post(f"/api/inbox/{inbox['code']}/submit/init",
                       json=["x"]).status_code == 400
    assert client.post(f"/api/inbox/{inbox['code']}/submit/init",
                       json={"size": "big", **_CRYPTO}).status_code == 400
    assert client.post(f"/api/inbox/{inbox['code']}/submit/complete",
                       json={"session_id": 123}).status_code == 400
    room = _make_room(client)
    assert client.post(f"/api/p2p/room/{room['code']}/signal",
                       json={"type": ["offer"]},
                       headers={"X-P2P-Token": room["sender_token"]}
                       ).status_code == 400
    assert client.post(f"/api/p2p/room/{room['code']}/fallback",
                       json={"fallback_code": 123456},
                       headers={"X-P2P-Token": room["sender_token"]}
                       ).status_code == 400

    # MCP envelope types.
    assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1,
                                     "method": 123, "params": {}}
                       ).status_code == 400
    assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1,
                                     "method": "tools/call", "params": []}
                       ).status_code == 400
    assert client.post("/mcp", json={"jsonrpc": "2.0", "id": [1],
                                     "method": "ping", "params": {}}
                       ).status_code == 400


# --------------------------------------------------------------------- L16
def test_admin_password_with_spaces_round_trip(client):
    pw = "  SpaceyPassword!2026  "
    r = client.post("/api/admin/setup", json={"password": pw})
    assert r.status_code == 200, r.get_data(as_text=True)
    csrf = r.get_json()["csrf_token"]
    assert client.post("/api/admin/logout",
                       headers={"X-CSRF-Token": csrf}).status_code == 200
    # Trimmed variant is a different password now.
    assert client.post("/api/admin/login",
                       json={"password": pw.strip()}).status_code == 403
    r = client.post("/api/admin/login", json={"password": pw})
    assert r.status_code == 200
    # Change to another spaced password and log in with it verbatim.
    csrf = r.get_json()["csrf_token"]
    new_pw = " NewSpaced!2027 "
    r = client.post("/api/admin/password",
                    json={"current": pw, "new": new_pw},
                    headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200, r.get_data(as_text=True)
    csrf = r.get_json()["csrf_token"]
    assert client.post("/api/admin/logout",
                       headers={"X-CSRF-Token": csrf}).status_code == 200
    assert client.post("/api/admin/login",
                       json={"password": new_pw}).status_code == 200


# --------------------------------------------------------------------- L12
def test_admin_storage_test_uses_provided_config(admin_client, monkeypatch):
    from fcb.routes import admin as admin_mod

    seen = {}

    def fake_storage_test(backend):
        seen["backend"] = backend
        seen["bucket"] = get_setting("s3_bucket")
        seen["secret_set"] = bool(get_setting("s3_secret_key"))
        return True, "ok"

    monkeypatch.setattr(admin_mod, "storage_test", fake_storage_test)
    set_settings({"s3_bucket": "saved-bucket", "s3_secret_key": "saved-secret"})
    r = admin_client.post("/api/admin/storage/test", json={
        "backend": "s3",
        "config": {"s3_bucket": "provided-bucket", "s3_secret_key": ""},
    })
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()["tested"] == "provided"
    assert seen["bucket"] == "provided-bucket"  # unsaved value tested
    assert seen["secret_set"] is True  # blank secret fell back to saved
    # Saved settings untouched afterwards.
    assert get_setting("s3_bucket") == "saved-bucket"

    r = admin_client.post("/api/admin/storage/test", json={"backend": "local"})
    assert r.get_json()["tested"] == "saved"
    # Type confusion in provided config.
    assert admin_client.post("/api/admin/storage/test", json={
        "backend": "s3", "config": {"s3_bucket": ["x"]}}).status_code == 400
