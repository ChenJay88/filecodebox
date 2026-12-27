# -*- coding: utf-8 -*-
"""MCP 2.0 Streamable HTTP tests: all 7 tools, E2EE refusal, HITL long-poll, single-use tickets, CSRF & Bearer auth."""
import base64
import io
import json
import threading
import time
import zipfile

import pytest

from fcb.db import set_settings


@pytest.fixture(autouse=True)
def _mcp_token_opt_out(app):
    # MCP requires a Bearer <redacted> by default; these flow tests opt out
    # explicitly (the bearer test re-enables it).
    with app.app_context():
        set_settings({"mcp_require_token": "0"})


def _mcp(client, method, params=None, headers=None):
    return client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
        headers=headers or {},
    )


def test_mcp_initialize_and_tools_list(client):
    r = _mcp(client, "initialize")
    assert r.status_code == 200
    assert r.get_json()["result"]["protocolVersion"] == "2025-03-26"

    tl = _mcp(client, "tools/list").get_json()
    names = {t["name"] for t in tl["result"]["tools"]}
    assert {
        "share_text",
        "share_file",
        "share_parcel",
        "pickup_code",
        "create_drop_slot",
        "check_drop_slot",
        "create_upload_ticket",
    }.issubset(names)


def test_mcp_share_text_file_parcel_and_e2ee_refusal(client):
    # share_text + pickup_code
    t_res = _mcp(client, "tools/call", {"name": "share_text", "arguments": {"text": "hello agent"}})
    assert t_res.status_code == 200
    code = t_res.get_json()["result"]["structuredContent"]["code"]

    picked = _mcp(client, "tools/call", {"name": "pickup_code", "arguments": {"code": code}})
    sc = picked.get_json()["result"]["structuredContent"]
    assert sc["type"] == "text" and sc["content"] == "hello agent"

    # share_file + pickup_code with base64
    raw_b64 = base64.b64encode(b"print('ok')\n").decode("ascii")
    f_res = _mcp(
        client,
        "tools/call",
        {
            "name": "share_file",
            "arguments": {"filename": "demo.py", "content_base64": raw_b64},
        },
    )
    f_code = f_res.get_json()["result"]["structuredContent"]["code"]
    f_pick = _mcp(
        client,
        "tools/call",
        {"name": "pickup_code", "arguments": {"code": f_code, "include_binary_base64": True}},
    ).get_json()["result"]["structuredContent"]
    assert f_pick["type"] == "file"
    assert "print('ok')" in f_pick["text_preview"]
    assert f_pick["content_base64"] == raw_b64

    # share_parcel + pickup_code + /raw ZIP
    p_res = _mcp(
        client,
        "tools/call",
        {
            "name": "share_parcel",
            "arguments": {
                "title": "Report Bundle",
                "note": "See attached",
                "items": [
                    {"filename": "a.md", "text": "# Title"},
                    {"filename": "b.csv", "text": "x,y\n1,2"},
                ],
            },
        },
    )
    p_code = p_res.get_json()["result"]["structuredContent"]["code"]
    p_pick = _mcp(client, "tools/call", {"name": "pickup_code", "arguments": {"code": p_code}}).get_json()["result"]["structuredContent"]
    assert p_pick["type"] == "parcel" and p_pick["file_count"] == 2 and p_pick["note"] == "See attached"

    set_settings({"cli_enabled": "1"})  # /raw is the CLI surface, default off
    zr = client.get(f"/raw/{p_code}")
    assert zr.status_code == 200
    with zipfile.ZipFile(io.BytesIO(zr.data)) as zf:
        assert zf.read("a.md") == b"# Title"
        assert zf.read("b.csv") == b"x,y\n1,2"

    # E2EE item refused cleanly without leaking ciphertext OR consuming burn slot
    enc = client.post(
        "/api/upload",
        data={
            "blob": (io.BytesIO(b"SECRET_CIPHERTEXT_ONLY"), "e.bin"),
            "kind": "text",
            "expires_in": "3600",
            "burn": "1",
            "kdf": "2",
        },
        content_type="multipart/form-data",
    )
    e_code = enc.get_json()["code"]
    e_pick = _mcp(client, "tools/call", {"name": "pickup_code", "arguments": {"code": e_code}}).get_json()["result"]["structuredContent"]
    assert e_pick["is_encrypted"] is True
    assert "SECRET_CIPHERTEXT_ONLY" not in json.dumps(e_pick)
    assert client.get(f"/api/item/{e_code}").get_json()["downloads"] == 0

    # mcp_allow_pickup=0 blocks pickup_code
    set_settings({"mcp_allow_pickup": "0"})
    assert _mcp(client, "tools/call", {"name": "pickup_code", "arguments": {"code": code}}).status_code == 403


def test_mcp_hitl_drop_slot_long_poll(app):
    c1 = app.test_client()
    slot = _mcp(
        c1,
        "tools/call",
        {"name": "create_drop_slot", "arguments": {"title": "Upload log", "max_files": 2, "expire_minutes": 10}},
    ).get_json()["result"]["structuredContent"]
    drop_code = slot["drop_code"]
    manage_token = slot["manage_token"]

    def delayed_submit():
        time.sleep(0.25)
        c2 = app.test_client()
        r = c2.post(f"/api/collect/{drop_code}/submit", data={"text": "Traceback: boom", "sender_note": "Human"})
        assert r.status_code == 200

    t = threading.Thread(target=delayed_submit)
    t.start()
    chk = _mcp(
        c1,
        "tools/call",
        {"name": "check_drop_slot", "arguments": {"manage_token": manage_token, "wait_seconds": 4}},
    )
    t.join()
    assert chk.status_code == 200
    sc = chk.get_json()["result"]["structuredContent"]
    assert sc["submitted_count"] == 1
    assert sc["submissions"][0]["text"] == "Traceback: boom"


def test_mcp_upload_ticket_origin_csrf_and_bearer_auth(admin_client, app):
    # Cross-site browser Origin rejected
    c = app.test_client()
    assert _mcp(c, "initialize", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert _mcp(c, "initialize", headers={"Origin": "https://evil.example"}).status_code == 403

    # Require Bearer token + pause public uploads
    tok_res = admin_client.post("/api/admin/token", json={"action": "rotate"})
    bearer = tok_res.get_json()["token"]
    admin_client.post("/api/admin/settings", json={"mcp_require_token": "1", "uploads_enabled": "0"})

    # Unauthenticated MCP blocked
    assert _mcp(c, "tools/list").status_code == 401

    # Authenticated MCP creates single-use upload ticket
    hdrs = {"Authorization": f"Bearer {bearer}"}
    tk = _mcp(
        c,
        "tools/call",
        {"name": "create_upload_ticket", "arguments": {"filename": "big.log"}},
        headers=hdrs,
    ).get_json()["result"]["structuredContent"]
    ticket = tk["ticket"]

    # PUT /mcp/upload/<ticket> succeeds WITHOUT Bearer header
    up = c.put(f"/mcp/upload/{ticket}", data=b"streamed-via-ticket")
    assert up.status_code == 200
    code = up.get_json()["code"]
    set_settings({"cli_enabled": "1"})
    assert c.get(f"/raw/{code}").data == b"streamed-via-ticket"

    # Replay fails with 404
    assert c.put(f"/mcp/upload/{ticket}", data=b"replay").status_code == 404


def test_mcp_notifications_return_202_and_ticket_disk_guard(client, monkeypatch):
    from fcb.routes import mcp as mcp_mod
    from flask import jsonify

    # MCP 2.0 Streamable HTTP spec: notification without id -> 202 Accepted, empty body
    n = client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert n.status_code == 202 and n.data == b""

    # ping with id -> 200 JSON-RPC result
    p = _mcp(client, "ping")
    assert p.status_code == 200 and p.get_json()["result"] == {}

    # Upload ticket respects plain-upload limits/disk guard
    tk = _mcp(
        client,
        "tools/call",
        {"name": "create_upload_ticket", "arguments": {"filename": "huge.bin"}},
    ).get_json()["result"]["structuredContent"]["ticket"]
    monkeypatch.setattr(mcp_mod, "plain_upload_limits_error", lambda *a, **k: (jsonify({"error": "disk_full"}), 429))
    r = client.put(f"/mcp/upload/{tk}", data=b"0123456789")
    assert r.status_code == 429 and r.get_json()["error"] == "disk_full"
