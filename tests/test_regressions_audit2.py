# -*- coding: utf-8 -*-
"""Regression tests for the second audit report (11 items), gaps fixed
on top of the 2026-12-28 audit branch:

- item 5: S3 inbox direct key must not get a leading slash when
  s3_prefix is empty (presigned URL double slash / SigV4 failures).
- item 8: MCP share_text/share_file must return a structured JSON-RPC
  storage_error instead of an unhandled 500.
- item 9: crypto.subtle insecure-context guard + i18n in all locales.
- item 2: P2P SSE global per-process cap, single-stream duration cap
  with `event: reconnect`, resume via after=.
- item 6: auto-generated code conflict on direct/direct3 complete
  never deletes the uploaded objects (reservation at init + keep
  session on conflict).
"""
import base64
import json
import os
import re
import time

import pytest

from fcb.config import paths
from fcb.db import db, set_settings

_CRYPTO = {"wrapped_key": "d3JhcA", "eph_pub": "ZXBo", "wrap_iv": "aXY",
           "meta_ct": "bWV0YQ", "meta_iv": "bWl2"}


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


def _s3_settings(app, prefix=""):
    with app.app_context():
        set_settings({"default_backend": "s3", "s3_bucket": "bkt",
                      "s3_access_key": "ak", "s3_secret_key": "sk",
                      "s3_endpoint": "https://s3.example.com",
                      "s3_prefix": prefix, "s3_path_style": "1"})


def _make_inbox(client):
    r = client.post("/api/inbox/create", json={
        "name": "Inbox", "note": "", "expires_in": 604800,
        "max_file_bytes": 104857600, "pubkey": "B" + "A" * 86,
    })
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()


def _direct_meta(session_id):
    with open(os.path.join(paths.tmp_dir, "dup-" + session_id + ".json")) as fh:
        return json.load(fh)


# ------------------------------------------------------------------ item 5
def test_prefixed_key_empty_prefix_no_leading_slash():
    from fcb.storage import prefixed_key
    assert prefixed_key("", "inbox-ABC234-x.bin") == "inbox-ABC234-x.bin"
    assert prefixed_key("pre", "inbox-ABC234-x.bin") == "pre/inbox-ABC234-x.bin"


@pytest.mark.parametrize("prefix,expect_prefix", [("", ""), ("myprefix", "myprefix/")])
def test_inbox_direct_key_prefix_join(app, client, prefix, expect_prefix):
    _s3_settings(app, prefix=prefix)
    inbox = _make_inbox(client)
    r = client.post(f"/api/inbox/{inbox['code']}/submit/init",
                    json={"size": 128, **_CRYPTO})
    assert r.status_code == 200, r.get_data(as_text=True)
    body = r.get_json()
    assert body["direct"] is True
    meta = _direct_meta(body["session_id"])
    key = meta["key"]
    assert not key.startswith("/"), key
    assert key.startswith(expect_prefix + f"inbox-{inbox['code']}-"), key
    assert key.endswith(".bin")
    # Presigned URL: path-style bucket/key with no double slash.
    assert "//inbox-" not in body["url"], body["url"]
    assert f"/bkt/{expect_prefix}inbox-{inbox['code']}-" in body["url"], body["url"]


# ------------------------------------------------------------------ item 8
@pytest.mark.parametrize("tool,args", [
    ("share_text", {"text": "hello"}),
    ("share_file", {"filename": "a.bin",
                    "content_base64": base64.b64encode(b"data").decode()}),
])
def test_mcp_share_storage_error_is_structured(app, client, monkeypatch, tool, args):
    from fcb.routes import mcp as mcp_mod
    from fcb.storage import StorageError

    def boom(*a, **kw):
        raise StorageError("backend down")

    monkeypatch.setattr(mcp_mod, "_store_and_insert", boom)
    r = _mcp(client, tool, args)
    assert r.status_code == 502, r.get_data(as_text=True)
    err = r.get_json()["error"]
    assert err["code"] == -32000 and err["message"] == "storage_error"


@pytest.mark.parametrize("tool,args", [
    ("share_text", {"text": "hello"}),
    ("share_file", {"filename": "a.bin",
                    "content_base64": base64.b64encode(b"data").decode()}),
])
def test_mcp_share_code_taken_is_structured(app, client, monkeypatch, tool, args):
    from fcb.routes import mcp as mcp_mod
    from fcb.routes.public import CodeTakenError

    def boom(*a, **kw):
        raise CodeTakenError("code_taken")

    monkeypatch.setattr(mcp_mod, "_store_and_insert", boom)
    r = _mcp(client, tool, args)
    assert r.status_code == 409, r.get_data(as_text=True)
    err = r.get_json()["error"]
    assert err["code"] == -32000 and err["message"] == "code_taken"


# ------------------------------------------------------------------ item 9
def test_insecure_context_guard_and_i18n():
    root = os.path.join(os.path.dirname(__file__), "..", "static")
    app_js = open(os.path.join(root, "app.js")).read()
    inbox_js = open(os.path.join(root, "inbox.js")).read()
    assert "function requireSubtle()" in app_js
    assert "window.isSecureContext" in app_js and "crypto.subtle" in app_js
    # Central entry points are guarded.
    for fn in ("deriveKeyFromCode", "deriveKeyArgon2", "encryptWithKey",
               "decryptWithKey", "decryptBytes", "v3PeekFile"):
        body = app_js.split(f"async function {fn}", 1)[1][:200]
        assert "requireSubtle();" in body, fn
    assert "function ibRequireSubtle()" in inbox_js
    for fn in ("ibEncryptBundle", "ibUnwrapFileKey"):
        body = inbox_js.split(f"async function {fn}", 1)[1][:200]
        assert "ibRequireSubtle();" in body, fn
    for lang in ("en", "zh-CN", "zh-TW", "ja", "ko"):
        with open(os.path.join(root, "i18n", lang + ".json")) as fh:
            d = json.load(fh)
        msg = d["err_insecure_context"]
        assert "HTTPS" in msg and "localhost" in msg, lang


# ------------------------------------------------------------------ item 2
def _make_room(client):
    r = client.post("/api/p2p/room",
                    json={"files": [{"name": "a.bin", "size": 10}]})
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()


def _ticket(client, code, token):
    r = client.post(f"/api/p2p/room/{code}/events-ticket",
                    headers={"X-P2P-Token": token})
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()["ticket"]


def test_sse_global_cap_enforced(app, client, monkeypatch):
    from fcb.routes import p2p as p2p_mod
    room = _make_room(client)
    monkeypatch.setattr(p2p_mod, "MAX_SSE_GLOBAL", 1)
    assert p2p_mod._sse_acquire("OTHER1", "ip-other") is True
    try:
        # Global pool full: even a legitimate room stream is refused
        # instead of pinning another gunicorn thread.
        t = _ticket(client, room["code"], room["sender_token"])
        r = client.get(f"/api/p2p/room/{room['code']}/events?once=1&ticket={t}")
        assert r.status_code == 429
        assert r.get_json()["error"] == "too_many_streams"
    finally:
        p2p_mod._sse_release("OTHER1", "ip-other")
    # After release, streams work again.
    t = _ticket(client, room["code"], room["sender_token"])
    r = client.get(f"/api/p2p/room/{room['code']}/events?once=1&ticket={t}")
    assert r.status_code == 200
    r.get_data()  # consume: slot is held until the stream ends
    r.close()
    assert p2p_mod._sse_total == 0


def test_sse_stream_ends_with_reconnect_at_max_duration(app, client, monkeypatch):
    from fcb.routes import p2p as p2p_mod
    # Default must stay below gunicorn --timeout 300 (Dockerfile).
    assert 0 < p2p_mod.SSE_MAX_STREAM_SECONDS < 300
    room = _make_room(client)
    monkeypatch.setattr(p2p_mod, "SSE_MAX_STREAM_SECONDS", 0)
    t = _ticket(client, room["code"], room["sender_token"])
    # No once=1: with a zero duration cap the stream must terminate by
    # itself with a reconnect frame (consuming the body would hang
    # forever if it did not).
    r = client.get(f"/api/p2p/room/{room['code']}/events?ticket={t}")
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "event: ready" in body
    assert "event: reconnect" in body
    assert p2p_mod._sse_total == 0  # slot released on stream end


def test_sse_resume_after_returns_only_newer_signals(client):
    room = _make_room(client)
    code, s_tok = room["code"], room["sender_token"]
    j = client.post(f"/api/p2p/room/{code}/join")
    assert j.status_code == 200
    r_tok = j.get_json()["receiver_token"]
    t = _ticket(client, code, s_tok)
    body = client.get(
        f"/api/p2p/room/{code}/events?once=1&ticket={t}").get_data(as_text=True)
    assert "peer_joined" in body
    last_id = max(int(x) for x in re.findall(r"^id: (\d+)$", body, re.M))
    # Receiver sends a new signal to the sender.
    assert client.post(f"/api/p2p/room/{code}/signal",
                       json={"type": "answer", "data": {"sdp": "v=0"}},
                       headers={"X-P2P-Token": r_tok}).status_code == 200
    t2 = _ticket(client, code, s_tok)
    body2 = client.get(
        f"/api/p2p/room/{code}/events?once=1&after={last_id}&ticket={t2}"
    ).get_data(as_text=True)
    assert "answer" in body2
    assert "peer_joined" not in body2


# ------------------------------------------------------------------ item 6
def _insert_item(app, code):
    now = int(time.time())
    with app.app_context():
        with db() as conn:
            conn.execute(
                "INSERT INTO items (code, kind, size, created, expires, storage_key)"
                " VALUES (?,?,?,?,?,?)",
                (code, "file", 64, now, now + 3600, "winner-key"),
            )


def test_direct_auto_code_conflict_never_deletes_object(app, client, monkeypatch):
    from fcb.routes import public as public_mod
    _s3_settings(app)
    deleted = []
    monkeypatch.setattr(public_mod, "s3_head", lambda cfg, key: (64, "etag"))
    monkeypatch.setattr(public_mod, "rotate_key_async",
                        lambda cfg, key, size, **kw: key)
    monkeypatch.setattr(public_mod, "storage_delete",
                        lambda backend, key: deleted.append((backend, key)) or True)

    init = client.post("/api/upload/direct/init", json={
        "kind": "file", "expires_in": 3600, "total_size": 64, "kdf": 2})
    assert init.status_code == 200 and init.get_json()["direct"] is True
    session_id = init.get_json()["session_id"]
    meta = _direct_meta(session_id)
    assert meta["code_requested"] is False
    # The auto-generated code is reserved at init: a snipe is refused.
    with app.app_context():
        from fcb.db import code_in_use
        with db() as conn:
            assert code_in_use(conn, meta["code"]) is True
    # Worst case: reservation expired and the code was sniped before
    # complete (renew check bypassed to force the IntegrityError path).
    _insert_item(app, meta["code"])
    monkeypatch.setattr(public_mod, "_renew_reservation", lambda m, o: None)
    r = client.post("/api/upload/direct/complete", json={"session_id": session_id})
    assert r.status_code == 409 and r.get_json()["error"] == "code_taken"
    assert deleted == []  # uploaded object NOT deleted
    # Session kept for a possible retry.
    assert os.path.exists(os.path.join(paths.tmp_dir, "dup-" + session_id + ".json"))


def test_direct3_auto_code_conflict_never_deletes_objects(app, client, monkeypatch):
    from fcb.routes import public as public_mod
    _s3_settings(app)
    deleted = []
    monkeypatch.setattr(public_mod, "s3_head", lambda cfg, key: (64, "etag"))
    monkeypatch.setattr(public_mod, "rotate_key_async",
                        lambda cfg, key, size, **kw: key)
    monkeypatch.setattr(public_mod, "storage_delete",
                        lambda backend, key: deleted.append((backend, key)) or True)

    init = client.post("/api/upload/direct3/init", json={
        "expires_in": 3600, "sizes": [64, 64], "kdf": 2, "crypto_ver": 4})
    assert init.status_code == 200, init.get_data(as_text=True)
    assert init.get_json()["direct"] is True
    session_id = init.get_json()["session_id"]
    meta = _direct_meta(session_id)
    assert meta["code_requested"] is False
    with app.app_context():
        from fcb.db import code_in_use
        with db() as conn:
            assert code_in_use(conn, meta["code"]) is True
    _insert_item(app, meta["code"])
    monkeypatch.setattr(public_mod, "_renew_reservation", lambda m, o: None)
    r = client.post("/api/upload/direct3/complete",
                    json={"session_id": session_id, "etags": [[], []]})
    assert r.status_code == 409 and r.get_json()["error"] == "code_taken"
    assert deleted == []
    assert os.path.exists(os.path.join(paths.tmp_dir, "dup-" + session_id + ".json"))
