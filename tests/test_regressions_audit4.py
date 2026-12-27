# -*- coding: utf-8 -*-
"""Audit4 (v2.2.1 tuning report): threads/cache/health, scoped tokens,
code length, TURN force-relay, JSON logging, chmod tolerance."""
import io
import json
import logging
import re
from pathlib import Path

from fcb.db import db, new_code, pickup_code_length, set_settings

ROOT = Path(__file__).resolve().parent.parent


def _bearer(tok):
    return {"Authorization": f"Bearer {tok}"}


def _mcp(client, headers=None):
    return client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        headers=headers or {},
    )


def test_gunicorn_threads_and_no_max_requests():
    for rel in ("README.md", "docs/INSTALL.md", "app.py", "Dockerfile"):
        text = (ROOT / rel).read_text()
        for threads in re.findall(r"--threads[ =](\d+)", text):
            assert int(threads) >= 30, (rel, threads)  # >=2.5x SSE cap 12
    dockerfile = (ROOT / "Dockerfile").read_text()
    cmd_line = [l for l in dockerfile.splitlines() if l.startswith("CMD")][0]
    assert "--max-requests" not in cmd_line
    assert "GUNICORN_CMD_ARGS" in dockerfile


def test_cache_headers_and_health_split(client):
    sw = client.get("/sw.js")
    assert "no-store" in sw.headers["Cache-Control"]
    static = client.get("/static/qr.js?v=99")
    assert static.headers["Cache-Control"] == "public, max-age=0, must-revalidate"
    assert client.get("/healthz").get_json()["ok"] is True
    assert client.get("/api/health").get_json()["ok"] is True
    assert client.get("/api/config").get_json()["pickup_code_length"] == 6


def test_scoped_tokens(admin_client, app):
    r = admin_client.post("/api/admin/tokens", json={
        "name": "agent", "scopes": ["mcp"], "expires_in_days": 30})
    assert r.status_code == 200, r.get_data(as_text=True)
    mcp_tok = r.get_json()["token"]
    tid = r.get_json()["id"]
    anon = app.test_client()
    # mcp scope: MCP ok, admin API denied, cannot mint tokens
    assert _mcp(anon, _bearer(mcp_tok)).status_code == 200
    assert anon.get("/api/admin/stats", headers=_bearer(mcp_tok)).status_code == 401
    assert anon.post("/api/admin/tokens", json={"name": "x", "scopes": ["admin"]},
                     headers=_bearer(mcp_tok)).status_code in (401, 403)
    me = anon.get("/api/admin/me", headers=_bearer(mcp_tok)).get_json()
    assert me["logged_in"] is False  # not admin
    # list never leaks hash/secret
    lst = admin_client.get("/api/admin/tokens").get_json()["tokens"]
    assert lst and lst[0]["id"] == tid and "token" not in lst[0] and "token_hash" not in lst[0]
    # bad scope/expiry rejected
    assert admin_client.post("/api/admin/tokens", json={
        "name": "x", "scopes": ["root"]}).status_code == 400
    assert admin_client.post("/api/admin/tokens", json={
        "name": "x", "scopes": ["mcp"], "expires_in_days": 9999}).status_code == 400
    # revoke takes effect immediately
    assert admin_client.delete(f"/api/admin/tokens/{tid}").status_code == 200
    assert _mcp(anon, _bearer(mcp_tok)).status_code == 401


def test_scoped_token_expiry_and_cli_scope(admin_client, app):
    r = admin_client.post("/api/admin/tokens", json={"name": "cli", "scopes": ["cli"]})
    cli_tok = r.get_json()["token"]
    anon = app.test_client()
    # cli scope does not satisfy MCP token requirement
    assert _mcp(anon, _bearer(cli_tok)).status_code == 401
    # expire it in DB -> rejected everywhere
    with app.app_context():
        with db() as conn:
            conn.execute("UPDATE api_tokens SET expires_at = 1")
    with app.app_context():
        set_settings({"cli_enabled": "1", "uploads_enabled": "0"})
    # expired cli token no longer bypasses uploads toggle
    up = anon.post("/upload/a.txt?format=code", data=b"hi", headers=_bearer(cli_tok))
    assert up.status_code == 403


def test_legacy_token_still_admin(admin_client, app):
    r = admin_client.post("/api/admin/token", json={"action": "rotate"})
    legacy = r.get_json()["token"]
    anon = app.test_client()
    assert anon.get("/api/admin/stats", headers=_bearer(legacy)).status_code == 200
    assert _mcp(anon, _bearer(legacy)).status_code == 200
    me = anon.get("/api/admin/me", headers=_bearer(legacy)).get_json()
    assert me["auth_kind"] == "token" and me["scopes"] == ["admin"]


def test_password_change_and_rescue_revoke_scoped(admin_client, app, tmp_path):
    r = admin_client.post("/api/admin/tokens", json={"name": "a", "scopes": ["mcp"]})
    tok = r.get_json()["token"]
    anon = app.test_client()
    assert _mcp(anon, _bearer(tok)).status_code == 200
    ch = admin_client.post("/api/admin/password", json={
        "current": "StrongPassword!2026", "new": "NewStrongPassword!2026"})
    assert ch.status_code == 200, ch.get_data(as_text=True)
    assert _mcp(anon, _bearer(tok)).status_code == 401


def test_code_length_setting(admin_client, app, client):
    assert admin_client.post("/api/admin/settings", json={
        "pickup_code_length": 5}).status_code == 400
    assert admin_client.post("/api/admin/settings", json={
        "pickup_code_length": 8}).status_code == 200
    with app.app_context():
        assert pickup_code_length() == 8
        assert len(new_code()) == 8
    assert client.get("/api/config").get_json()["pickup_code_length"] == 8
    # custom code below policy rejected, at policy accepted (single-shot)
    def upload(code):
        return client.post("/api/upload", data={
            "blob": (io.BytesIO(b"x" * 10), "c.bin"), "kind": "text",
            "expires_in": "3600", "kdf": "2", "code": code,
        }, content_type="multipart/form-data")
    assert upload("ABCDEF").status_code == 400
    ok = upload("ABCDEFGH")
    assert ok.status_code == 200, ok.get_data(as_text=True)
    # old 6-char codes still resolve via lookup
    with app.app_context():
        set_settings({"pickup_code_length": "6"})
    assert upload("JKMPNQ").status_code == 200
    with app.app_context():
        set_settings({"pickup_code_length": "8"})
    assert client.get("/api/item/JKMPNQ").status_code == 200


def test_force_relay_requires_turn(admin_client, client):
    r = admin_client.post("/api/admin/settings", json={"p2p_force_relay": "1"})
    assert r.status_code == 400 and r.get_json()["error"] == "force_relay_requires_turn"
    r = admin_client.post("/api/admin/settings", json={
        "p2p_force_relay": "1",
        "p2p_ice_servers": "stun:stun.example.com:19302,turn:turn.example.com:3478?transport=udp",
    })
    assert r.status_code == 200, r.get_data(as_text=True)
    room = client.post("/api/p2p/room", json={
        "files": [{"name": "a.txt", "size": 3, "type": "text/plain"}]})
    assert room.status_code == 200, room.get_data(as_text=True)
    assert room.get_json()["ice_transport_policy"] == "relay"
    code = room.get_json()["code"]
    join = client.post(f"/api/p2p/room/{code}/join", json={})
    assert join.status_code == 200
    assert join.get_json()["ice_transport_policy"] == "relay"


def test_json_logging_and_redaction(monkeypatch, capsys):
    monkeypatch.setenv("FCB_LOG_FORMAT", "json")
    monkeypatch.setenv("FCB_LOG_LEVEL", "INFO")
    from fcb.logging_setup import configure_logging

    logger = configure_logging()
    logger.warning("leak Bearer abcdefghij and fcb_secretsecret dl_token=xyz123")
    out = capsys.readouterr().err.strip().splitlines()[-1]
    rec = json.loads(out)
    assert rec["level"] == "WARNING" and "redacted" in rec["msg"]
    assert "abcdefghij" not in out and "secretsecret" not in out and "xyz123" not in out
    monkeypatch.delenv("FCB_LOG_FORMAT")
    monkeypatch.delenv("FCB_LOG_LEVEL")
    configure_logging()


def test_chmod_failure_warns_not_raises(monkeypatch, caplog):
    import fcb.db as db_mod

    def boom(path, mode):
        raise PermissionError("nas says no")

    monkeypatch.setattr(db_mod.os, "chmod", boom)
    with caplog.at_level(logging.WARNING, logger="filecodebox"):
        db_mod._chmod_private("/nonexistent/x", 0o600)  # must not raise
    assert any("could not chmod" in r.message for r in caplog.records)
