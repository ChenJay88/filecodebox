# -*- coding: utf-8 -*-
"""CLI / curl upload & raw pickup tests + Webhook formatting, HMAC, SSRF, and no-redirect tests."""
import http.server
import io
import json
import threading

from fcb.webhooks import (
    detect_webhook_format,
    format_webhook_payload,
    send_webhook_once,
    sign_payload,
)


def test_cli_put_upload_formats_and_raw_pickup(client):
    from fcb.db import set_settings
    set_settings({"cli_enabled": "1"})  # default off; opt in for this test
    r = client.put(
        "/upload/hello.txt?format=code",
        data=b"hello from curl!\n",
        headers={"X-FCB-Expire-Style": "hour", "X-FCB-Expire-Value": "2"},
    )
    assert r.status_code == 200
    code = r.get_data(as_text=True).strip()
    assert len(code) == 6

    # Raw pickup returns exact bytes
    raw = client.get(f"/raw/{code}")
    assert raw.status_code == 200 and raw.data == b"hello from curl!\n"

    # JSON format + burn after read + HEAD must NOT burn!
    rj = client.put(
        "/upload/once.bin?format=json",
        data=b"one-time-payload",
        headers={"X-FCB-Burn": "1"},
    )
    assert rj.status_code == 200
    c2 = rj.get_json()["code"]
    hd = client.head(f"/raw/{c2}")
    assert hd.status_code == 200 and int(hd.headers["Content-Length"]) == len(b"one-time-payload")
    assert client.get(f"/api/item/{c2}").get_json()["downloads"] == 0
    assert client.get(f"/raw/{c2}").data == b"one-time-payload"
    assert client.get(f"/raw/{c2}").status_code == 404

    # cli_enabled=0 disables both /upload and /raw
    from fcb.db import set_settings
    set_settings({"cli_enabled": "0"})
    assert client.put("/upload/blocked.txt", data=b"x").status_code == 403
    assert client.get(f"/raw/{code}").status_code == 403
    set_settings({"cli_enabled": "1"})


def test_webhook_rejects_embedded_credentials_and_pins_dns(monkeypatch):
    import socket
    from fcb.security import resolve_and_validate_outbound_url

    try:
        resolve_and_validate_outbound_url("https://user:pass@example.com/hook", allow_private=False, strict_dns=True)
        assert False, "should reject embedded URL credentials"
    except ValueError as exc:
        assert "credentials" in str(exc)

    # Mock DNS resolution to a public IP -> returns pinned IP; private IP -> blocked
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    url, pinned = resolve_and_validate_outbound_url("https://hooks.example.com/evt", allow_private=False, strict_dns=True)
    assert url == "https://hooks.example.com/evt" and pinned == "93.184.216.34"

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))],
    )
    try:
        resolve_and_validate_outbound_url("http://rebind.example.com/evt", allow_private=False, strict_dns=True)
        assert False, "should reject private DNS answer"
    except ValueError as exc:
        assert "private_ip_denied" in str(exc)


def test_raw_pickup_refuses_e2ee_without_consuming_downloads(client):
    from fcb.db import set_settings
    set_settings({"cli_enabled": "1"})
    up = client.post(
        "/api/upload",
        data={
            "blob": (io.BytesIO(b"CIPHERTEXT"), "c.bin"),
            "kind": "text",
            "expires_in": "3600",
            "burn": "1",
            "kdf": "2",
        },
        content_type="multipart/form-data",
    )
    code = up.get_json()["code"]

    # /raw/<code> must refuse with 400 and NOT burn/consume the E2EE item
    bad = client.get(f"/raw/{code}")
    assert bad.status_code == 400 and bad.get_json()["error"] == "encrypted_item"

    # Item is still intact for browser pickup!
    info = client.get(f"/api/item/{code}").get_json()
    assert info["downloads"] == 0 and info["burn"] is True


def test_webhook_formats_hmac_delivery_and_redirect_blocking():
    assert detect_webhook_format("https://open.feishu.cn/open-apis/bot/v2/hook/x") == "feishu"
    assert detect_webhook_format("https://oapi.dingtalk.com/robot/send?access_token=x") == "dingtalk"
    assert detect_webhook_format("https://api.day.app/key") == "bark"
    assert detect_webhook_format("https://example.com/hook") == "json"

    p_fs = format_webhook_payload("share.created", {"code": "ABC234", "kind": "file", "size": 42}, "feishu")
    assert p_fs["msg_type"] == "text" and "ABC234" not in p_fs["content"]["text"]  # code never pushed
    p_dt = format_webhook_payload("share.picked", {"code": "ABC234", "downloads": 1}, "dingtalk")
    assert p_dt["msgtype"] == "text"
    p_bk = format_webhook_payload("collect.submitted", {"code": "BOX234", "title": "Lab"}, "bark")
    assert p_bk["group"] == "FileCodeBox"

    # SSRF block on loopback when allow_private=False
    ok_priv, _, msg_priv = send_webhook_once(
        "http://127.0.0.1:9999/hook", "webhook.test", {"code": "TEST"}, allow_private=False
    )
    assert ok_priv is False and "private" in msg_priv

    # Spin up local test HTTP server to verify HMAC signature and 302 redirect blocking
    received = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            received.append((self.path, dict(self.headers), body))
            if self.path == "/redir":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1/")
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        ok, st, _ = send_webhook_once(
            f"http://127.0.0.1:{port}/ok",
            "share.created",
            {"code": "ABC234", "kind": "file", "size": 100},
            secret="my-hmac-key",
            allow_private=True,
        )
        assert ok is True and st == 200
        path, hdrs, body = received[-1]
        assert path == "/ok"
        ts = hdrs.get("X-FCB-Timestamp")
        assert ts and hdrs.get("X-FCB-Signature") == sign_payload("my-hmac-key", body, timestamp=int(ts))
        payload = json.loads(body.decode())
        assert payload["event"] == "share.created"
        assert "ABC234" not in body.decode()  # pickup code never pushed

        ok_r, st_r, msg_r = send_webhook_once(
            f"http://127.0.0.1:{port}/redir",
            "share.created",
            {"code": "ABC234"},
            allow_private=True,
        )
        assert ok_r is False and st_r == 302 and msg_r == "redirect_blocked"
    finally:
        srv.shutdown()
        srv.server_close()
