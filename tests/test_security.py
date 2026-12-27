# -*- coding: utf-8 -*-
"""Security tests: setup wizard, trusted proxies, SSRF, Cookie Secure, secret masking, i18n rules."""
import json
import os
import re

from fcb import create_app
from fcb.db import set_settings


def test_first_run_setup_wizard_and_rescue_file(tmp_path):
    app = create_app(data_dir=str(tmp_path), start_cleanup=False)
    c = app.test_client()

    # Fresh install requires setup; login and admin APIs blocked with 428
    me = c.get("/api/admin/me").get_json()
    assert me["needs_setup"] is True and me["logged_in"] is False
    assert c.post("/api/admin/login", json={"password": "admin123"}).status_code == 428
    assert c.get("/api/admin/stats").status_code == 428

    # Rejects short password and legacy default admin123
    assert c.post("/api/admin/setup", json={"password": "short"}).status_code == 400
    assert c.post("/api/admin/setup", json={"password": "admin123"}).status_code == 400

    # Valid setup initializes and logs in
    assert c.post("/api/admin/setup", json={"password": "NewSecurePassword!9"}).status_code == 200
    assert c.get("/api/admin/me").get_json()["logged_in"] is True
    assert c.get("/api/admin/stats").status_code == 200

    # Replay setup blocked with 409
    assert c.post("/api/admin/setup", json={"password": "AnotherPassword!9"}).status_code == 409

    # Rescue file reset-password.txt works on restart
    rescue = tmp_path / "reset-password.txt"
    rescue.write_text("RescuedPassword!2026", encoding="utf-8")
    app2 = create_app(data_dir=str(tmp_path), start_cleanup=False)
    c2 = app2.test_client()
    assert not rescue.exists()
    assert c2.post("/api/admin/login", json={"password": "NewSecurePassword!9"}).status_code == 403
    assert c2.post("/api/admin/login", json={"password": "RescuedPassword!2026"}).status_code == 200


def test_trusted_proxies_blocks_ip_spoofing(admin_client):
    # Logout so we test login brute-force protection
    admin_client.post("/api/admin/logout")

    # Without trusted_proxies configured, changing X-Real-IP / X-Forwarded-For MUST NOT bypass limit!
    for i in range(10):
        r = admin_client.post(
            "/api/admin/login",
            json={"password": "wrong-password"},
            headers={"X-Real-IP": f"203.0.113.{i+1}", "X-Forwarded-For": f"198.51.100.{i+1}"},
        )
        assert r.status_code == 403
    blocked = admin_client.post(
        "/api/admin/login",
        json={"password": "wrong-password"},
        headers={"X-Real-IP": "203.0.113.99"},
    )
    assert blocked.status_code == 429

    # Now trust 127.0.0.1 (Flask test client remote_addr) -> distinct real client IPs tracked separately
    set_settings({"trusted_proxies": "127.0.0.1"})
    r_other = admin_client.post(
        "/api/admin/login",
        json={"password": "StrongPassword!2026"},
        headers={"X-Forwarded-For": "198.51.100.77"},
    )
    assert r_other.status_code == 200


def test_ssrf_blocks_private_storage_and_webhook_endpoints(admin_client):
    # Private IP & localhost blocked by default
    for payload in [
        {"s3_endpoint": "http://127.0.0.1:9000"},
        {"s3_endpoint": "http://169.254.169.254/latest/meta-data"},
        {"webdav_url": "http://localhost:8080/dav"},
        {"ftp_host": "10.0.0.5"},
        {"sftp_host": "192.168.1.20"},
        {"webhook_url": "http://127.0.0.1:9999/hook"},
        {"webhook_url": "http://internal.local/hook"},
    ]:
        r = admin_client.post("/api/admin/settings", json=payload)
        assert r.status_code == 400 and r.get_json()["error"] == "ssrf_blocked", (payload, r.get_json())

    # Enabling allow_private_endpoints explicitly permits LAN MinIO / NAS
    r_ok = admin_client.post(
        "/api/admin/settings",
        json={"allow_private_endpoints": "1", "s3_endpoint": "http://192.168.1.10:9000"},
    )
    assert r_ok.status_code == 200


def test_adaptive_session_cookie_secure(app):
    c = app.test_client()
    # Plain HTTP setup -> no Secure flag & no HSTS so local HTTP works
    r_http = c.post("/api/admin/setup", json={"password": "StrongPassword!2026"})
    cookie_http = r_http.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie_http
    assert "Secure" not in cookie_http
    assert "Strict-Transport-Security" not in r_http.headers
    assert "Permissions-Policy" in r_http.headers

    # Spoofed X-Forwarded-Proto from UNTRUSTED remote_addr must NOT flip Secure or HSTS
    c_spoof = app.test_client()
    r_spoof = c_spoof.post(
        "/api/admin/login",
        json={"password": "StrongPassword!2026"},
        headers={"X-Forwarded-Proto": "https"},
    )
    assert "Secure" not in r_spoof.headers.get("Set-Cookie", "")
    assert "Strict-Transport-Security" not in r_spoof.headers

    # Native HTTPS request -> Secure flag & HSTS automatically enforced
    c_tls = app.test_client()
    r_tls = c_tls.post(
        "/api/admin/login",
        base_url="https://localhost",
        json={"password": "StrongPassword!2026"},
    )
    assert "Secure" in r_tls.headers.get("Set-Cookie", "")
    assert "max-age=" in r_tls.headers.get("Strict-Transport-Security", "")

    # HTTPS via trusted reverse proxy -> Secure flag automatically enforced
    set_settings({"trusted_proxies": "127.0.0.1"})
    c2 = app.test_client()
    r_https = c2.post(
        "/api/admin/login",
        json={"password": "StrongPassword!2026"},
        headers={"X-Forwarded-Proto": "https"},
    )
    cookie_https = r_https.headers.get("Set-Cookie", "")
    assert "Secure" in cookie_https


def test_admin_validates_donate_urls_and_s3_public_domain(admin_client):
    for bad_payload in [
        {"donate_wechat_qr": "javascript:alert(1)"},
        {"donate_alipay_qr": "data:text/html,<script>alert(1)</script>"},
        {"donate_wechat_qr": "//evil.example/qr.png"},
        {"donate_alipay_qr": "https://example.com/a b.png"},
        {"s3_public_domain": "https://user:pass@cdn.example.com"},
        {"s3_public_domain": "cdn.example.com?x=1"},
        {"s3_public_domain": "javascript:alert(1)"},
    ]:
        r = admin_client.post("/api/admin/settings", json=bad_payload)
        assert r.status_code == 400, (bad_payload, r.get_json())

    ok = admin_client.post(
        "/api/admin/settings",
        json={
            "donate_wechat_qr": "https://cdn.example.com/wechat.png",
            "donate_alipay_qr": "/static/alipay.png",
            "s3_public_domain": "dl.example.com",
        },
    )
    assert ok.status_code == 200


def test_zip_stream_prevents_zip_slip_and_colliding_dedupe():
    import io
    import zipfile
    from fcb.zip_stream import stream_zip_entries

    raw = b"".join(
        stream_zip_entries(
            [
                ("../../etc/passwd", [b"1"]),
                ("a.txt", [b"2"]),
                ("a (1).txt", [b"3"]),
                ("a.txt", [b"4"]),
                ("a.txt", [b"5"]),
            ]
        )
    )
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        names = zf.namelist()
        assert len(names) == len(set(names)) == 5
        assert all(".." not in n and not n.startswith("/") for n in names)
        assert zf.read("etc/passwd") == b"1"
        assert zf.read("a.txt") == b"2"
        assert zf.read("a (1).txt") == b"3"
        assert zf.read("a (2).txt") == b"4"
        assert zf.read("a (3).txt") == b"5"


def test_secret_masking_and_clear(admin_client):
    r = admin_client.post(
        "/api/admin/settings",
        json={"s3_secret_key": "super-secret-value", "webhook_secret": "wh-secret-123"},
    )
    assert r.status_code == 200
    s = admin_client.get("/api/admin/settings").get_json()
    assert "s3_secret_key" not in s
    assert "webhook_secret" not in s
    assert s["s3_secret_key_set"] is True
    assert s["webhook_secret_set"] is True

    # Blank value preserves existing secret; explicit _clear wipes it
    admin_client.post("/api/admin/settings", json={"s3_secret_key": ""})
    assert admin_client.get("/api/admin/settings").get_json()["s3_secret_key_set"] is True
    admin_client.post("/api/admin/settings", json={"s3_secret_key_clear": "1"})
    assert admin_client.get("/api/admin/settings").get_json()["s3_secret_key_set"] is False


def test_i18n_packs_complete_and_zero_hardcoded_chinese_in_ui():
    """Enforce localization discipline: all 5 packs have full key parity and zero hardcoded Chinese in UI."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    langs = ["zh-CN", "zh-TW", "en", "ja", "ko"]
    packs = {}
    for lang in langs:
        p = os.path.join(root, "static", "i18n", f"{lang}.json")
        packs[lang] = json.load(open(p, encoding="utf-8"))

    # All 5 packs must have identical keys
    base_keys = set(packs["zh-CN"].keys())
    for lang in langs[1:]:
        assert set(packs[lang].keys()) == base_keys, f"Key mismatch in {lang}"

    # Verify every static data-i18n key exists and no CJK copy is hardcoded in UI source
    for rel in ("static/index.html", "static/admin.html", "static/qr.js", "static/app.js", "static/features.js", "static/admin.js"):
        txt = open(os.path.join(root, rel), encoding="utf-8").read()
        for key in re.findall(r'data-i18n(?:-(?:html|ph|title))?="([^"]+)"', txt):
            assert key in base_keys, f"Missing i18n key {key} referenced in {rel}"
        for idx, line in enumerate(txt.splitlines(), 1):
            if any(ok in line for ok in ("简体中文", "繁體中文", "日本語", "한국어", 'join("、")')):
                continue
            assert not re.search(r"[\u4e00-\u9fff]", line), f"Hardcoded Chinese in {rel}:{idx}: {line.strip()}"


def test_gzip_compression_and_china_stun_defaults(client):
    import gzip as _gzip
    from fcb.config import DEFAULT_SETTINGS

    # Default STUN list must prioritize China-accessible servers ahead of/instead of blocked Google STUN
    ice = DEFAULT_SETTINGS["p2p_ice_servers"]
    assert "stun.miwifi.com" in ice and "stun.qq.com" in ice and "stun.cloudflare.com" in ice
    assert "stun.l.google.com" not in ice

    # Static JS must be gzip-compressed with Vary + distinct ETag and >55% size reduction
    raw = client.get("/static/app.js?v=27")
    gz = client.get("/static/app.js?v=27", headers={"Accept-Encoding": "gzip"})
    assert raw.status_code == 200 and gz.status_code == 200
    assert gz.headers.get("Content-Encoding") == "gzip"
    assert "Accept-Encoding" in (gz.headers.get("Vary") or "")
    assert gz.headers.get("ETag", "").endswith('-gzip"')
    assert len(gz.data) < len(raw.data) * 0.45
    assert _gzip.decompress(gz.data) == raw.data

    # Range requests must NOT be gzip-compressed
    rng = client.get("/static/app.js?v=27", headers={"Accept-Encoding": "gzip", "Range": "bytes=0-99"})
    assert "Content-Encoding" not in rng.headers
