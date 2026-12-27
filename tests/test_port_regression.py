# -*- coding: utf-8 -*-
"""Regression tests for the v1 security-fix port + inbox + new-surface fixes."""
import io
import json
import os
import re
import stat
import subprocess

from fcb.db import set_settings

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _upload(client, code=None, payload=b"cipher-bytes" * 10, **extra):
    data = {
        "blob": (io.BytesIO(payload), "cipher.bin"),
        "kind": "file",
        "expires_in": "3600",
        "kdf": "2",
    }
    if code:
        data["code"] = code
    # H3: when Turnstile is enabled the ticket must arrive via header so the
    # server can validate it before parsing the multipart body.
    headers = {}
    ticket = extra.pop("upload_ticket", None)
    if ticket:
        headers["X-Upload-Ticket"] = ticket
    data.update(extra)
    return client.post("/api/upload", data=data,
                       content_type="multipart/form-data", headers=headers)


# ---- frontend static checks -------------------------------------------------

def test_gen_secret_sampling_10000_no_undefined():
    src = open(os.path.join(ROOT, "static/app.js")).read()
    m = re.search(r"function genSecret\(\) \{.*?\n\}", src, re.S)
    assert m, "genSecret not found"
    script = m.group(0) + """
const A = "ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";
for (let i = 0; i < 10000; i++) {
  const s = genSecret();
  if (s.length !== 12 || [...s].some(c => !A.includes(c))) {
    console.error("bad secret:", s); process.exit(1);
  }
}
console.log("ok");
"""
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr


def test_i18n_five_languages_aligned_with_inbox_keys():
    langs = ["zh-CN", "zh-TW", "en", "ja", "ko"]
    dicts = {
        l: json.load(open(os.path.join(ROOT, "static/i18n", l + ".json")))
        for l in langs
    }
    base = set(dicts["zh-CN"])
    for l in langs:
        assert set(dicts[l]) == base, l
    for key in ("tab_inbox", "ib_btn_create", "completing", "p2p_ip_warn",
                "col_plain_warn", "col_recent_clear"):
        assert key in base


def test_hero_badges_flow_on_mobile_and_complete_status_text():
    html = open(os.path.join(ROOT, "static/index.html")).read()
    # Mobile: badges are static-flow above the title, never absolute.
    mobile = html.split("@media (max-width:640px)")[1]
    assert ".sticker { position:static" in mobile
    assert 'id="tabInbox"' in html and 'id="panelInbox"' in html
    app = open(os.path.join(ROOT, "static/app.js")).read()
    assert "notifyCompleting" in app and 't("completing"' in app
    assert "Math.min(99" in app  # progress caps at 99% until code issued
    # Fragment secrets stripped from address bar after read.
    assert "history.replaceState" in app.split("function parseFragment")[1][:400]
    feats = open(os.path.join(ROOT, "static/features.js")).read()
    assert "?token=" not in feats
    assert 'localStorage.setItem("fcb-collect-boxes"' not in feats
    assert "sessionStorage" in feats


# ---- secure defaults ---------------------------------------------------------

def test_secure_defaults_cli_off_mcp_token_on(client):
    cfg = client.get("/api/config").get_json()
    assert cfg["cli_enabled"] is False
    assert cfg["inbox_enabled"] is True
    assert client.put("/upload/x.txt", data=b"x").status_code == 403
    r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 401


def test_bak_static_blocked_and_api_no_store(client):
    assert client.get("/static/app.js.bak").status_code == 404
    assert client.get("/static/app.js~").status_code == 404
    r = client.get("/api/config")
    assert "no-store" in r.headers.get("Cache-Control", "")


def test_data_dir_permissions(app, tmp_path):
    for name in ("", "blobs", "tmp"):
        mode = stat.S_IMODE(os.stat(os.path.join(str(tmp_path), name)).st_mode)
        assert mode == 0o700, (name, oct(mode))
    db_files = [f for f in os.listdir(str(tmp_path)) if f.endswith(".db")]
    assert db_files
    for f in db_files:
        mode = stat.S_IMODE(os.stat(os.path.join(str(tmp_path), f)).st_mode)
        assert mode == 0o600, (f, oct(mode))


# ---- pickup rate limiting per code+IP ----------------------------------------

def test_pickup_lockout_is_per_code(client):
    for _ in range(10):
        assert client.get("/api/item/ZZZ999").status_code == 404
    assert client.get("/api/item/ZZZ999").status_code == 429
    # A different code from the same IP is not locked by ZZZ999's failures.
    assert client.get("/api/item/YYY888").status_code == 404


def test_range_reverse_is_416(client):
    r = _upload(client, code="RNG234")
    assert r.status_code == 200, r.get_data(as_text=True)
    fr = client.get("/api/fetch/RNG234", headers={"Range": "bytes=50-10"})
    assert fr.status_code == 416


def test_strict_kdf_rejected(client):
    r = _upload(client, code="KDF234", kdf="abc")
    assert r.status_code == 400
    r = _upload(client, code="KDF235", kdf="99")
    assert r.status_code == 400


def test_storage_error_detail_not_returned(client, monkeypatch):
    from fcb import storage as storage_mod
    from fcb.routes import public as public_mod

    def boom(*a, **k):
        raise storage_mod.StorageError("secret endpoint https://internal.example/x")

    monkeypatch.setattr(public_mod, "storage_save", boom)
    r = _upload(client, code="ERR234")
    assert r.status_code == 502
    assert b"internal.example" not in r.data
    assert r.get_json()["error"] == "storage_error"


# ---- upload tickets ------------------------------------------------------------

def test_upload_ticket_single_use_and_chain_cap(app, client):
    r = _upload(client, code="TCK234")
    assert r.status_code == 200
    ticket = r.get_json()["upload_ticket"]
    assert ticket
    with app.app_context():
        set_settings({"turnstile_site_key": "site", "turnstile_secret_key": "secret"})
        from fcb.security import issue_upload_ticket
        assert issue_upload_ticket(chain=51) is None
    # First use substitutes for Turnstile; reuse is rejected.
    ok = _upload(client, code="TCK235", upload_ticket=ticket)
    assert ok.status_code == 200, ok.get_data(as_text=True)
    again = _upload(client, code="TCK236", upload_ticket=ticket)
    assert again.status_code == 403
    # Code-taken oracle: without a valid ticket, occupancy is not revealed.
    oracle = _upload(client, code="TCK234")
    assert oracle.status_code == 403


# ---- admin CSRF / epoch revocation ---------------------------------------------

def test_admin_csrf_and_logout_revocation(app):
    c = app.test_client()
    r = c.post("/api/admin/setup", json={"password": "StrongPassword!2026"})
    assert r.status_code == 200
    csrf = r.get_json()["csrf_token"]
    # Write without CSRF header is refused.
    assert c.post("/api/admin/settings", json={"site_name": "x"}).status_code == 403
    ok = c.post("/api/admin/settings", json={"site_name": "x"},
                headers={"X-CSRF-Token": csrf})
    assert ok.status_code == 200
    # A second client holding a copy of the session cookie...
    cookie = c.get_cookie("session")
    c2 = app.test_client()
    c2.set_cookie("session", cookie.value)
    assert c2.get("/api/admin/me").get_json()["logged_in"] is True
    # ...is revoked server-side by logout (epoch bump).
    assert c.post("/api/admin/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert c2.get("/api/admin/me").get_json()["logged_in"] is False


def test_admin_password_change_revokes_api_token(admin_client, app):
    tok = admin_client.post("/api/admin/token", json={"action": "rotate"}).get_json()["token"]
    hdr = {"Authorization": "Bearer " + tok}
    anon = app.test_client()  # bearer only, no session cookie
    assert anon.get("/api/admin/stats", headers=hdr).status_code == 200
    r = admin_client.post("/api/admin/password",
                          json={"current": "StrongPassword!2026", "new": "NewStrongPass!2026"})
    assert r.status_code == 200
    assert anon.get("/api/admin/stats", headers=hdr).status_code in (401, 403)


# ---- inbox (v1 port) -------------------------------------------------------------

def _inbox_create(client, name="作业箱"):
    return client.post("/api/inbox/create", json={
        "name": name, "note": "", "expires_in": 604800,
        "max_file_bytes": 104857600, "pubkey": "B" + "A" * 86,
    })


def test_inbox_full_flow_spool(client):
    r = _inbox_create(client)
    assert r.status_code == 200, r.get_data(as_text=True)
    code, token = r.get_json()["code"], r.get_json()["token"]
    assert len(code) == 6
    # Pickup lookup routes to inbox kind.
    info = client.get(f"/api/item/{code}").get_json()
    assert info["kind"] == "inbox"
    pub = client.get(f"/api/inbox/{code}")
    assert pub.status_code == 200 and pub.get_json()["pubkey"] == "B" + "A" * 86
    # Spool submit with v1 crypto bundle fields.
    fd = {
        "file": (io.BytesIO(b"ciphertext-bytes"), "cipher.bin"),
        "wrapped_key": "d3JhcA", "eph_pub": "ZXBo", "wrap_iv": "aXY",
        "meta_ct": "bWV0YQ", "meta_iv": "bWl2",
    }
    sub = client.post(f"/api/inbox/{code}/submit", data=fd,
                      content_type="multipart/form-data")
    assert sub.status_code == 200, sub.get_data(as_text=True)
    # Manage requires header token; query token is not accepted.
    assert client.get(f"/api/inbox/{code}/manage?token={token}").status_code == 403
    mgr = client.get(f"/api/inbox/{code}/manage", headers={"X-Inbox-Token": token})
    assert mgr.status_code == 200
    files = mgr.get_json()["files"]
    assert len(files) == 1 and files[0]["wrapped_key"] == "d3JhcA"
    fid = files[0]["id"]
    dl = client.get(f"/api/inbox/{code}/files/{fid}", headers={"X-Inbox-Token": token})
    assert dl.status_code == 200 and dl.data == b"ciphertext-bytes"
    # Close stops submissions.
    assert client.post(f"/api/inbox/{code}/close",
                       headers={"X-Inbox-Token": token}).status_code == 200
    fd2 = dict(fd)
    fd2["file"] = (io.BytesIO(b"more"), "cipher.bin")
    assert client.post(f"/api/inbox/{code}/submit", data=fd2,
                       content_type="multipart/form-data").status_code in (403, 410)


def test_inbox_submit_per_ip_daily_cap(app, client):
    with app.app_context():
        set_settings({"inbox_submit_per_ip_day": "1"})
    r = _inbox_create(client)
    code = r.get_json()["code"]
    fd = {"file": (io.BytesIO(b"a"), "c.bin"), "wrapped_key": "x", "eph_pub": "x",
          "wrap_iv": "x", "meta_ct": "x", "meta_iv": "x"}
    assert client.post(f"/api/inbox/{code}/submit", data=fd,
                       content_type="multipart/form-data").status_code == 200
    fd["file"] = (io.BytesIO(b"b"), "c.bin")
    assert client.post(f"/api/inbox/{code}/submit", data=fd,
                       content_type="multipart/form-data").status_code == 429


# ---- collect / p2p new-surface ---------------------------------------------------

def test_collect_submit_cap_and_token_header_only(app, client):
    with app.app_context():
        set_settings({"collect_submit_per_ip_day": "1"})
    r = client.post("/api/collect/create", json={"title": "HW", "max_files": 20})
    assert r.status_code == 200, r.get_data(as_text=True)
    code, token = r.get_json()["drop_code"], r.get_json()["manage_token"]
    assert client.post(f"/api/collect/{code}/submit",
                       data={"text": "one"}).status_code == 200
    assert client.post(f"/api/collect/{code}/submit",
                       data={"text": "two"}).status_code == 429
    # Manage token in query string is rejected; header works.
    assert client.get(f"/api/collect/manage/{code}?token={token}").status_code == 403
    mgr = client.get(f"/api/collect/manage/{code}", headers={"X-Collect-Token": token})
    assert mgr.status_code == 200
    sid = mgr.get_json()["submissions"][0]["id"]
    assert client.get(
        f"/api/collect/manage/{code}/file/{sid}?token={token}").status_code == 403
    assert client.get(
        f"/api/collect/manage/{code}/file/{sid}",
        headers={"X-Collect-Token": token}).status_code == 200


def test_p2p_join_rate_and_fallback_validation(client):
    for _ in range(10):
        assert client.post("/api/p2p/room/ZZZ999/join").status_code == 404
    assert client.post("/api/p2p/room/ZZZ999/join").status_code == 429
    r = client.post("/api/p2p/room", json={"files": [{"name": "a.bin", "size": 1}]})
    code, stok = r.get_json()["code"], r.get_json()["sender_token"]
    # Long-lived room token in URL is rejected for SSE.
    assert client.get(f"/api/p2p/room/{code}/events?once=1&token={stok}").status_code == 403
    # Arbitrary fallback strings are rejected.
    bad = client.post(f"/api/p2p/room/{code}/fallback",
                      json={"fallback_code": "https://evil.example/x"},
                      headers={"X-P2P-Token": stok})
    assert bad.status_code == 400


# ---- storage: presign binding + rotate policy -------------------------------------

CFG = {"endpoint": "https://acct.r2.cloudflarestorage.com", "bucket": "bkt",
       "access": "AKIAEXAMPLE", "secret": "secret", "prefix": "wjkdg/",
       "region": "auto", "path_style": True,
       "public_domain": "cdn.example.com"}


def test_presign_binds_content_length_and_cache_control():
    from fcb.storage import s3_presign_url
    url = s3_presign_url(CFG, "PUT", "wjkdg/ABC234-" + "a" * 32 + ".bin",
                         content_length=1234, object_cache_control="no-store")
    assert "content-length" in url and "cache-control" in url
    get = s3_presign_url(CFG, "GET", "wjkdg/ABC234-" + "a" * 32 + ".bin",
                         cache_control="no-store")
    assert "cdn.example.com" not in get  # signed by default
    assert "response-cache-control" in get


def test_rotate_policy_multipart_skips_single_rotates(monkeypatch):
    from fcb import storage as st
    calls = []
    monkeypatch.setattr(st, "s3_copy_rotate",
                        lambda cfg, key, size, no_store=False: calls.append(key) or key + ".new")
    # Multipart (even 686 MB): no copy, complete does not wait.
    key = "wjkdg/ABC234-" + "b" * 32 + ".bin"
    assert st.rotate_key_async(CFG, key, 686 * 1024 * 1024, True, lambda nk: None,
                               multipart=True) == key
    assert calls == []
    # Single PUT small: rotates synchronously.
    assert st.rotate_key_async(CFG, key, 1024, True, lambda nk: None,
                               multipart=False) == key + ".new"
    assert calls == [key]


def test_new_object_key_128bit_random():
    from fcb.storage import storage_save
    import tempfile
    # Local backend key naming carries 32 hex chars (128-bit).
    from fcb import create_app
    app = create_app(data_dir=tempfile.mkdtemp(), start_cleanup=False)
    with app.app_context():
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(b"x")
            tmp = fh.name
        key = storage_save("local", "ABC234", tmp)
    assert re.search(r"ABC234-[0-9a-f]{32}\.bin$", key), key


def test_webhook_payload_never_contains_code():
    from fcb.webhooks import format_webhook_payload
    for fmt in ("json", "feishu", "dingtalk", "bark"):
        payload = format_webhook_payload(
            "share.created", {"code": "ABC234", "kind": "file", "size": 5}, fmt)
        assert "ABC234" not in json.dumps(payload), fmt
