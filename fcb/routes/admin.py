# -*- coding: utf-8 -*-
"""Admin API blueprint: first-run setup wizard, login, settings, storage/webhook test, token mgmt."""
import ipaddress
import json
import secrets
import shutil
import time

from flask import Blueprint, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from fcb.cleanup import delete_collect_box, delete_inbox, delete_item
from fcb.config import (
    ABS_MAX_BYTES,
    BACKENDS,
    DEFAULT_ADMIN_PASSWORD,
    DEFAULT_SETTINGS,
    SECRET_SETTING_KEYS,
    WEBHOOK_EVENTS,
    WEBHOOK_FORMATS,
    local_day_start,
    paths,
)
from fcb.db import db, get_setting, get_settings, needs_setup, set_settings
from fcb.security import (
    admin_required,
    admin_session_ok,
    bump_admin_epoch,
    get_client_ip,
    hash_token,
    is_admin_authenticated,
    start_admin_session,
    validate_outbound_host,
    validate_outbound_url,
    validate_public_domain,
    validate_safe_ui_url,
)
from fcb.storage import storage_test
from fcb.webhooks import send_webhook_once

admin_bp = Blueprint("admin", __name__)

_BOOL_SETTING_KEYS = {
    "uploads_enabled",
    "s3_path_style",
    "ftp_tls",
    "allow_private_endpoints",
    "p2p_enabled",
    "collect_enabled",
    "cli_enabled",
    "mcp_enabled",
    "mcp_require_token",
    "mcp_allow_pickup",
    "webhook_enabled",
    "webhook_allow_private",
}


@admin_bp.route("/api/admin/me")
def admin_me():
    setup = needs_setup()
    logged_in = False if setup else is_admin_authenticated()
    out = {
        "logged_in": logged_in,
        "needs_setup": setup,
        "must_change_password": logged_in and get_setting("admin_must_change_password") == "1",
    }
    if admin_session_ok():
        if not session.get("csrf"):
            session["csrf"] = secrets.token_hex(16)
        out["csrf_token"] = session["csrf"]
    return jsonify(out)


@admin_bp.route("/api/admin/setup", methods=["POST"])
def admin_setup():
    """First-run administrator initialization wizard (only when no password is set)."""
    if not needs_setup():
        return jsonify({"error": "already_initialized"}), 409
    data = request.get_json(silent=True) or {}
    pw = str(data.get("password") or "").strip()
    if len(pw) < 8:
        return jsonify({"error": "password_too_short"}), 400
    if pw == DEFAULT_ADMIN_PASSWORD:
        return jsonify({"error": "password_is_default"}), 400

    pw_hash = generate_password_hash(pw)
    with db() as conn:
        # Atomic guard against concurrent setup race
        cur = conn.execute(
            "UPDATE settings SET value = ? WHERE key = 'admin_password_hash' AND value = ''",
            (pw_hash,),
        )
        if cur.rowcount == 0:
            return jsonify({"error": "already_initialized"}), 409
        conn.execute(
            "UPDATE settings SET value = '0' WHERE key = 'admin_must_change_password'"
        )
    csrf = start_admin_session()
    return jsonify({"ok": True, "csrf_token": csrf})


@admin_bp.route("/api/admin/login", methods=["POST"])
def admin_login():
    if needs_setup():
        return jsonify({"error": "setup_required"}), 428
    ip = get_client_ip()
    now = int(time.time())
    with db() as conn:
        fail_count = conn.execute(
            "SELECT COUNT(*) AS c FROM login_fails WHERE ip = ? AND ts >= ?",
            (ip, now - 600),
        ).fetchone()["c"]
    if fail_count >= 10:
        return jsonify({"error": "too_many_attempts"}), 429
    data = request.get_json(silent=True) or {}
    pw = data.get("password", "")
    stored_hash = get_setting("admin_password_hash")
    if pw and isinstance(pw, str) and stored_hash and check_password_hash(stored_hash, pw):
        csrf = start_admin_session()
        with db() as conn:
            conn.execute("DELETE FROM login_fails WHERE ip = ?", (ip,))
        return jsonify(
            {
                "ok": True,
                "csrf_token": csrf,
                "must_change_password": get_setting("admin_must_change_password") == "1",
            }
        )
    with db() as conn:
        conn.execute("INSERT INTO login_fails (ip, ts) VALUES (?, ?)", (ip, now))
    return jsonify({"error": "bad_password"}), 403


@admin_bp.route("/api/admin/logout", methods=["POST"])
def admin_logout():
    # Server-side revocation: bump the epoch so copies of this (or any
    # other) admin session cookie stop working immediately.
    if admin_session_ok():
        token = request.headers.get("X-CSRF-Token", "")
        import hmac as _hmac
        if not token or not _hmac.compare_digest(token, session.get("csrf", "")):
            return jsonify({"error": "csrf_failed"}), 403
        bump_admin_epoch()
    session.clear()
    return jsonify({"ok": True})


@admin_bp.route("/api/admin/stats")
@admin_required
def admin_stats():
    now = int(time.time())
    with db() as conn:
        total = conn.execute("SELECT COUNT(*) AS c, COALESCE(SUM(size),0) AS s FROM items").fetchone()
        by_backend = conn.execute(
            "SELECT backend, COUNT(*) AS c, COALESCE(SUM(size),0) AS s FROM items GROUP BY backend"
        ).fetchall()
        day_start = local_day_start()
        today = conn.execute(
            "SELECT COUNT(*) AS c FROM items WHERE created >= ?", (day_start,)
        ).fetchone()["c"]
        boxes_count = conn.execute(
            "SELECT COUNT(*) AS c FROM collect_boxes WHERE expires > ?", (now,)
        ).fetchone()["c"]
        p2p_count = conn.execute(
            "SELECT COUNT(*) AS c FROM p2p_rooms WHERE expires > ? AND state != 'closed'", (now,)
        ).fetchone()["c"]
    usage = shutil.disk_usage(paths.data_dir)
    return jsonify(
        {
            "items": total["c"],
            "bytes": total["s"],
            "today_uploads": today,
            "collect_boxes": boxes_count,
            "p2p_rooms": p2p_count,
            "by_backend": {r["backend"]: {"items": r["c"], "bytes": r["s"]} for r in by_backend},
            "disk": {"total": usage.total, "used": usage.used, "free": usage.free},
            "default_backend": get_setting("default_backend"),
        }
    )


@admin_bp.route("/api/admin/settings")
@admin_required
def admin_settings_get():
    s = get_settings()
    out = {
        k: v
        for k, v in s.items()
        if k not in SECRET_SETTING_KEYS and k != "admin_must_change_password"
    }
    out["s3_secret_key_set"] = bool(s["s3_secret_key"])
    out["webdav_password_set"] = bool(s["webdav_password"])
    out["ftp_password_set"] = bool(s["ftp_password"])
    out["sftp_password_set"] = bool(s["sftp_password"])
    out["turnstile_secret_key_set"] = bool(s.get("turnstile_secret_key"))
    out["webhook_secret_set"] = bool(s.get("webhook_secret"))
    out["admin_api_token_set"] = bool(s.get("admin_api_token_hash"))
    return jsonify(out)


@admin_bp.route("/api/admin/settings", methods=["POST"])
@admin_required
def admin_settings_post():
    data = request.get_json(silent=True) or {}
    pairs = {}
    editable = set(DEFAULT_SETTINGS) - {
        "admin_password_hash",
        "admin_must_change_password",
        "admin_api_token_hash",
        "admin_session_epoch",
    }
    for key, value in data.items():
        if key.endswith("_clear") and key[:-6] in SECRET_SETTING_KEYS:
            target = key[:-6]
            if target in editable and str(value) == "1":
                pairs[target] = ""
            continue
        if key not in editable:
            continue
        if key in SECRET_SETTING_KEYS and (value is None or str(value) == ""):
            continue
        pairs[key] = str(value)

    # Numeric validations
    int_keys = (
        "max_file_size_mb",
        "max_single_mb",
        "max_files",
        "max_items_total",
        "max_uploads_per_ip_day",
        "max_bytes_per_ip_day_mb",
        "max_text_chars",
        "min_free_disk_gb",
        "max_inflight_sessions",
        "max_inflight_per_ip",
        "max_tmp_gb",
        "inbox_max_total",
        "inbox_max_files_per_box",
        "inbox_create_per_ip_day",
        "inbox_submit_per_ip_day",
        "inbox_max_total_mb_per_box",
        "inbox_max_bytes_per_ip_day_mb",
        "collect_max_total_mb_per_box",
        "collect_max_bytes_per_ip_day_mb",
        "collect_submit_per_ip_day",
        "plain_max_uploads_per_ip_day",
        "plain_max_bytes_per_ip_day_mb",
    )
    for key in int_keys:
        if key in pairs:
            try:
                v = int(pairs[key])
            except ValueError:
                return jsonify({"error": "bad_number", "field": key}), 400
            if v < 0:
                return jsonify({"error": "bad_number", "field": key}), 400
    if "max_file_size_mb" in pairs and not (
        1 <= int(pairs["max_file_size_mb"]) <= ABS_MAX_BYTES // (1024 * 1024)
    ):
        return jsonify({"error": "max_file_size_out_of_range"}), 400
    if "max_single_mb" in pairs and not (
        1 <= int(pairs["max_single_mb"]) <= ABS_MAX_BYTES // (1024 * 1024)
    ):
        return jsonify({"error": "max_single_out_of_range"}), 400
    if "max_files" in pairs and not (1 <= int(pairs["max_files"]) <= 100):
        return jsonify({"error": "max_files_out_of_range"}), 400
    if "max_text_chars" in pairs and not (100 <= int(pairs["max_text_chars"]) <= 10000000):
        return jsonify({"error": "max_text_chars_out_of_range"}), 400

    for key in _BOOL_SETTING_KEYS:
        if key in pairs and pairs[key] not in ("0", "1"):
            return jsonify({"error": "bad_bool", "field": key}), 400

    for key in ("ftp_port", "sftp_port"):
        if key in pairs:
            try:
                v = int(pairs[key])
            except ValueError:
                return jsonify({"error": "bad_number", "field": key}), 400
            if not (1 <= v <= 65535):
                return jsonify({"error": "bad_number", "field": key}), 400

    if "default_backend" in pairs and pairs["default_backend"] not in BACKENDS:
        return jsonify({"error": "bad_backend"}), 400

    if "turnstile_appearance" in pairs and pairs["turnstile_appearance"] not in (
        "always",
        "interaction-only",
    ):
        return jsonify({"error": "bad_value", "field": "turnstile_appearance"}), 400

    # Trusted proxies validation
    if "trusted_proxies" in pairs:
        cleaned_proxies = []
        for token in pairs["trusted_proxies"].split(","):
            t = token.strip()
            if not t:
                continue
            if t == "*":
                cleaned_proxies = ["*"]
                break
            try:
                ipaddress.ip_network(t, strict=False)
            except ValueError:
                return jsonify({"error": "bad_trusted_proxy", "field": "trusted_proxies"}), 400
            cleaned_proxies.append(t)
        pairs["trusted_proxies"] = ",".join(cleaned_proxies)

    # P2P ICE servers validation
    if "p2p_ice_servers" in pairs:
        cleaned_ice = []
        for item in pairs["p2p_ice_servers"].split(","):
            u = item.strip()
            if not u:
                continue
            if not u.lower().startswith(("stun:", "stuns:", "turn:", "turns:")):
                return jsonify({"error": "bad_ice_server", "field": "p2p_ice_servers"}), 400
            cleaned_ice.append(u)
        pairs["p2p_ice_servers"] = ",".join(cleaned_ice)

    # Webhook validation
    if "webhook_format" in pairs and pairs["webhook_format"] not in WEBHOOK_FORMATS:
        return jsonify({"error": "bad_webhook_format"}), 400
    if "webhook_events" in pairs:
        evts = [e.strip() for e in pairs["webhook_events"].split(",") if e.strip()]
        if any(e not in WEBHOOK_EVENTS for e in evts):
            return jsonify({"error": "bad_webhook_events"}), 400
        pairs["webhook_events"] = ",".join(dict.fromkeys(evts))

    # UI donate QR URLs & S3 custom download domain validation
    for qr_key in ("donate_wechat_qr", "donate_alipay_qr"):
        if qr_key in pairs:
            try:
                pairs[qr_key] = validate_safe_ui_url(pairs[qr_key])
            except ValueError as exc:
                return jsonify({"error": "bad_url", "field": qr_key, "detail": str(exc)}), 400
    if "s3_public_domain" in pairs:
        try:
            pairs["s3_public_domain"] = validate_public_domain(pairs["s3_public_domain"])
        except ValueError as exc:
            return jsonify({"error": "bad_domain", "field": "s3_public_domain", "detail": str(exc)}), 400

    # Outbound SSRF validations
    allow_priv_storage = (
        pairs.get("allow_private_endpoints", get_setting("allow_private_endpoints")) == "1"
    )
    for url_key in ("s3_endpoint", "webdav_url"):
        if url_key in pairs and pairs[url_key].strip():
            try:
                pairs[url_key] = validate_outbound_url(
                    pairs[url_key], allow_private=allow_priv_storage
                )
            except ValueError as exc:
                return jsonify({"error": "ssrf_blocked", "field": url_key, "detail": str(exc)}), 400
    for host_key in ("ftp_host", "sftp_host"):
        if host_key in pairs and pairs[host_key].strip():
            try:
                validate_outbound_host(pairs[host_key], allow_private=allow_priv_storage)
            except ValueError as exc:
                return jsonify({"error": "ssrf_blocked", "field": host_key, "detail": str(exc)}), 400

    allow_priv_wh = pairs.get("webhook_allow_private", get_setting("webhook_allow_private")) == "1"
    if "webhook_url" in pairs and pairs["webhook_url"].strip():
        try:
            pairs["webhook_url"] = validate_outbound_url(
                pairs["webhook_url"], allow_private=allow_priv_wh, strict_dns=False
            )
        except ValueError as exc:
            return jsonify({"error": "ssrf_blocked", "field": "webhook_url", "detail": str(exc)}), 400

    set_settings(pairs)
    return jsonify({"ok": True})


@admin_bp.route("/api/admin/storage/test", methods=["POST"])
@admin_required
def admin_storage_test():
    data = request.get_json(silent=True) or {}
    backend = data.get("backend", "")
    if backend not in BACKENDS:
        return jsonify({"error": "bad_backend"}), 400
    ok, message = storage_test(backend)
    return jsonify({"ok": ok, "message": message})


@admin_bp.route("/api/admin/webhook/test", methods=["POST"])
@admin_required
def admin_webhook_test():
    data = request.get_json(silent=True) or {}
    url = (data.get("webhook_url") or get_setting("webhook_url") or "").strip()
    fmt = data.get("webhook_format") or get_setting("webhook_format") or "auto"
    secret = data.get("webhook_secret") or get_setting("webhook_secret") or ""
    allow_private = (
        str(data.get("webhook_allow_private", get_setting("webhook_allow_private"))) == "1"
    )
    ok, status_code, message = send_webhook_once(
        url,
        "webhook.test",
        {"code": "TEST00", "kind": "test", "size": 0},
        fmt=fmt,
        secret=secret,
        allow_private=allow_private,
    )
    return jsonify({"ok": ok, "status": status_code, "message": message})


@admin_bp.route("/api/admin/items")
@admin_required
def admin_items():
    try:
        limit = max(1, min(int(request.args.get("limit", 50)), 200))
        offset = max(0, int(request.args.get("offset", 0)))
    except ValueError:
        limit, offset = 50, 0
    q = (request.args.get("q") or "").strip().upper()
    cols = (
        "code, kind, size, created, expires, burn, downloads, max_downloads, "
        "encrypted, crypto_ver, backend"
    )
    with db() as conn:
        if q:
            rows = conn.execute(
                f"SELECT {cols} FROM items WHERE code LIKE ? ORDER BY created DESC LIMIT ? OFFSET ?",
                ("%" + q + "%", limit, offset),
            ).fetchall()
            total = conn.execute(
                "SELECT COUNT(*) AS c FROM items WHERE code LIKE ?", ("%" + q + "%",)
            ).fetchone()["c"]
        else:
            rows = conn.execute(
                f"SELECT {cols} FROM items ORDER BY created DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            total = conn.execute("SELECT COUNT(*) AS c FROM items").fetchone()["c"]
    return jsonify({"total": total, "items": [dict(r) for r in rows]})


@admin_bp.route("/api/admin/items/<code>", methods=["DELETE"])
@admin_required
def admin_item_delete(code):
    delete_item(code.upper())
    return jsonify({"ok": True})


@admin_bp.route("/api/admin/collect")
@admin_required
def admin_collect_list():
    with db() as conn:
        rows = conn.execute(
            "SELECT id, drop_code, title, submitted_count, max_files, total_size, "
            "created, expires, is_closed FROM collect_boxes ORDER BY created DESC LIMIT 100"
        ).fetchall()
    return jsonify({"boxes": [dict(r) for r in rows]})


@admin_bp.route("/api/admin/collect/<drop_code>", methods=["DELETE"])
@admin_required
def admin_collect_delete(drop_code):
    with db() as conn:
        row = conn.execute(
            "SELECT id FROM collect_boxes WHERE drop_code = ?", (drop_code.upper(),)
        ).fetchone()
    if row:
        delete_collect_box(row["id"])
    return jsonify({"ok": True})


@admin_bp.route("/api/admin/inboxes")
@admin_required
def admin_inboxes():
    with db() as conn:
        rows = conn.execute(
            "SELECT i.code, i.name, i.created, i.expires, i.closed, i.max_file_bytes,"
            " COUNT(f.id) AS files, COALESCE(SUM(f.size),0) AS bytes"
            " FROM inboxes i LEFT JOIN inbox_files f ON f.inbox_code = i.code"
            " GROUP BY i.code ORDER BY i.created DESC LIMIT 200"
        ).fetchall()
    return jsonify({"inboxes": [dict(r) for r in rows]})


@admin_bp.route("/api/admin/inboxes/<code>", methods=["DELETE"])
@admin_required
def admin_inbox_delete(code):
    delete_inbox(code)
    return jsonify({"ok": True})


@admin_bp.route("/api/admin/password", methods=["POST"])
@admin_required
def admin_password():
    data = request.get_json(silent=True) or {}
    current = data.get("current", "")
    new = str(data.get("new") or "").strip()
    if not check_password_hash(get_setting("admin_password_hash"), current):
        return jsonify({"error": "bad_current_password"}), 403
    if len(new) < 8:
        return jsonify({"error": "password_too_short"}), 400
    if new == DEFAULT_ADMIN_PASSWORD:
        return jsonify({"error": "password_is_default"}), 400
    set_settings(
        {
            "admin_password_hash": generate_password_hash(new),
            "admin_must_change_password": "0",
            # Password change revokes the API Bearer token too.
            "admin_api_token_hash": "",
        }
    )
    if admin_session_ok():
        session["epoch"] = bump_admin_epoch()
        session["csrf"] = secrets.token_hex(16)
        return jsonify({"ok": True, "csrf_token": session["csrf"]})
    return jsonify({"ok": True})


@admin_bp.route("/api/admin/token", methods=["POST"])
@admin_required
def admin_api_token():
    """Generate/rotate or revoke the Bearer API token used by MCP and CLI admin access."""
    data = request.get_json(silent=True) or {}
    if data.get("action") == "revoke":
        set_settings({"admin_api_token_hash": ""})
        return jsonify({"ok": True, "revoked": True})
    raw_token = "fcb_" + secrets.token_urlsafe(32)
    set_settings({"admin_api_token_hash": hash_token(raw_token)})
    return jsonify({"ok": True, "token": raw_token})
