# -*- coding: utf-8 -*-
"""Admin API blueprint: first-run setup wizard, login, settings, storage/webhook test, token mgmt.

Bug-audit 2026-12-28 notes:
- M8: login attempts reserve a fail-row inside BEGIN IMMEDIATE *before*
  password verification, so concurrent wrong passwords hit the 429 cap
  instead of all passing the count check. A successful login deletes the
  reservation (and prior fails); a crashed verify leaves one fail row.
- M10: ``p2p_ice_servers`` accepts the legacy comma/newline URL list or a
  JSON list of strings / {urls, username, credential} objects. URL
  userinfo (turn:user:pass@host) is converted to structured form; plain
  URL lists are stored back in the legacy comma form for compatibility.
  Credentials are only ever issued at p2p create/join (see routes/p2p).
- L12: storage test accepts optional unsaved config fields (flat or under
  "config") and tests those, falling back to saved values for omitted /
  blank-secret fields.
- L16: passwords are never stripped -- set/setup/login/change all use the
  raw value, so a password with leading/trailing spaces works everywhere.
- M17: delete endpoints surface a False from the delete helpers as 502.
"""
import inspect
import ipaddress
import json
import secrets
import shutil
import threading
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
    strict_int,
)
from fcb.db import db, get_setting, get_settings, needs_setup, set_settings
from fcb.security import (
    TOKEN_SCOPES,
    admin_required,
    admin_session_ok,
    auth_principal,
    revoke_all_api_tokens,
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

try:  # core contracts; fallbacks keep merge order free
    from fcb.config import strict_bool
except ImportError:  # pragma: no cover
    def strict_bool(value):
        if isinstance(value, bool):
            return value
        if isinstance(value, int) and value in (0, 1):
            return bool(value)
        if isinstance(value, str) and value.strip().lower() in ("1", "true", "0", "false"):
            return value.strip().lower() in ("1", "true")
        return None

try:
    from fcb.security import json_dict
except ImportError:  # pragma: no cover
    def json_dict():
        data = request.get_json(silent=True)
        if data is None:
            return {}
        return data if isinstance(data, dict) else None


admin_bp = Blueprint("admin", __name__)

_BOOL_SETTING_KEYS = {
    "uploads_enabled",
    "s3_path_style",
    "ftp_tls",
    "allow_private_endpoints",
    "p2p_enabled",
    "p2p_force_relay",
    "collect_enabled",
    "cli_enabled",
    "mcp_enabled",
    "mcp_require_token",
    "mcp_allow_pickup",
    "webhook_enabled",
    "webhook_allow_private",
}

_INT_SETTING_KEYS = (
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
    "ftp_port",
    "sftp_port",
    "pickup_code_length",
)


@admin_bp.route("/api/admin/me")
def admin_me():
    setup = needs_setup()
    logged_in = False if setup else is_admin_authenticated()
    principal = auth_principal() if logged_in else {"kind": "anon", "scopes": frozenset()}
    out = {
        "logged_in": logged_in,
        "needs_setup": setup,
        "must_change_password": logged_in and get_setting("admin_must_change_password") == "1",
        "auth_kind": principal["kind"],
        "scopes": sorted(principal["scopes"]),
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
    data = json_dict()
    if data is None or not isinstance(data.get("password"), str):
        return jsonify({"error": "bad_params"}), 400
    pw = data["password"]  # L16: raw value, never stripped
    if len(pw) < 8:
        return jsonify({"error": "password_too_short"}), 400
    if pw == DEFAULT_ADMIN_PASSWORD:
        return jsonify({"error": "password_is_default"}), 400

    pw_hash = generate_password_hash(pw)
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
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
    data = json_dict()
    if data is None:
        return jsonify({"error": "bad_json"}), 400
    pw = data.get("password", "")
    if not isinstance(pw, str):
        return jsonify({"error": "bad_params"}), 400
    ip = get_client_ip()
    now = int(time.time())
    # M8: atomically reserve this attempt (placeholder fail row) under
    # BEGIN IMMEDIATE before the expensive password verify. Concurrent
    # attempts serialize on the count, so the 10/10min cap holds. The
    # placeholder is deleted on success and kept as the fail record
    # otherwise; a legitimate single login is unaffected.
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM login_fails WHERE ip = ? AND ts < ?", (ip, now - 600))
        fail_count = conn.execute(
            "SELECT COUNT(*) AS c FROM login_fails WHERE ip = ? AND ts >= ?",
            (ip, now - 600),
        ).fetchone()["c"]
        if fail_count >= 10:
            return jsonify({"error": "too_many_attempts"}), 429
        conn.execute("INSERT INTO login_fails (ip, ts) VALUES (?, ?)", (ip, now))
    stored_hash = get_setting("admin_password_hash")
    if pw and stored_hash and check_password_hash(stored_hash, pw):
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


def _validate_ice_servers(value):
    """M10: normalize a p2p_ice_servers setting value for storage.

    Accepts a comma/newline URL string, a JSON string, or a JSON list of
    URL strings / {urls, username, credential} objects. Returns the stored
    string (legacy comma form when every entry is a plain URL, JSON list
    otherwise) or None when invalid."""
    from fcb.routes.p2p import _ice_entry

    items = None
    if isinstance(value, list):
        items = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return ""
        if text.startswith("["):
            try:
                parsed = json.loads(text)
            except ValueError:
                return None
            if not isinstance(parsed, list):
                return None
            items = parsed
        else:
            items = [s.strip() for s in text.replace("\n", ",").split(",") if s.strip()]
    else:
        return None
    if len(items) > 10:
        return None
    entries = []
    for item in items:
        if isinstance(item, dict) and set(item) - {"urls", "username", "credential"}:
            return None
        entry = _ice_entry(item)
        if entry is None:
            return None
        if entry not in entries:
            entries.append(entry)
    if all(set(e) == {"urls"} and isinstance(e["urls"], str) for e in entries):
        return ",".join(e["urls"] for e in entries)
    return json.dumps(entries, ensure_ascii=False)


@admin_bp.route("/api/admin/settings", methods=["POST"])
@admin_required
def admin_settings_post():
    data = json_dict()
    if data is None:
        return jsonify({"error": "bad_json"}), 400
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
            parsed = strict_bool(value)
            if parsed is None:
                return jsonify({"error": "bad_bool", "field": key}), 400
            if target in editable and parsed:
                pairs[target] = ""
            continue
        if key not in editable:
            continue
        if key == "p2p_ice_servers":
            normalized = _validate_ice_servers(value)
            if normalized is None:
                return jsonify({"error": "bad_ice_server", "field": key}), 400
            pairs[key] = normalized
            continue
        if key in _BOOL_SETTING_KEYS:
            parsed = strict_bool(value)
            if parsed is None:
                return jsonify({"error": "bad_bool", "field": key}), 400
            pairs[key] = "1" if parsed else "0"
            continue
        if key in _INT_SETTING_KEYS:
            parsed = strict_int(value)
            if parsed is None:
                return jsonify({"error": "bad_number", "field": key}), 400
            pairs[key] = str(parsed)
            continue
        # Remaining settings are plain strings (L1: no list/dict/number
        # type confusion silently stringified into config).
        if value is None and key in SECRET_SETTING_KEYS:
            continue
        if not isinstance(value, str):
            return jsonify({"error": "bad_type", "field": key}), 400
        if key in SECRET_SETTING_KEYS and value == "":
            continue
        pairs[key] = value

    # Numeric range validations
    for key in _INT_SETTING_KEYS:
        if key in pairs and int(pairs[key]) < 0:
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
    for key in ("ftp_port", "sftp_port"):
        if key in pairs and not (1 <= int(pairs[key]) <= 65535):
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

    if "pickup_code_length" in pairs and not (6 <= int(pairs["pickup_code_length"]) <= 10):
        return jsonify({"error": "pickup_code_length_out_of_range"}), 400
    # Force-relay fails closed: relay policy without a TURN server would
    # make every P2P connection fail (or tempt a silent fallback to all).
    force_relay = pairs.get("p2p_force_relay", get_setting("p2p_force_relay")) == "1"
    if force_relay:
        ice_value = pairs.get("p2p_ice_servers", get_setting("p2p_ice_servers")) or ""
        if "turn:" not in ice_value and "turns:" not in ice_value:
            return jsonify({"error": "force_relay_requires_turn"}), 400

    set_settings(pairs)
    return jsonify({"ok": True})


_STORAGE_TEST_FIELDS = {
    "local": set(),
    "s3": {"s3_endpoint", "s3_bucket", "s3_region", "s3_access_key", "s3_secret_key",
           "s3_prefix", "s3_path_style", "s3_public_domain"},
    "webdav": {"webdav_url", "webdav_username", "webdav_password", "webdav_prefix"},
    "ftp": {"ftp_host", "ftp_port", "ftp_username", "ftp_password", "ftp_prefix", "ftp_tls"},
    "sftp": {"sftp_host", "sftp_port", "sftp_username", "sftp_password", "sftp_prefix", "sftp_host_key"},
}
_storage_test_lock = threading.Lock()


@admin_bp.route("/api/admin/storage/test", methods=["POST"])
@admin_required
def admin_storage_test():
    """L12: test the config in the request body when provided (unsaved
    form values), falling back to saved settings per-field. Blank secret
    fields mean "use the saved secret" (the form never echoes secrets)."""
    data = json_dict()
    if data is None:
        return jsonify({"error": "bad_json"}), 400
    backend = data.get("backend", "")
    if not isinstance(backend, str) or backend not in BACKENDS:
        return jsonify({"error": "bad_backend"}), 400
    provided = {}
    if isinstance(data.get("config"), dict):
        provided.update(data["config"])
    elif "config" in data and data["config"] is not None:
        return jsonify({"error": "bad_type", "field": "config"}), 400
    for key, value in data.items():
        if key not in ("backend", "config"):
            provided[key] = value

    allowed = _STORAGE_TEST_FIELDS[backend] | {"allow_private_endpoints"}
    overrides = {}
    for key, value in provided.items():
        if key not in allowed:
            continue
        if key in _BOOL_SETTING_KEYS:
            parsed = strict_bool(value)
            if parsed is None:
                return jsonify({"error": "bad_bool", "field": key}), 400
            overrides[key] = "1" if parsed else "0"
        elif key in ("ftp_port", "sftp_port"):
            parsed = strict_int(value)
            if parsed is None or not (1 <= parsed <= 65535):
                return jsonify({"error": "bad_number", "field": key}), 400
            overrides[key] = str(parsed)
        else:
            if value is None:
                continue
            if not isinstance(value, str):
                return jsonify({"error": "bad_type", "field": key}), 400
            if key in SECRET_SETTING_KEYS and value == "":
                continue  # blank secret -> saved value
            overrides[key] = value

    # Same SSRF validation as saving the settings.
    allow_private = overrides.get(
        "allow_private_endpoints", get_setting("allow_private_endpoints")
    ) == "1"
    for url_key in ("s3_endpoint", "webdav_url"):
        if overrides.get(url_key, "").strip():
            try:
                overrides[url_key] = validate_outbound_url(
                    overrides[url_key], allow_private=allow_private
                )
            except ValueError as exc:
                return jsonify({"error": "ssrf_blocked", "field": url_key, "detail": str(exc)}), 400
    for host_key in ("ftp_host", "sftp_host"):
        if overrides.get(host_key, "").strip():
            try:
                validate_outbound_host(overrides[host_key], allow_private=allow_private)
            except ValueError as exc:
                return jsonify({"error": "ssrf_blocked", "field": host_key, "detail": str(exc)}), 400
    if overrides.get("s3_public_domain"):
        try:
            overrides["s3_public_domain"] = validate_public_domain(overrides["s3_public_domain"])
        except ValueError as exc:
            return jsonify({"error": "bad_domain", "field": "s3_public_domain",
                            "detail": str(exc)}), 400

    if not overrides:
        ok, message = storage_test(backend)
        return jsonify({"ok": ok, "message": message, "tested": "saved"})

    params = inspect.signature(storage_test).parameters
    if "overrides" in params or "config" in params:
        kw = "overrides" if "overrides" in params else "config"
        ok, message = storage_test(backend, **{kw: overrides})
        return jsonify({"ok": ok, "message": message, "tested": "provided"})

    # storage_test reads settings directly: apply overrides temporarily
    # under a process lock and restore afterwards. Multi-worker caveat:
    # another worker could observe the override values during the probe
    # (seconds); they are admin-supplied values for the same backend.
    with _storage_test_lock:
        snapshot = get_settings()
        set_settings(overrides)
        try:
            ok, message = storage_test(backend)
        finally:
            set_settings({k: snapshot.get(k, "") for k in overrides})
    return jsonify({"ok": ok, "message": message, "tested": "provided"})


@admin_bp.route("/api/admin/webhook/test", methods=["POST"])
@admin_required
def admin_webhook_test():
    data = json_dict()
    if data is None:
        return jsonify({"error": "bad_json"}), 400
    for field in ("webhook_url", "webhook_format", "webhook_secret"):
        if field in data and data[field] is not None and not isinstance(data[field], str):
            return jsonify({"error": "bad_type", "field": field}), 400
    url = (data.get("webhook_url") or get_setting("webhook_url") or "").strip()
    fmt = data.get("webhook_format") or get_setting("webhook_format") or "auto"
    if fmt not in WEBHOOK_FORMATS:
        return jsonify({"error": "bad_webhook_format"}), 400
    secret = data.get("webhook_secret") or get_setting("webhook_secret") or ""
    if "webhook_allow_private" in data and data["webhook_allow_private"] is not None:
        allow_private = strict_bool(data["webhook_allow_private"])
        if allow_private is None:
            return jsonify({"error": "bad_bool", "field": "webhook_allow_private"}), 400
    else:
        allow_private = get_setting("webhook_allow_private") == "1"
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
    if not delete_item(code.upper()):  # M17
        return jsonify({"error": "delete_failed"}), 502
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
    if row and not delete_collect_box(row["id"]):  # M17
        return jsonify({"error": "delete_failed"}), 502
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
    if not delete_inbox(code):  # M17
        return jsonify({"error": "delete_failed"}), 502
    return jsonify({"ok": True})


@admin_bp.route("/api/admin/password", methods=["POST"])
@admin_required
def admin_password():
    data = json_dict()
    if data is None:
        return jsonify({"error": "bad_json"}), 400
    current = data.get("current", "")
    new = data.get("new", "")
    if not isinstance(current, str) or not isinstance(new, str):
        return jsonify({"error": "bad_params"}), 400
    # L16: raw values, never stripped (consistent with setup/login).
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
            # Password change revokes API Bearer tokens too (below).
            "admin_api_token_hash": "",
        }
    )
    revoke_all_api_tokens()
    if admin_session_ok():
        session["epoch"] = bump_admin_epoch()
        session["csrf"] = secrets.token_hex(16)
        return jsonify({"ok": True, "csrf_token": session["csrf"]})
    return jsonify({"ok": True})


@admin_bp.route("/api/admin/token", methods=["POST"])
@admin_required
def admin_api_token():
    """Generate/rotate or revoke the Bearer API token used by MCP and CLI admin access."""
    data = json_dict()
    if data is None:
        return jsonify({"error": "bad_json"}), 400
    action = data.get("action")
    if action is not None and action not in ("rotate", "revoke"):
        return jsonify({"error": "bad_action"}), 400
    if action == "revoke":
        set_settings({"admin_api_token_hash": ""})
        return jsonify({"ok": True, "revoked": True})
    raw_token = "fcb_" + secrets.token_urlsafe(32)
    set_settings({"admin_api_token_hash": hash_token(raw_token)})
    return jsonify({"ok": True, "token": raw_token})

# ---- Scoped API tokens ---------------------------------------------------- #
# Least-privilege tokens for MCP/CLI clients: a leaked mcp/cli token cannot
# rewrite settings, delete content, or mint new tokens. Management is
# session-only (a bearer token, even admin-scoped, cannot perpetuate
# itself); the legacy single admin token keeps working as scope "admin".

def _session_only():
    if not admin_session_ok():
        return jsonify({"error": "session_required"}), 403
    return None


@admin_bp.route("/api/admin/tokens", methods=["GET"])
@admin_required
def admin_tokens_list():
    err = _session_only()
    if err:
        return err
    with db() as conn:
        rows = conn.execute(
            "SELECT id, name, scopes, created_at, expires_at, revoked_at, last_used_at "
            "FROM api_tokens ORDER BY created_at DESC"
        ).fetchall()
    return jsonify({"tokens": [
        {
            "id": r["id"], "name": r["name"],
            "scopes": [s for s in (r["scopes"] or "").split(",") if s],
            "created_at": r["created_at"], "expires_at": r["expires_at"],
            "revoked_at": r["revoked_at"], "last_used_at": r["last_used_at"],
        } for r in rows
    ]})


@admin_bp.route("/api/admin/tokens", methods=["POST"])
@admin_required
def admin_tokens_create():
    err = _session_only()
    if err:
        return err
    data = json_dict()
    if data is None:
        return jsonify({"error": "bad_json"}), 400
    name = data.get("name")
    scopes = data.get("scopes")
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 64:
        return jsonify({"error": "bad_name"}), 400
    if (
        not isinstance(scopes, list) or not scopes
        or any(s not in TOKEN_SCOPES for s in scopes)
    ):
        return jsonify({"error": "bad_scopes"}), 400
    scopes = list(dict.fromkeys(scopes))
    expires_at = None
    days = data.get("expires_in_days")
    if days is not None:
        days = strict_int(days)
        if days is None or not (1 <= days <= 365):
            return jsonify({"error": "bad_expiry"}), 400
        expires_at = int(time.time()) + days * 86400
    raw = "fcb_" + secrets.token_urlsafe(32)
    token_id = secrets.token_hex(8)
    now = int(time.time())
    with db() as conn:
        live = conn.execute(
            "SELECT COUNT(*) AS c FROM api_tokens WHERE revoked_at IS NULL"
        ).fetchone()["c"]
        if live >= 50:
            return jsonify({"error": "too_many_tokens"}), 400
        conn.execute(
            "INSERT INTO api_tokens (id, name, token_hash, scopes, created_at, expires_at) "
            "VALUES (?,?,?,?,?,?)",
            (token_id, name.strip(), hash_token(raw), ",".join(scopes), now, expires_at),
        )
    return jsonify({
        "ok": True, "id": token_id, "name": name.strip(), "scopes": scopes,
        "expires_at": expires_at, "token": raw,
    })


@admin_bp.route("/api/admin/tokens/<token_id>", methods=["DELETE"])
@admin_required
def admin_tokens_revoke(token_id):
    err = _session_only()
    if err:
        return err
    with db() as conn:
        cur = conn.execute(
            "UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            (int(time.time()), token_id),
        )
    if cur.rowcount == 0:
        return jsonify({"error": "not_found"}), 404
    return jsonify({"ok": True, "revoked": True})
