# -*- coding: utf-8 -*-
"""Public pages, config, encrypted & plaintext upload/fetch routes (v0-v4 streaming E2EE)."""
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import time

from flask import Blueprint, Response, current_app, jsonify, request, send_from_directory, stream_with_context

from fcb.cleanup import delete_item
from fcb.config import (
    APP_VERSION,
    BACKENDS,
    CODE_ALPHABET,
    EXPIRY_OPTIONS,
    crypto_version,
    kdf_version,
    paths,
    strict_int,
)
from fcb.db import (
    db,
    effective_max_bytes,
    effective_max_files,
    effective_single_bytes,
    get_setting,
    new_code,
    setting_int,
)
from fcb.security import (
    build_content_disposition,
    client_ip_hash,
    disk_guard_error,
    issue_download_token,
    issue_upload_ticket,
    limits_error,
    pickup_blocked,
    pickup_failed,
    pickup_succeeded,
    session_type,
    storage_error_response,
    turnstile_error,
    validate_requested_code,
    verify_download_token,
)
from fcb.storage import (
    S3_MULTIPART_THRESHOLD,
    StorageError,
    is_legacy_predictable_key,
    rotate_key_async,
    s3_cfg,
    s3_head,
    s3_head_size,
    s3_object_key,
    s3_presign_url,
    s3_small,
    storage_delete,
    storage_save,
    storage_stream,
)

_log = logging.getLogger("filecodebox")
from fcb.webhooks import emit_webhook_event
from fcb.zip_stream import stream_zip_entries

public_bp = Blueprint("public", __name__)


class CodeTakenError(Exception):
    pass

UPLOAD_CHUNK_MAX = 10 * 1024 * 1024          # supports 8MiB + 16B GCM tag + 12B IV + safety
V3_PART_SIZE = 8 * 1024 * 1024 + 16          # 8 MiB plain + 16B GCM tag (R2/S3 >= 5 MiB)
MAX_DOWNLOADS_CAP = 10000


def _parse_max_downloads(raw_val, burn):
    if burn:
        return 1
    v = strict_int(raw_val if raw_val not in (None, "") else 0)
    if v is None:
        return 0
    return max(0, min(v, MAX_DOWNLOADS_CAP))


def get_item(code, include_burned=False):
    with db() as conn:
        row = conn.execute("SELECT * FROM items WHERE code = ?", (code,)).fetchone()
    if row is None:
        return None
    if row["expires"] <= int(time.time()):
        delete_item(code)
        return "expired"
    max_dl = int(row["max_downloads"] or 0)
    if not include_burned:
        if row["burn"] and row["downloads"] > 0:
            return None
        if max_dl > 0 and row["downloads"] >= max_dl:
            return None
    return row


def _atomic_consume_download(code, row, ttl=1800):
    """Atomically increment download counter, respecting burn & max_downloads."""
    max_dl = int(row["max_downloads"] or 0)
    effective_cap = 1 if row["burn"] else max_dl
    with db() as conn:
        if effective_cap > 0:
            cur = conn.execute(
                "UPDATE items SET downloads = downloads + 1 "
                "WHERE code = ? AND downloads < ?",
                (code, effective_cap),
            )
            if cur.rowcount == 0:
                return False, 0
            new_row = conn.execute(
                "SELECT downloads, expires FROM items WHERE code = ?", (code,)
            ).fetchone()
            downloads = new_row["downloads"]
            if downloads >= effective_cap:
                # Cap expiry to short transfer grace window so final download finishes cleanly
                conn.execute(
                    "UPDATE items SET expires = MIN(expires, ?) WHERE code = ?",
                    (int(time.time()) + ttl + 60, code),
                )
            return True, downloads
        conn.execute("UPDATE items SET downloads = downloads + 1 WHERE code = ?", (code,))
        new_row = conn.execute("SELECT downloads FROM items WHERE code = ?", (code,)).fetchone()
        return True, (new_row["downloads"] if new_row else 1)


def _store_and_insert(
    tmp_path,
    code,
    kind,
    size,
    expires_in,
    burn,
    kdf,
    ip_hash,
    *,
    max_downloads=0,
    encrypted=1,
    crypto_ver=0,
    meta=None,
):
    backend = get_setting("default_backend")
    if backend not in BACKENDS:
        backend = "local"
    storage_key = storage_save(backend, code, tmp_path, no_store=bool(burn) or kind == "text")
    now = int(time.time())
    max_dl = _parse_max_downloads(max_downloads, burn)
    try:
        with db() as conn:
            conn.execute(
                "INSERT INTO items "
                "(code, kind, size, created, expires, burn, backend, storage_key, ip_hash, kdf, encrypted, max_downloads, crypto_ver, meta)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    code,
                    kind,
                    size,
                    now,
                    now + expires_in,
                    1 if burn else 0,
                    backend,
                    storage_key,
                    ip_hash,
                    kdf,
                    1 if encrypted else 0,
                    max_dl,
                    crypto_ver,
                    json.dumps(meta, ensure_ascii=False) if meta is not None else None,
                ),
            )
    except sqlite3.IntegrityError:
        storage_delete(backend, storage_key)
        raise CodeTakenError("code_taken")
    emit_webhook_event(
        "share.created",
        {
            "code": code,
            "kind": kind,
            "size": size,
            "expires_at": now + expires_in,
            "encrypted": bool(encrypted),
            "burn": bool(burn),
            "max_downloads": max_dl,
        },
    )
    return {
        "code": code,
        "expires_at": now + expires_in,
        "size": size,
        "backend": backend,
        "max_downloads": max_dl,
    }


# ---- Static / PWA routes -------------------------------------------------- #
@public_bp.route("/sw.js")
def service_worker():
    resp = send_from_directory(current_app.static_folder, "sw.js", mimetype="application/javascript")
    resp.headers["Cache-Control"] = "no-cache"
    resp.headers["Service-Worker-Allowed"] = "/"
    return resp


@public_bp.route("/manifest.json")
def pwa_manifest():
    resp = send_from_directory(
        current_app.static_folder, "manifest.json", mimetype="application/manifest+json"
    )
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@public_bp.route("/robots.txt")
def robots():
    return current_app.response_class(
        "User-agent: *\nDisallow: /api/\nDisallow: /admin\nDisallow: /mcp\n",
        mimetype="text/plain",
    )


@public_bp.route("/")
def index():
    return send_from_directory(current_app.static_folder, "index.html")


@public_bp.route("/inbox/<code>")
@public_bp.route("/inbox/<code>/manage")
def inbox_page(code):
    return send_from_directory(current_app.static_folder, "index.html")


@public_bp.route("/admin")
def admin_page():
    return send_from_directory(current_app.static_folder, "admin.html")


@public_bp.route("/favicon.ico")
def favicon_ico():
    return send_from_directory(current_app.static_folder, "favicon.ico", mimetype="image/x-icon")


@public_bp.route("/favicon.svg")
def favicon_svg():
    return send_from_directory(current_app.static_folder, "favicon.svg", mimetype="image/svg+xml")


@public_bp.route("/apple-touch-icon.png")
def apple_touch_icon():
    return send_from_directory(current_app.static_folder, "apple-touch-icon.png")


@public_bp.route("/api/health")
def health():
    try:
        with db() as conn:
            conn.execute("SELECT 1").fetchone()
        if not os.path.isdir(paths.tmp_dir) or not os.access(paths.tmp_dir, os.W_OK):
            return jsonify({"ok": False, "error": "storage_unwritable"}), 503
    except Exception:
        return jsonify({"ok": False, "error": "db_unavailable"}), 503
    return jsonify({"ok": True, "version": APP_VERSION})


@public_bp.route("/api/config")
def public_config():
    ice_raw = get_setting("p2p_ice_servers") or ""
    ice_servers = [s.strip() for s in ice_raw.split(",") if s.strip()]
    return jsonify(
        {
            "uploads_enabled": get_setting("uploads_enabled") == "1",
            "max_file_size_mb": effective_max_bytes() // (1024 * 1024),
            "max_file_bytes": effective_max_bytes(),
            "max_single_bytes": effective_single_bytes(),
            "max_files": effective_max_files(),
            "max_text_chars": setting_int("max_text_chars", 200000),
            "expiry_options": sorted(EXPIRY_OPTIONS),
            "turnstile_site_key": (
                get_setting("turnstile_site_key") if get_setting("turnstile_secret_key") else ""
            ),
            "turnstile_appearance": get_setting("turnstile_appearance") or "interaction-only",
            "donate_wechat_qr": get_setting("donate_wechat_qr") or "",
            "donate_alipay_qr": get_setting("donate_alipay_qr") or "",
            "p2p_enabled": get_setting("p2p_enabled") == "1",
            "p2p_ice_servers": ice_servers,
            "collect_enabled": get_setting("collect_enabled") == "1",
            "inbox_enabled": True,
            "cli_enabled": get_setting("cli_enabled") == "1",
            "mcp_enabled": get_setting("mcp_enabled") == "1",
            "default_backend": get_setting("default_backend") or "local",
        }
    )


# ---- Single-shot legacy upload -------------------------------------------- #
@public_bp.route("/api/upload", methods=["POST"])
def upload():
    """Legacy single-shot upload. Turnstile/ticket is checked BEFORE the
    code-occupancy lookup so this cannot be used as a code-existence
    oracle; quota checks match the chunked/direct paths."""
    if get_setting("uploads_enabled") != "1":
        return jsonify({"error": "uploads_disabled"}), 403
    blob = request.files.get("blob")
    if blob is None:
        return jsonify({"error": "missing_blob"}), 400
    kind = request.form.get("kind", "")
    if kind not in ("file", "text"):
        return jsonify({"error": "bad_kind"}), 400
    expires_in = strict_int(request.form.get("expires_in", "86400"))
    if expires_in not in EXPIRY_OPTIONS:
        return jsonify({"error": "bad_expiry"}), 400
    burn = 1 if request.form.get("burn") == "1" else 0
    max_downloads = _parse_max_downloads(request.form.get("max_downloads"), burn)
    kdf = kdf_version(request.form.get("kdf"))
    if kdf is None:
        return jsonify({"error": "bad_kdf"}), 400
    requested_code = (request.form.get("code") or "").strip().upper()
    if requested_code and (
        len(requested_code) != 6 or any(c not in CODE_ALPHABET for c in requested_code)
    ):
        return jsonify({"error": "bad_code"}), 400
    err = turnstile_error(
        request.form.get("cf_turnstile_response", ""), request.form.get("upload_ticket", "")
    )
    if err:
        return err
    if requested_code:
        err = validate_requested_code(requested_code)
        if err:
            return err
    ip_hash = client_ip_hash()
    declared = request.content_length or 0
    err = limits_error(kind, max(0, declared - 8192) or None, ip_hash)
    if err:
        return err

    max_bytes = effective_max_bytes()
    if kind == "text":
        max_bytes = min(max_bytes, setting_int("max_text_chars", 200000) * 3 + 4096)
    if kind == "file":
        max_bytes = min(max_bytes, effective_single_bytes() + 16 * 1024 * 1024)

    tmp_path = os.path.join(paths.tmp_dir, secrets.token_hex(8) + ".part")
    size = 0
    try:
        with open(tmp_path, "wb") as out:
            while True:
                chunk = blob.stream.read(1024 * 256)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    return jsonify({"error": "too_large"}), 413
                out.write(chunk)
        if size == 0:
            return jsonify({"error": "empty"}), 400
        err = limits_error(kind, size, ip_hash, already_on_disk=size)
        if err:
            return err
        if requested_code:
            err = validate_requested_code(requested_code)
            if err:
                return err
        code = requested_code or new_code()
        try:
            result = _store_and_insert(
                tmp_path, code, kind, size, expires_in, burn, kdf, ip_hash,
                max_downloads=max_downloads,
            )
        except CodeTakenError:
            return jsonify({"error": "code_taken"}), 409
        except StorageError as e:
            return storage_error_response(e)
        return jsonify(result)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


# ---- Chunked single-blob upload (legacy + text fallback) ------------------ #
def _session_dir(upload_id, prefix="up-"):
    if not upload_id or not re.fullmatch(r"[a-f0-9]{16}", upload_id):
        return None
    return os.path.join(paths.tmp_dir, prefix + upload_id)


def _load_session(upload_id, prefix="up-"):
    sdir = _session_dir(upload_id, prefix=prefix)
    if not sdir or not os.path.isdir(sdir):
        return None, None
    try:
        with open(os.path.join(sdir, "meta.json"), encoding="utf-8") as fh:
            return sdir, json.load(fh)
    except (OSError, ValueError):
        return None, None


@public_bp.route("/api/upload/init", methods=["POST"])
def upload_init():
    data = request.get_json(silent=True) or {}
    kind = data.get("kind", "")
    if kind not in ("file", "text"):
        return jsonify({"error": "bad_kind"}), 400
    expires_in = strict_int(data.get("expires_in", 86400))
    total_size = strict_int(data.get("total_size", 0))
    chunks = strict_int(data.get("chunks", 0))
    if expires_in is None or total_size is None or chunks is None:
        return jsonify({"error": "bad_params"}), 400
    if expires_in not in EXPIRY_OPTIONS:
        return jsonify({"error": "bad_expiry"}), 400
    if total_size <= 0 or not (1 <= chunks <= 3000):
        return jsonify({"error": "bad_params"}), 400
    if kind == "file" and total_size > effective_single_bytes() + 16 * 1024 * 1024 \
            and total_size > effective_max_bytes():
        return jsonify({"error": "too_large"}), 413
    kdf = kdf_version(data.get("kdf"))
    if kdf is None:
        return jsonify({"error": "bad_kdf"}), 400
    requested_code = (data.get("code") or "").strip().upper() if isinstance(data.get("code"), str) else ""
    if data.get("code") and not requested_code:
        return jsonify({"error": "bad_code"}), 400
    if requested_code and (
        len(requested_code) != 6 or any(c not in CODE_ALPHABET for c in requested_code)
    ):
        return jsonify({"error": "bad_code"}), 400
    err = turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
    if err:
        return err
    if requested_code:
        err = validate_requested_code(requested_code)
        if err:
            return err
    ip_hash = client_ip_hash()
    err = limits_error(kind, total_size, ip_hash)
    if err:
        return err
    burn = 1 if data.get("burn") else 0
    max_downloads = _parse_max_downloads(data.get("max_downloads"), burn)
    upload_id = secrets.token_hex(8)
    sdir = _session_dir(upload_id)
    os.makedirs(sdir, exist_ok=True)
    meta = {
        "type": "chunked",
        "kind": kind,
        "expires_in": expires_in,
        "burn": burn,
        "max_downloads": max_downloads,
        "code": requested_code,
        "kdf": kdf,
        "total_size": total_size,
        "chunks": chunks,
        "ip_hash": ip_hash,
        "created": int(time.time()),
    }
    with open(os.path.join(sdir, "meta.json"), "w", encoding="utf-8") as fh:
        json.dump(meta, fh)
    return jsonify({"upload_id": upload_id, "upload_ticket": issue_upload_ticket()})


@public_bp.route("/api/upload/part", methods=["POST"])
def upload_part():
    upload_id = request.form.get("upload_id", "")
    sdir, meta = _load_session(upload_id)
    if meta is None or session_type(meta) != "chunked":
        return jsonify({"error": "no_session"}), 404
    index = strict_int(request.form.get("index", "-1"))
    if index is None:
        return jsonify({"error": "bad_index"}), 400
    if not (0 <= index < meta["chunks"]):
        return jsonify({"error": "bad_index"}), 400
    chunk = request.files.get("chunk")
    if chunk is None:
        return jsonify({"error": "missing_chunk"}), 400
    path = os.path.join(sdir, f"part-{index:05d}")
    size = 0
    try:
        with open(path, "wb") as out:
            while True:
                data = chunk.stream.read(1024 * 256)
                if not data:
                    break
                size += len(data)
                if size > UPLOAD_CHUNK_MAX:
                    out.close()
                    os.remove(path)
                    return jsonify({"error": "chunk_too_large"}), 413
                out.write(data)
        part_names = [n for n in os.listdir(sdir) if n.startswith("part-")]
        received_bytes = 0
        for n in part_names:
            try:
                received_bytes += os.path.getsize(os.path.join(sdir, n))
            except OSError:
                pass
    except FileNotFoundError:
        return jsonify({"error": "no_session"}), 404
    if received_bytes > meta["total_size"]:
        shutil.rmtree(sdir, ignore_errors=True)
        return jsonify({"error": "too_large"}), 413
    return jsonify({"ok": True, "received": len(part_names)})


@public_bp.route("/api/upload/complete", methods=["POST"])
def upload_complete():
    data = request.get_json(silent=True) or {}
    upload_id = data.get("upload_id", "")
    sdir, meta = _load_session(upload_id)
    if meta is None or session_type(meta) != "chunked":
        return jsonify({"error": "no_session"}), 404
    parts = []
    for i in range(meta["chunks"]):
        p = os.path.join(sdir, f"part-{i:05d}")
        if not os.path.exists(p):
            return jsonify({"error": "missing_parts"}), 400
        parts.append(p)
    tmp_path = os.path.join(paths.tmp_dir, secrets.token_hex(8) + ".part")
    size = 0
    try:
        with open(tmp_path, "wb") as out:
            for p in parts:
                with open(p, "rb") as fh:
                    while True:
                        buf = fh.read(1024 * 256)
                        if not buf:
                            break
                        size += len(buf)
                        out.write(buf)
        if size != meta["total_size"]:
            return jsonify({"error": "size_mismatch"}), 400
        err = limits_error(
            meta["kind"], size, meta["ip_hash"], already_on_disk=size, exclude_inflight=1
        )
        if err:
            return err
        code = meta["code"] or new_code()
        if meta["code"]:
            err = validate_requested_code(meta["code"])
            if err:
                return err
        result = _store_and_insert(
            tmp_path,
            code,
            meta["kind"],
            size,
            meta["expires_in"],
            meta["burn"],
            meta["kdf"],
            meta["ip_hash"],
            max_downloads=meta.get("max_downloads", 0),
        )
        return jsonify(result)
    except CodeTakenError:
        return jsonify({"error": "code_taken"}), 409
    except StorageError as e:
        return storage_error_response(e)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        shutil.rmtree(sdir, ignore_errors=True)


@public_bp.route("/api/upload/abort", methods=["POST"])
def upload_abort():
    data = request.get_json(silent=True) or {}
    sdir = _session_dir(data.get("upload_id", ""))
    if sdir:
        shutil.rmtree(sdir, ignore_errors=True)
    return jsonify({"ok": True})


# ---- NEW: Server-side v3/v4 streaming multi-file E2EE for ALL backends ---- #
@public_bp.route("/api/upload/v3/init", methods=["POST"])
def upload_v3_init():
    """Chunked per-file streaming E2EE upload for local/WebDAV/FTP/SFTP (no 500MB cap)."""
    data = request.get_json(silent=True) or {}
    expires_in = strict_int(data.get("expires_in", 86400))
    raw_sizes = data.get("sizes")
    raw_parts = data.get("parts")
    if expires_in is None or not isinstance(raw_sizes, list) or not isinstance(raw_parts, list):
        return jsonify({"error": "bad_params"}), 400
    sizes = [strict_int(x) for x in raw_sizes]
    part_counts = [strict_int(x) for x in raw_parts]
    if any(x is None for x in sizes + part_counts):
        return jsonify({"error": "bad_params"}), 400
    if expires_in not in EXPIRY_OPTIONS or not (1 <= len(sizes) <= effective_max_files()):
        return jsonify({"error": "bad_params"}), 400
    if len(part_counts) != len(sizes):
        return jsonify({"error": "bad_params"}), 400
    if any(sz <= 0 or sz > effective_single_bytes() + 32 * 1024 * 1024 for sz in sizes):
        return jsonify({"error": "too_large"}), 413
    if any(not (1 <= pc <= 4000) for pc in part_counts):
        return jsonify({"error": "bad_params"}), 400
    total = sum(sizes)
    kdf = kdf_version(data.get("kdf", 2))
    if kdf is None:
        return jsonify({"error": "bad_kdf"}), 400
    cver = crypto_version(data.get("crypto_ver", 4), default=4)
    if cver is None or cver == 0:
        return jsonify({"error": "bad_crypto_ver"}), 400
    requested_code = (data.get("code") or "").strip().upper() if isinstance(data.get("code"), str) else ""
    if data.get("code") and not requested_code:
        return jsonify({"error": "bad_code"}), 400
    if requested_code and (
        len(requested_code) != 6 or any(c not in CODE_ALPHABET for c in requested_code)
    ):
        return jsonify({"error": "bad_code"}), 400
    err = turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
    if err:
        return err
    if requested_code:
        err = validate_requested_code(requested_code)
        if err:
            return err
    ip_hash = client_ip_hash()
    err = limits_error("file", total, ip_hash)
    if err:
        return err
    burn = 1 if data.get("burn") else 0
    max_downloads = _parse_max_downloads(data.get("max_downloads"), burn)
    upload_id = secrets.token_hex(8)
    sdir = _session_dir(upload_id, prefix="up3-")
    os.makedirs(sdir, exist_ok=True)
    meta = {
        "type": "chunked3",
        "code": requested_code,
        "expires_in": expires_in,
        "burn": burn,
        "max_downloads": max_downloads,
        "kdf": kdf,
        "crypto_ver": cver,
        "sizes": sizes,
        "parts": part_counts,
        "total_size": total,
        "ip_hash": ip_hash,
        "created": int(time.time()),
    }
    with open(os.path.join(sdir, "meta.json"), "w", encoding="utf-8") as fh:
        json.dump(meta, fh)
    return jsonify({"upload_id": upload_id, "upload_ticket": issue_upload_ticket()})


@public_bp.route("/api/upload/v3/part", methods=["POST"])
def upload_v3_part():
    upload_id = request.form.get("upload_id", "")
    sdir, meta = _load_session(upload_id, prefix="up3-")
    if meta is None or session_type(meta) != "chunked3":
        return jsonify({"error": "no_session"}), 404
    fi = strict_int(request.form.get("file_index", "-1"))
    pi = strict_int(request.form.get("part_index", "-1"))
    if fi is None or pi is None:
        return jsonify({"error": "bad_index"}), 400
    if not (0 <= fi < len(meta["sizes"])) or not (0 <= pi < meta["parts"][fi]):
        return jsonify({"error": "bad_index"}), 400
    chunk = request.files.get("chunk")
    if chunk is None:
        return jsonify({"error": "missing_chunk"}), 400
    part_path = os.path.join(sdir, f"f{fi:03d}-p{pi:05d}")
    size = 0
    try:
        with open(part_path, "wb") as out:
            while True:
                buf = chunk.stream.read(1024 * 256)
                if not buf:
                    break
                size += len(buf)
                if size > UPLOAD_CHUNK_MAX:
                    out.close()
                    os.remove(part_path)
                    return jsonify({"error": "chunk_too_large"}), 413
                out.write(buf)
        # Guard disk usage against oversized aggregate parts
        received = 0
        for name in os.listdir(sdir):
            if name.startswith("f"):
                try:
                    received += os.path.getsize(os.path.join(sdir, name))
                except OSError:
                    pass
    except FileNotFoundError:
        return jsonify({"error": "no_session"}), 404
    if received > meta["total_size"]:
        shutil.rmtree(sdir, ignore_errors=True)
        return jsonify({"error": "too_large"}), 413
    return jsonify({"ok": True})


@public_bp.route("/api/upload/v3/complete", methods=["POST"])
def upload_v3_complete():
    data = request.get_json(silent=True) or {}
    upload_id = data.get("upload_id", "")
    sdir, meta = _load_session(upload_id, prefix="up3-")
    if meta is None or session_type(meta) != "chunked3":
        return jsonify({"error": "no_session"}), 404

    # Verify all parts exist first
    for fi, pc in enumerate(meta["parts"]):
        for pi in range(pc):
            if not os.path.exists(os.path.join(sdir, f"f{fi:03d}-p{pi:05d}")):
                return jsonify({"error": "missing_parts"}), 400

    backend = get_setting("default_backend")
    if backend not in BACKENDS:
        backend = "local"
    code = meta["code"] or new_code()
    if meta["code"]:
        err = validate_requested_code(meta["code"])
        if err:
            shutil.rmtree(sdir, ignore_errors=True)
            return err

    err = limits_error(
        "file", meta["total_size"], meta["ip_hash"],
        already_on_disk=meta["total_size"], exclude_inflight=1,
    )
    if err:
        shutil.rmtree(sdir, ignore_errors=True)
        return err

    saved_files = []
    try:
        for fi, (expected_sz, pc) in enumerate(zip(meta["sizes"], meta["parts"])):
            tmp_file = os.path.join(paths.tmp_dir, f"v3-{secrets.token_hex(8)}-{fi}.part")
            written = 0
            try:
                with open(tmp_file, "wb") as out:
                    for pi in range(pc):
                        p = os.path.join(sdir, f"f{fi:03d}-p{pi:05d}")
                        with open(p, "rb") as fh:
                            while True:
                                buf = fh.read(1024 * 256)
                                if not buf:
                                    break
                                written += len(buf)
                                out.write(buf)
                        try:
                            os.remove(p)
                        except OSError:
                            pass
                if written != expected_sz:
                    raise ValueError("size_mismatch")
                key = storage_save(
                    backend, code, tmp_file, suffix=str(fi), no_store=bool(meta["burn"])
                )
                saved_files.append({"key": key, "size": written})
            finally:
                if os.path.exists(tmp_file):
                    try:
                        os.remove(tmp_file)
                    except OSError:
                        pass

        now = int(time.time())
        manifest = json.dumps(saved_files)
        max_dl = _parse_max_downloads(meta.get("max_downloads", 0), meta["burn"])
        with db() as conn:
            conn.execute(
                "INSERT INTO items "
                "(code, kind, size, created, expires, burn, backend, storage_key, ip_hash, kdf, files, encrypted, max_downloads, crypto_ver)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    code,
                    "file",
                    meta["total_size"],
                    now,
                    now + meta["expires_in"],
                    meta["burn"],
                    backend,
                    saved_files[0]["key"],
                    meta["ip_hash"],
                    meta["kdf"],
                    manifest,
                    1,
                    max_dl,
                    meta.get("crypto_ver", 4),
                ),
            )
        emit_webhook_event(
            "share.created",
            {
                "code": code,
                "kind": "file",
                "size": meta["total_size"],
                "file_count": len(saved_files),
                "expires_at": now + meta["expires_in"],
                "encrypted": True,
                "burn": bool(meta["burn"]),
                "max_downloads": max_dl,
            },
        )
        return jsonify(
            {
                "code": code,
                "expires_at": now + meta["expires_in"],
                "size": meta["total_size"],
                "backend": backend,
                "max_downloads": max_dl,
            }
        )
    except sqlite3.IntegrityError:
        for sf in saved_files:
            storage_delete(backend, sf["key"])
        return jsonify({"error": "code_taken"}), 409
    except ValueError:
        for sf in saved_files:
            storage_delete(backend, sf["key"])
        return jsonify({"error": "size_mismatch"}), 400
    except StorageError as e:
        for sf in saved_files:
            storage_delete(backend, sf["key"])
        return storage_error_response(e)
    finally:
        shutil.rmtree(sdir, ignore_errors=True)


@public_bp.route("/api/upload/v3/abort", methods=["POST"])
def upload_v3_abort():
    data = request.get_json(silent=True) or {}
    sdir = _session_dir(data.get("upload_id", ""), prefix="up3-")
    if sdir:
        shutil.rmtree(sdir, ignore_errors=True)
    return jsonify({"ok": True})


# ---- Direct S3/R2 single-blob & v3/v4 multi-file presigned uploads -------- #
def direct_meta_path(session_id):
    if not session_id or not isinstance(session_id, str) or not re.fullmatch(r"[a-f0-9]{16}", session_id):
        return None
    return os.path.join(paths.tmp_dir, "dup-" + session_id + ".json")


def load_direct_session(session_id, expect_type):
    """Load a dup- session and enforce its type: an inbox session cannot
    call direct complete, a direct3 session cannot call direct, etc."""
    mpath = direct_meta_path(session_id)
    if not mpath or not os.path.exists(mpath):
        return None, None
    try:
        with open(mpath, encoding="utf-8") as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        return None, None
    if not isinstance(meta, dict) or session_type(meta) != expect_type:
        return mpath, "bad_type"
    return mpath, meta


def remove_meta(mpath):
    try:
        os.remove(mpath)
    except OSError:
        pass


def abort_multipart(cfg, key, upload_id):
    if upload_id:
        try:
            s3_small(cfg, "DELETE", key, query={"uploadId": upload_id})
        except Exception as e:
            _log.warning("abort multipart %s failed: %s", key, e)


def complete_multipart(cfg, key, upload_id, etags, num_parts):
    """Validate etags and complete. Returns error response or None;
    raises StorageError. Caller keeps the session on validation errors."""
    if not isinstance(etags, list) or len(etags) != num_parts:
        return jsonify({"error": "missing_parts"}), 400
    xml_parts = ["<CompleteMultipartUpload>"]
    for idx, etag in enumerate(etags, 1):
        clean = str(etag).strip().strip('"')
        if not re.fullmatch(r"[A-Za-z0-9._-]+", clean):
            return jsonify({"error": "bad_etag"}), 400
        xml_parts.append(f'<Part><PartNumber>{idx}</PartNumber><ETag>"{clean}"</ETag></Part>')
    xml_parts.append("</CompleteMultipartUpload>")
    _h, body = s3_small(
        cfg, "POST", key, query={"uploadId": upload_id}, data="".join(xml_parts).encode()
    )
    if b"<Error>" in body:
        raise StorageError("multipart complete error body")
    return None


def part_len(total_size, part_size, index1):
    start = (index1 - 1) * part_size
    return max(0, min(part_size, total_size - start))


def _repoint_item_key(code, old_key, new_key):
    """Async-rotation callback: repoint item record/manifest to new key."""
    with db() as conn:
        row = conn.execute(
            "SELECT storage_key, files FROM items WHERE code = ?", (code,)
        ).fetchone()
        if row is None:
            # Item already deleted/burned: drop the rotated copy.
            storage_delete("s3", new_key)
            return
        if row["files"]:
            try:
                manifest = json.loads(row["files"])
            except Exception:
                manifest = []
            changed = False
            for entry in manifest:
                if entry.get("key") == old_key:
                    entry["key"] = new_key
                    changed = True
            if changed:
                conn.execute(
                    "UPDATE items SET files = ?, storage_key = CASE WHEN storage_key = ? "
                    "THEN ? ELSE storage_key END WHERE code = ?",
                    (json.dumps(manifest), old_key, new_key, code),
                )
                return
        conn.execute(
            "UPDATE items SET storage_key = ? WHERE code = ? AND storage_key = ?",
            (new_key, code, old_key),
        )


@public_bp.route("/api/upload/direct/init", methods=["POST"])
def upload_direct_init():
    if get_setting("default_backend") != "s3":
        return jsonify({"direct": False})
    cfg = s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return jsonify({"direct": False})
    data = request.get_json(silent=True) or {}
    kind = data.get("kind", "")
    if kind not in ("file", "text"):
        return jsonify({"error": "bad_kind"}), 400
    expires_in = strict_int(data.get("expires_in", 86400))
    total_size = strict_int(data.get("total_size", 0))
    if expires_in is None or total_size is None:
        return jsonify({"error": "bad_params"}), 400
    if expires_in not in EXPIRY_OPTIONS or total_size <= 0:
        return jsonify({"error": "bad_params"}), 400
    if kind == "file" and total_size > effective_single_bytes() + 16 * 1024 * 1024 \
            and total_size > effective_max_bytes():
        return jsonify({"error": "too_large"}), 413
    kdf = kdf_version(data.get("kdf"))
    if kdf is None:
        return jsonify({"error": "bad_kdf"}), 400
    requested_code = (data.get("code") or "").strip().upper() if isinstance(data.get("code"), str) else ""
    if data.get("code") and not requested_code:
        return jsonify({"error": "bad_code"}), 400
    if requested_code and (
        len(requested_code) != 6 or any(c not in CODE_ALPHABET for c in requested_code)
    ):
        return jsonify({"error": "bad_code"}), 400
    err = turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
    if err:
        return err
    if requested_code:
        err = validate_requested_code(requested_code)
        if err:
            return err
    ip_hash = client_ip_hash()
    err = limits_error(kind, total_size, ip_hash, spool=False)
    if err:
        return err
    burn = 1 if data.get("burn") else 0
    max_downloads = _parse_max_downloads(data.get("max_downloads"), burn)
    code = requested_code or new_code()
    key = s3_object_key(cfg, code)
    session_id = secrets.token_hex(8)
    no_store = bool(burn) or kind == "text"
    try:
        if total_size <= S3_MULTIPART_THRESHOLD:
            put_url = s3_presign_url(
                cfg, "PUT", key, expires=900, content_length=total_size,
                object_cache_control="no-store" if no_store else None,
            )
            meta = {
                "type": "direct", "code": code, "key": key, "kind": kind,
                "total_size": total_size, "expires_in": expires_in, "burn": burn,
                "max_downloads": max_downloads, "kdf": kdf, "ip_hash": ip_hash,
                "multipart": False, "s3_upload_id": "", "created": int(time.time()),
            }
            with open(direct_meta_path(session_id), "w", encoding="utf-8") as fh:
                json.dump(meta, fh)
            out = {
                "direct": True, "session_id": session_id,
                "upload_ticket": issue_upload_ticket(), "multipart": False, "url": put_url,
            }
            if no_store:
                out["cache_control"] = "no-store"
            return jsonify(out)
        part_size = max(8 * 1024 * 1024, (total_size + 999) // 1000)
        num_parts = (total_size + part_size - 1) // part_size
        _h, body = s3_small(
            cfg, "POST", key, query={"uploads": ""},
            extra={"Cache-Control": "no-store"} if no_store else None,
        )
        m = re.search(rb"<UploadId>([^<]+)</UploadId>", body)
        if not m:
            return jsonify({"direct": False})
        s3_uid = m.group(1).decode()
        urls = [
            s3_presign_url(
                cfg, "PUT", key, expires=1800,
                query={"partNumber": str(i), "uploadId": s3_uid},
                content_length=part_len(total_size, part_size, i),
            )
            for i in range(1, num_parts + 1)
        ]
        meta = {
            "type": "direct", "code": code, "key": key, "kind": kind,
            "total_size": total_size, "expires_in": expires_in, "burn": burn,
            "max_downloads": max_downloads, "kdf": kdf, "ip_hash": ip_hash,
            "multipart": True, "s3_upload_id": s3_uid, "num_parts": num_parts,
            "part_size": part_size, "created": int(time.time()),
        }
        with open(direct_meta_path(session_id), "w", encoding="utf-8") as fh:
            json.dump(meta, fh)
        return jsonify({
            "direct": True, "session_id": session_id,
            "upload_ticket": issue_upload_ticket(), "multipart": True,
            "part_size": part_size, "urls": urls,
        })
    except StorageError as e:
        _log.warning("direct init storage error: %s", e)
        return jsonify({"direct": False})


@public_bp.route("/api/upload/direct/complete", methods=["POST"])
def upload_direct_complete():
    data = request.get_json(silent=True) or {}
    mpath, meta = load_direct_session(data.get("session_id", ""), "direct")
    if meta is None:
        return jsonify({"error": "no_session"}), 404
    if meta == "bad_type":
        return jsonify({"error": "bad_session"}), 400
    cfg = s3_cfg()
    completed = False
    started = time.time()
    _complete_t0 = time.monotonic()
    _mp_ms = 0
    _head_ms = 0
    try:
        if meta["multipart"]:
            _t = time.monotonic()
            err = complete_multipart(
                cfg, meta["key"], meta["s3_upload_id"], data.get("etags"), meta.get("num_parts")
            )
            _mp_ms = int((time.monotonic() - _t) * 1000)
            if err:
                return err  # session kept: client may retry with fixed etags
        completed = True
        _t = time.monotonic()
        actual_size, _etag = s3_head(cfg, meta["key"])
        _head_ms = int((time.monotonic() - _t) * 1000)
        if actual_size != meta["total_size"]:
            storage_delete("s3", meta["key"])
            remove_meta(mpath)
            return jsonify({"error": "size_mismatch"}), 400
        err = limits_error(
            meta["kind"], actual_size, meta["ip_hash"], spool=False, exclude_inflight=1
        )
        if err:
            storage_delete("s3", meta["key"])
            remove_meta(mpath)
            return err
        err = validate_requested_code(meta["code"])
        if err:
            storage_delete("s3", meta["key"])
            remove_meta(mpath)
            return err
        code = meta["code"]
        old_key = meta["key"]
        now = int(time.time())
        max_dl = _parse_max_downloads(meta.get("max_downloads", 0), meta["burn"])
        try:
            with db() as conn:
                conn.execute(
                    "INSERT INTO items "
                    "(code, kind, size, created, expires, burn, backend, storage_key, ip_hash, kdf, encrypted, max_downloads)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (code, meta["kind"], actual_size, now, now + meta["expires_in"],
                     meta["burn"], "s3", old_key, meta["ip_hash"], meta["kdf"], 1, max_dl),
                )
        except Exception:
            storage_delete("s3", old_key)
            raise
        # Rotate off the presigned-PUT key AFTER insert (async callback
        # repoints the row); large objects rotate in background so the
        # code is issued without waiting on a server-side copy.
        _t0 = time.monotonic()
        final_key = rotate_key_async(
            cfg, old_key, actual_size,
            no_store=bool(meta.get("burn")) or meta["kind"] == "text",
            on_rotated=lambda nk, c=code, ok=old_key: _repoint_item_key(c, ok, nk),
            multipart=bool(meta.get("multipart")),
        )
        _log.info("direct complete size=%d parts=%s multipart_complete_ms=%d "
                  "head_ms=%d rotate_ms=%d total_ms=%d",
                  actual_size, meta.get("num_parts") or 1, _mp_ms, _head_ms,
                  int((time.monotonic() - _t0) * 1000),
                  int((time.monotonic() - _complete_t0) * 1000))
        if final_key != old_key:
            _repoint_item_key(code, old_key, final_key)
        emit_webhook_event("share.created", {
            "code": code, "kind": meta["kind"], "size": actual_size,
            "expires_at": now + meta["expires_in"], "encrypted": True,
            "burn": bool(meta["burn"]), "max_downloads": max_dl,
        })
        remove_meta(mpath)
        _log.info("direct complete done size=%d elapsed=%.2fs", actual_size, time.time() - started)
        return jsonify({
            "code": code, "expires_at": now + meta["expires_in"],
            "size": actual_size, "backend": "s3", "max_downloads": max_dl,
        })
    except sqlite3.IntegrityError:
        storage_delete("s3", meta["key"])
        remove_meta(mpath)
        return jsonify({"error": "code_taken"}), 409
    except (StorageError, FileNotFoundError) as e:
        if completed:
            storage_delete("s3", meta["key"])
        else:
            abort_multipart(cfg, meta["key"], meta.get("s3_upload_id"))
        remove_meta(mpath)
        return storage_error_response(e)


@public_bp.route("/api/upload/direct/abort", methods=["POST"])
def upload_direct_abort():
    data = request.get_json(silent=True) or {}
    mpath, meta = load_direct_session(data.get("session_id", ""), "direct")
    if isinstance(meta, dict):
        cfg = s3_cfg()
        if meta.get("multipart"):
            abort_multipart(cfg, meta["key"], meta.get("s3_upload_id"))
        storage_delete("s3", meta["key"])
        remove_meta(mpath)
    return jsonify({"ok": True})


@public_bp.route("/api/upload/direct3/init", methods=["POST"])
def upload_direct3_init():
    if get_setting("default_backend") != "s3":
        return jsonify({"direct": False})
    cfg = s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return jsonify({"direct": False})
    data = request.get_json(silent=True) or {}
    expires_in = strict_int(data.get("expires_in", 86400))
    raw_sizes = data.get("sizes")
    if expires_in is None or not isinstance(raw_sizes, list):
        return jsonify({"error": "bad_params"}), 400
    sizes = [strict_int(x) for x in raw_sizes]
    if any(sz is None for sz in sizes):
        return jsonify({"error": "bad_params"}), 400
    if expires_in not in EXPIRY_OPTIONS or not (1 <= len(sizes) <= effective_max_files()):
        return jsonify({"error": "bad_params"}), 400
    if any(sz <= 0 or sz > effective_single_bytes() + 32 * 1024 * 1024 for sz in sizes):
        return jsonify({"error": "too_large"}), 413
    total = sum(sizes)
    kdf = kdf_version(data.get("kdf"))
    if kdf is None:
        return jsonify({"error": "bad_kdf"}), 400
    cver = crypto_version(data.get("crypto_ver", 3), default=3)
    if cver is None or cver == 0:
        return jsonify({"error": "bad_crypto_ver"}), 400
    requested_code = (data.get("code") or "").strip().upper() if isinstance(data.get("code"), str) else ""
    if data.get("code") and not requested_code:
        return jsonify({"error": "bad_code"}), 400
    if requested_code and (
        len(requested_code) != 6 or any(c not in CODE_ALPHABET for c in requested_code)
    ):
        return jsonify({"error": "bad_code"}), 400
    err = turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
    if err:
        return err
    if requested_code:
        err = validate_requested_code(requested_code)
        if err:
            return err
    ip_hash = client_ip_hash()
    err = limits_error("file", total, ip_hash, spool=False)
    if err:
        return err
    burn = 1 if data.get("burn") else 0
    max_downloads = _parse_max_downloads(data.get("max_downloads"), burn)
    code = requested_code or new_code()
    session_id = secrets.token_hex(8)
    files_meta = []
    out_files = []
    try:
        for i, sz in enumerate(sizes):
            key = s3_object_key(cfg, code, suffix=str(i))
            if sz <= V3_PART_SIZE:
                url = s3_presign_url(
                    cfg, "PUT", key, expires=900, content_length=sz,
                    object_cache_control="no-store" if burn else None,
                )
                files_meta.append(
                    {"key": key, "size": sz, "multipart": False, "s3_upload_id": "", "num_parts": 1}
                )
                out = {"multipart": False, "url": url}
                if burn:
                    out["cache_control"] = "no-store"
                out_files.append(out)
            else:
                part_size = V3_PART_SIZE
                num_parts = (sz + part_size - 1) // part_size
                _h, body = s3_small(
                    cfg, "POST", key, query={"uploads": ""},
                    extra={"Cache-Control": "no-store"} if burn else None,
                )
                m = re.search(rb"<UploadId>([^<]+)</UploadId>", body)
                if not m:
                    raise StorageError("multipart init failed")
                uid = m.group(1).decode()
                urls = [
                    s3_presign_url(
                        cfg, "PUT", key, expires=1800,
                        query={"partNumber": str(n), "uploadId": uid},
                        content_length=part_len(sz, part_size, n),
                    )
                    for n in range(1, num_parts + 1)
                ]
                files_meta.append({
                    "key": key, "size": sz, "multipart": True,
                    "s3_upload_id": uid, "num_parts": num_parts, "part_size": part_size,
                })
                out_files.append({"multipart": True, "part_size": part_size, "urls": urls})
    except StorageError as e:
        _log.warning("direct3 init storage error: %s", e)
        for fm in files_meta:
            if fm["multipart"]:
                abort_multipart(cfg, fm["key"], fm["s3_upload_id"])
        return jsonify({"direct": False})
    meta = {
        "type": "direct3", "code": code, "kind": "file", "total_size": total,
        "expires_in": expires_in, "burn": burn, "max_downloads": max_downloads,
        "kdf": kdf, "crypto_ver": cver, "ip_hash": ip_hash, "files": files_meta,
        "created": int(time.time()), "v3": True,
    }
    with open(direct_meta_path(session_id), "w", encoding="utf-8") as fh:
        json.dump(meta, fh)
    return jsonify({
        "direct": True, "session_id": session_id,
        "upload_ticket": issue_upload_ticket(), "files": out_files,
    })


@public_bp.route("/api/upload/direct3/complete", methods=["POST"])
def upload_direct3_complete():
    data = request.get_json(silent=True) or {}
    mpath, meta = load_direct_session(data.get("session_id", ""), "direct3")
    if meta is None:
        return jsonify({"error": "no_session"}), 404
    if meta == "bad_type":
        return jsonify({"error": "bad_session"}), 400
    cfg = s3_cfg()
    etags_all = data.get("etags") or []
    completed_keys = []
    started = time.time()
    try:
        for idx, fm in enumerate(meta["files"]):
            if fm["multipart"]:
                etags = etags_all[idx] if isinstance(etags_all, list) and idx < len(etags_all) else []
                err = complete_multipart(cfg, fm["key"], fm["s3_upload_id"], etags, fm["num_parts"])
                if err:
                    if completed_keys:
                        for k in completed_keys:
                            storage_delete("s3", k)
                        for rest in meta["files"]:
                            if rest["multipart"]:
                                abort_multipart(cfg, rest["key"], rest["s3_upload_id"])
                        remove_meta(mpath)
                    return err
            completed_keys.append(fm["key"])
            actual, _etag = s3_head(cfg, fm["key"])
            if actual != fm["size"]:
                raise StorageError("size_mismatch")
        err = limits_error(
            "file", meta["total_size"], meta["ip_hash"], spool=False, exclude_inflight=1
        )
        if err:
            for fm in meta["files"]:
                storage_delete("s3", fm["key"])
            remove_meta(mpath)
            return err
        err = validate_requested_code(meta["code"])
        if err:
            for fm in meta["files"]:
                storage_delete("s3", fm["key"])
            remove_meta(mpath)
            return err
        code = meta["code"]
        now = int(time.time())
        max_dl = _parse_max_downloads(meta.get("max_downloads", 0), meta["burn"])
        manifest = json.dumps([{"key": fm["key"], "size": fm["size"]} for fm in meta["files"]])
        try:
            with db() as conn:
                conn.execute(
                    "INSERT INTO items "
                    "(code, kind, size, created, expires, burn, backend, storage_key, ip_hash, kdf, files, encrypted, max_downloads, crypto_ver)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (code, "file", meta["total_size"], now, now + meta["expires_in"],
                     meta["burn"], "s3", meta["files"][0]["key"], meta["ip_hash"],
                     meta["kdf"], manifest, 1, max_dl, meta.get("crypto_ver", 3)),
                )
        except Exception:
            for fm in meta["files"]:
                storage_delete("s3", fm["key"])
            raise
        for fm in meta["files"]:
            old_key = fm["key"]
            new_key = rotate_key_async(
                cfg, old_key, fm["size"], no_store=bool(meta.get("burn")),
                on_rotated=lambda nk, c=code, ok=old_key: _repoint_item_key(c, ok, nk),
                multipart=bool(fm.get("multipart")),
            )
            if new_key != old_key:
                _repoint_item_key(code, old_key, new_key)
        emit_webhook_event("share.created", {
            "code": code, "kind": "file", "size": meta["total_size"],
            "file_count": len(meta["files"]), "expires_at": now + meta["expires_in"],
            "encrypted": True, "burn": bool(meta["burn"]), "max_downloads": max_dl,
        })
        remove_meta(mpath)
        _log.info("direct3 complete done size=%d files=%d elapsed=%.2fs",
                  meta["total_size"], len(meta["files"]), time.time() - started)
        return jsonify({
            "code": code, "expires_at": now + meta["expires_in"],
            "size": meta["total_size"], "backend": "s3", "max_downloads": max_dl,
        })
    except sqlite3.IntegrityError:
        for fm in meta["files"]:
            storage_delete("s3", fm["key"])
        remove_meta(mpath)
        return jsonify({"error": "code_taken"}), 409
    except (StorageError, FileNotFoundError) as e:
        for fm in meta["files"]:
            if fm["key"] in completed_keys:
                storage_delete("s3", fm["key"])
            elif fm.get("multipart"):
                abort_multipart(cfg, fm["key"], fm.get("s3_upload_id"))
        remove_meta(mpath)
        return storage_error_response(e)


@public_bp.route("/api/upload/direct3/abort", methods=["POST"])
def upload_direct3_abort():
    data = request.get_json(silent=True) or {}
    mpath, meta = load_direct_session(data.get("session_id", ""), "direct3")
    if isinstance(meta, dict):
        cfg = s3_cfg()
        for fm in meta.get("files", []):
            if fm.get("multipart"):
                abort_multipart(cfg, fm["key"], fm.get("s3_upload_id"))
            storage_delete("s3", fm["key"])
        remove_meta(mpath)
    return jsonify({"ok": True})


# ---- Lookup & Fetch routes ------------------------------------------------ #
@public_bp.route("/api/item/<code>")
def item_info(code):
    norm = code.strip().upper()
    if pickup_blocked(norm):
        return jsonify({"error": "too_many_attempts"}), 429
    row = get_item(norm)
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    if row is not None:
        pickup_succeeded(norm)
        files_list = []
        if row["files"]:
            try:
                files_list = json.loads(row["files"])
            except Exception:
                files_list = []
        meta_obj = None
        if row["meta"]:
            try:
                meta_obj = json.loads(row["meta"])
            except Exception:
                meta_obj = None
        max_dl = int(row["max_downloads"] or 0)
        eff_cap = 1 if row["burn"] else max_dl
        remaining = max(0, eff_cap - row["downloads"]) if eff_cap > 0 else None
        return jsonify(
            {
                "code": row["code"],
                "kind": row["kind"],
                "size": row["size"],
                "created": row["created"],
                "expires": row["expires"],
                "burn": bool(row["burn"]),
                "downloads": row["downloads"],
                "max_downloads": eff_cap,
                "remaining_downloads": remaining,
                "kdf": int(row["kdf"]) if row["kdf"] is not None else 0,
                "encrypted": bool(row["encrypted"]),
                "crypto_ver": int(row["crypto_ver"] or 0),
                "v3": bool(files_list),
                "file_count": len(files_list) if files_list else 1,
                "meta": meta_obj,
            }
        )

    # Check Collect Boxes (write-isolated public metadata only)
    now = int(time.time())
    with db() as conn:
        box = conn.execute(
            "SELECT drop_code, title, description, max_files, max_file_size, allowed_exts, "
            "submitted_count, total_size, created, expires, is_closed "
            "FROM collect_boxes WHERE drop_code = ?",
            (norm,),
        ).fetchone()
    if box is not None:
        if box["expires"] <= now:
            return jsonify({"error": "expired"}), 410
        pickup_succeeded(norm)
        return jsonify(
            {
                "code": box["drop_code"],
                "kind": "collect_box",
                "title": box["title"],
                "description": box["description"],
                "max_files": box["max_files"],
                "max_file_size": box["max_file_size"],
                "allowed_exts": json.loads(box["allowed_exts"] or '["*"]'),
                "submitted_count": box["submitted_count"],
                "total_size": box["total_size"],
                "created": box["created"],
                "expires": box["expires"],
                "is_closed": bool(box["is_closed"]),
            }
        )

    # Check active P2P rooms
    with db() as conn:
        room = conn.execute(
            "SELECT code, files_json, total_size, state, fallback_code, created, expires "
            "FROM p2p_rooms WHERE code = ? AND expires > ? AND state != 'closed'",
            (norm, now),
        ).fetchone()
    if room is not None:
        pickup_succeeded(norm)
        files_meta = json.loads(room["files_json"] or "[]")
        return jsonify(
            {
                "code": room["code"],
                "kind": "p2p",
                "size": room["total_size"],
                "files": files_meta,
                "file_count": len(files_meta),
                "p2p_state": room["state"],
                "fallback_code": room["fallback_code"],
                "created": room["created"],
                "expires": room["expires"],
            }
        )

    with db() as conn:
        inbox = conn.execute(
            "SELECT code, expires FROM inboxes WHERE code = ?", (norm,)
        ).fetchone()
    if inbox is not None:
        if inbox["expires"] <= now:
            return jsonify({"error": "expired"}), 410
        pickup_succeeded(norm)
        return jsonify({"code": inbox["code"], "kind": "inbox"})

    pickup_failed(norm)
    return jsonify({"error": "not_found"}), 404


@public_bp.route("/api/fetch/<code>/url")
def fetch_direct_url(code):
    code = code.upper()
    if pickup_blocked(code):
        return jsonify({"error": "too_many_attempts"}), 429
    row = get_item(code)
    if row is None:
        pickup_failed(code)
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    pickup_succeeded(code)
    max_dl = int(row["max_downloads"] or 0)
    if row["burn"] or max_dl > 0 or row["backend"] != "s3" or row["files"]:
        return jsonify({"direct": False})
    cfg = s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return jsonify({"direct": False})
    try:
        key = row["storage_key"] or (code + ".bin")
        # Text and legacy predictable keys: signed short-lived only.
        # Non-burn files with random keys may use the public accel domain.
        public_ok = row["kind"] != "text" and not is_legacy_predictable_key(key)
        url = s3_presign_url(
            cfg, "GET", key, expires=900, public_ok=public_ok,
            cache_control=None if public_ok else "no-store",
        )
        ok, downloads = _atomic_consume_download(code, row, ttl=900)
        if not ok:
            return jsonify({"error": "not_found"}), 404
        emit_webhook_event("share.picked", {"code": code, "kind": row["kind"], "downloads": downloads})
        return jsonify({"direct": True, "url": url})
    except StorageError:
        return jsonify({"direct": False})


@public_bp.route("/api/fetch/<code>/urls")
def fetch_direct_urls(code):
    """Return per-file download URLs for ALL backends (presigned S3 or Range-capable server stream)."""
    code = code.upper()
    if pickup_blocked(code):
        return jsonify({"error": "too_many_attempts"}), 429
    row = get_item(code)
    if row is None:
        pickup_failed(code)
        return jsonify({"error": "not_found"}), 404
    pickup_succeeded(code)
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    if not row["files"]:
        return jsonify({"direct": False})
    try:
        manifest = json.loads(row["files"])
    except Exception:
        return jsonify({"direct": False})

    max_dl = int(row["max_downloads"] or 0)
    is_limited = bool(row["burn"]) or max_dl > 0
    ttl = 1800 if is_limited else 3600  # burn/limited already short; public_ok excludes them

    urls = []
    fallback_urls = None
    dl_token = issue_download_token(code, ttl=ttl)
    if row["backend"] == "s3":
        cfg = s3_cfg()
        if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
            return jsonify({"direct": False})
        try:
            # Burn/limited/legacy/text: signed short-lived no-store only,
            # never the unsigned public domain. Non-limited random keys
            # may use the accel domain with a signed fallback.
            public_ok = (
                not is_limited
                and row["kind"] != "text"
                and not any(is_legacy_predictable_key(f["key"]) for f in manifest)
            )
            urls = [
                s3_presign_url(
                    cfg, "GET", f["key"], expires=ttl, public_ok=public_ok,
                    cache_control=None if public_ok else "no-store",
                )
                for f in manifest
            ]
            if cfg.get("public_domain") and public_ok:
                fallback_urls = [
                    s3_presign_url(cfg, "GET", f["key"], expires=ttl) for f in manifest
                ]
        except StorageError:
            return jsonify({"direct": False})
    else:
        urls = [f"/api/fetch/{code}/file/{i}?dl_token={dl_token}" for i in range(len(manifest))]

    ok, downloads = _atomic_consume_download(code, row, ttl=ttl)
    if not ok:
        return jsonify({"error": "not_found"}), 404
    eff_cap = 1 if row["burn"] else max_dl
    should_burn_after = bool(row["burn"]) or (eff_cap > 0 and downloads >= eff_cap)
    emit_webhook_event(
        "share.picked",
        {"code": code, "kind": row["kind"], "downloads": downloads, "file_count": len(manifest)},
    )
    out = {
        "direct": True,
        "urls": urls,
        "sizes": [f["size"] for f in manifest],
        "names": [f.get("name", "") for f in manifest],
        "burn": should_burn_after,
        "dl_token": dl_token,
        "crypto_ver": int(row["crypto_ver"] or 0),
        "encrypted": bool(row["encrypted"]),
    }
    if not row["encrypted"]:
        out["zip_url"] = f"/api/fetch/{code}/zip?dl_token={dl_token}"
    if fallback_urls:
        out["fallback_urls"] = fallback_urls
    return jsonify(out)


@public_bp.route("/api/fetch/<code>/zip")
def fetch_manifest_zip(code):
    """Stream plaintext multi-file parcel as a stored ZIP using the dl_token issued by /urls."""
    code = code.upper()
    dl_token = request.args.get("dl_token", "")
    if not verify_download_token(code, dl_token):
        return jsonify({"error": "invalid_token"}), 403
    row = get_item(code, include_burned=True)
    if row is None:
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    if row["encrypted"]:
        return jsonify({"error": "encrypted_item"}), 400
    try:
        manifest = json.loads(row["files"] or "[]")
    except Exception:
        return jsonify({"error": "not_found"}), 404
    if not manifest:
        return jsonify({"error": "not_found"}), 404

    headers = {
        "Content-Disposition": build_content_disposition(f"parcel-{code}.zip"),
        "Cache-Control": "no-store",
        "X-Accel-Buffering": "no",
    }
    if request.method == "HEAD":
        return Response(b"", mimetype="application/zip", headers=headers)

    def _entries():
        for idx, entry in enumerate(manifest):
            name = entry.get("name") or f"file-{idx}"
            try:
                yield name, storage_stream(row["backend"], entry["key"])
            except (FileNotFoundError, StorageError):
                continue

    return Response(
        stream_with_context(stream_zip_entries(_entries())),
        mimetype="application/zip",
        headers=headers,
    )


@public_bp.route("/api/fetch/<code>/file/<int:idx>")
def fetch_manifest_file(code, idx):
    """Stream individual file from a multi-file manifest with full HTTP Range support."""
    code = code.upper()
    dl_token = request.args.get("dl_token", "")
    if not verify_download_token(code, dl_token):
        return jsonify({"error": "invalid_token"}), 403
    row = get_item(code, include_burned=True)
    if row is None:
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    try:
        manifest = json.loads(row["files"] or "[]")
    except Exception:
        return jsonify({"error": "not_found"}), 404
    if not (0 <= idx < len(manifest)):
        return jsonify({"error": "not_found"}), 404
    entry = manifest[idx]
    total = int(entry["size"])
    return _serve_range_stream(
        row["backend"],
        entry["key"],
        total,
        filename=entry.get("name") or "cipher.bin",
        allow_range=True,
    )


@public_bp.route("/api/fetch/<code>/burned", methods=["POST"])
def fetch_burned(code):
    code = code.upper()
    if pickup_blocked(code):
        return jsonify({"error": "too_many_attempts"}), 429
    data = request.get_json(silent=True) or {}
    dl_token = str(data.get("dl_token") or request.args.get("dl_token") or "").strip()
    if not verify_download_token(code, dl_token):
        return jsonify({"error": "invalid_token"}), 403
    row = get_item(code, include_burned=True)
    if row is None:
        pickup_failed(code)
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"ok": True})
    max_dl = int(row["max_downloads"] or 0)
    eff_cap = 1 if row["burn"] else max_dl
    if eff_cap > 0 and row["downloads"] >= eff_cap:
        delete_item(code)
    return jsonify({"ok": True})


def parse_range(range_header, total):
    """Parse a single Range. Returns (start, end, status), None for a
    non-Range header, or 'invalid' for reversed/unsatisfiable ranges
    (caller answers 416 instead of a negative Content-Length)."""
    m = re.fullmatch(r"bytes=(\d*)-(\d*)", (range_header or "").strip())
    if not m or (not m.group(1) and not m.group(2)):
        return None
    if total <= 0:
        return "invalid"
    if not m.group(1):  # suffix: last N bytes
        n = int(m.group(2))
        if n <= 0:
            return "invalid"
        return max(0, total - n), total - 1, 206
    start = int(m.group(1))
    end = int(m.group(2)) if m.group(2) else total - 1
    if start >= total or end < start:
        return "invalid"
    end = min(end, total - 1)
    return start, end, (206 if start > 0 or end < total - 1 else 200)


def _serve_range_stream(
    backend,
    storage_key,
    total,
    *,
    filename="cipher.bin",
    allow_range=True,
    on_complete=None,
    before_stream=None,
    mime="application/octet-stream",
):
    status = 200
    start, end = 0, max(0, total - 1)
    range_header = request.headers.get("Range")
    if range_header and allow_range:
        parsed = parse_range(range_header, total)
        if parsed == "invalid":
            return current_app.response_class(
                b"", status=416, headers={"Content-Range": f"bytes */{total}"}
            )
        if parsed:
            start, end, status = parsed
    try:
        stream = storage_stream(backend, storage_key, start, end if total > 0 else None)
    except FileNotFoundError:
        return jsonify({"error": "not_found"}), 404
    except StorageError:
        return jsonify({"error": "storage_error"}), 502

    expected_len = (end - start + 1) if total > 0 else 0
    headers = {
        "Accept-Ranges": "bytes" if allow_range else "none",
        "X-Accel-Buffering": "no",
        "Cache-Control": "no-store",
        "Content-Length": str(expected_len),
        "Content-Disposition": build_content_disposition(filename),
    }
    if status == 206:
        headers["Content-Range"] = f"bytes {start}-{end}/{total}"

    if request.method == "HEAD":
        try:
            stream.close()
        except Exception:
            pass
        resp = current_app.response_class(iter(()), status=status, mimetype=mime, headers=headers)
        resp.headers["Content-Length"] = str(expected_len)
        return resp

    # Consume download atomically ONLY AFTER storage_stream opened cleanly (prevents transient error burning)
    if before_stream is not None:
        ok, cb = before_stream()
        if not ok:
            try:
                stream.close()
            except Exception:
                pass
            return jsonify({"error": "not_found"}), 404
        if cb is not None:
            on_complete = cb

    def body():
        sent = 0
        try:
            for chunk in stream:
                sent += len(chunk)
                yield chunk
        finally:
            try:
                stream.close()
            except Exception:
                pass
            if on_complete and sent >= expected_len:
                on_complete()

    return current_app.response_class(body(), status=status, mimetype=mime, headers=headers)


@public_bp.route("/api/fetch/<code>")
def fetch(code):
    code = code.upper()
    if pickup_blocked(code):
        return jsonify({"error": "too_many_attempts"}), 429
    row = get_item(code)
    if row is None:
        pickup_failed(code)
        return jsonify({"error": "not_found"}), 404
    pickup_succeeded(code)
    if row == "expired":
        return jsonify({"error": "expired"}), 410

    total = int(row["size"])
    max_dl = int(row["max_downloads"] or 0)
    eff_cap = 1 if row["burn"] else max_dl
    is_limited = eff_cap > 0
    range_header = request.headers.get("Range")
    is_range_sub = bool(range_header) and not is_limited and not range_header.strip().startswith("bytes=0-")

    def _consume():
        if is_range_sub:
            return True, None
        ttl = 1800 if is_limited else 3600  # burn/limited already short; public_ok excludes them
        ok, downloads = _atomic_consume_download(code, row, ttl=ttl)
        if not ok:
            return False, None
        emit_webhook_event("share.picked", {"code": code, "kind": row["kind"], "downloads": downloads})
        cb = (lambda: delete_item(code)) if (is_limited and downloads >= eff_cap) else None
        return True, cb

    filename = "cipher.bin"
    mime = "application/octet-stream"
    if not row["encrypted"] and row["meta"]:
        try:
            m = json.loads(row["meta"])
            filename = m.get("name") or ("text.txt" if row["kind"] == "text" else "download")
            mime = m.get("mime") or ("text/plain; charset=utf-8" if row["kind"] == "text" else "application/octet-stream")
        except Exception:
            pass

    return _serve_range_stream(
        row["backend"],
        row["storage_key"] or (code + ".bin"),
        total,
        filename=filename,
        allow_range=not is_limited,
        before_stream=_consume,
        mime=mime,
    )
