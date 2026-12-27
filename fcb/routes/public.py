# -*- coding: utf-8 -*-
"""Public pages, config, encrypted & plaintext upload/fetch routes (v0-v4 streaming E2EE)."""
import json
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
    EXPIRY_OPTIONS,
    crypto_version,
    kdf_version,
    paths,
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
    turnstile_error,
    validate_requested_code,
    verify_download_token,
)
from fcb.storage import (
    S3_MULTIPART_THRESHOLD,
    StorageError,
    s3_cfg,
    s3_head_size,
    s3_object_key,
    s3_presign_url,
    s3_small,
    storage_delete,
    storage_save,
    storage_stream,
)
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
    try:
        v = int(raw_val or 0)
    except (TypeError, ValueError):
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
    storage_key = storage_save(backend, code, tmp_path)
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
            "cli_enabled": get_setting("cli_enabled") == "1",
            "mcp_enabled": get_setting("mcp_enabled") == "1",
            "default_backend": get_setting("default_backend") or "local",
        }
    )


# ---- Single-shot legacy upload -------------------------------------------- #
@public_bp.route("/api/upload", methods=["POST"])
def upload():
    if get_setting("uploads_enabled") != "1":
        return jsonify({"error": "uploads_disabled"}), 403
    blob = request.files.get("blob")
    if blob is None:
        return jsonify({"error": "missing_blob"}), 400
    kind = request.form.get("kind", "")
    if kind not in ("file", "text"):
        return jsonify({"error": "bad_kind"}), 400
    try:
        expires_in = int(request.form.get("expires_in", "86400"))
    except ValueError:
        return jsonify({"error": "bad_expiry"}), 400
    if expires_in not in EXPIRY_OPTIONS:
        return jsonify({"error": "bad_expiry"}), 400
    burn = 1 if request.form.get("burn") == "1" else 0
    max_downloads = _parse_max_downloads(request.form.get("max_downloads"), burn)
    kdf = kdf_version(request.form.get("kdf"))
    requested_code = (request.form.get("code") or "").strip().upper()
    if requested_code:
        err = validate_requested_code(requested_code)
        if err:
            return err

    max_bytes = effective_max_bytes()
    if kind == "text":
        max_bytes = min(max_bytes, setting_int("max_text_chars", 200000) * 3 + 4096)

    err = turnstile_error(
        request.form.get("cf_turnstile_response", ""), request.form.get("upload_ticket", "")
    )
    if err:
        return err
    ip_hash = client_ip_hash()
    err = limits_error(kind, None, ip_hash)
    if err:
        return err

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

        code = requested_code or new_code()
        try:
            result = _store_and_insert(
                tmp_path,
                code,
                kind,
                size,
                expires_in,
                burn,
                kdf,
                ip_hash,
                max_downloads=max_downloads,
            )
        except CodeTakenError:
            return jsonify({"error": "code_taken"}), 409
        except StorageError as e:
            return jsonify({"error": "storage_error", "detail": str(e)}), 502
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
    try:
        expires_in = int(data.get("expires_in", 86400))
        total_size = int(data.get("total_size", 0))
        chunks = int(data.get("chunks", 0))
    except (TypeError, ValueError):
        return jsonify({"error": "bad_params"}), 400
    if expires_in not in EXPIRY_OPTIONS:
        return jsonify({"error": "bad_expiry"}), 400
    if total_size <= 0 or not (1 <= chunks <= 3000):
        return jsonify({"error": "bad_params"}), 400
    requested_code = (data.get("code") or "").strip().upper()
    if requested_code:
        err = validate_requested_code(requested_code)
        if err:
            return err
    err = turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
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
        "kind": kind,
        "expires_in": expires_in,
        "burn": burn,
        "max_downloads": max_downloads,
        "code": requested_code,
        "kdf": kdf_version(data.get("kdf")),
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
    if meta is None:
        return jsonify({"error": "no_session"}), 404
    try:
        index = int(request.form.get("index", "-1"))
    except ValueError:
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
    if meta is None:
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
        err = limits_error(meta["kind"], size, meta["ip_hash"], already_on_disk=size)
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
        return jsonify({"error": "storage_error", "detail": str(e)}), 502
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
    try:
        expires_in = int(data.get("expires_in", 86400))
        sizes = [int(x) for x in (data.get("sizes") or [])]
        part_counts = [int(x) for x in (data.get("parts") or [])]
    except (TypeError, ValueError):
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
    requested_code = (data.get("code") or "").strip().upper()
    if requested_code:
        err = validate_requested_code(requested_code)
        if err:
            return err
    err = turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
    if err:
        return err
    ip_hash = client_ip_hash()
    err = limits_error("file", total, ip_hash)
    if err:
        return err
    burn = 1 if data.get("burn") else 0
    max_downloads = _parse_max_downloads(data.get("max_downloads"), burn)
    cver = crypto_version(data.get("crypto_ver", 4)) or 4
    upload_id = secrets.token_hex(8)
    sdir = _session_dir(upload_id, prefix="up3-")
    os.makedirs(sdir, exist_ok=True)
    meta = {
        "code": requested_code,
        "expires_in": expires_in,
        "burn": burn,
        "max_downloads": max_downloads,
        "kdf": kdf_version(data.get("kdf", 2)),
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
    if meta is None:
        return jsonify({"error": "no_session"}), 404
    try:
        fi = int(request.form.get("file_index", "-1"))
        pi = int(request.form.get("part_index", "-1"))
    except ValueError:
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
    if meta is None:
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

    err = limits_error("file", meta["total_size"], meta["ip_hash"], already_on_disk=meta["total_size"])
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
                key = storage_save(backend, code, tmp_file, suffix=str(fi))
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
        return jsonify({"error": "storage_error", "detail": str(e)}), 502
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
def _direct_meta_path(session_id):
    if not session_id or not re.fullmatch(r"[a-f0-9]{16}", session_id):
        return None
    return os.path.join(paths.tmp_dir, "dup-" + session_id + ".json")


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
    try:
        expires_in = int(data.get("expires_in", 86400))
        total_size = int(data.get("total_size", 0))
    except (TypeError, ValueError):
        return jsonify({"error": "bad_params"}), 400
    if expires_in not in EXPIRY_OPTIONS or total_size <= 0:
        return jsonify({"error": "bad_params"}), 400
    requested_code = (data.get("code") or "").strip().upper()
    if requested_code:
        err = validate_requested_code(requested_code)
        if err:
            return err
    err = turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
    if err:
        return err
    ip_hash = client_ip_hash()
    err = limits_error(kind, total_size, ip_hash)
    if err:
        return err
    burn = 1 if data.get("burn") else 0
    max_downloads = _parse_max_downloads(data.get("max_downloads"), burn)
    code = requested_code or new_code()
    key = s3_object_key(cfg, code)
    session_id = secrets.token_hex(8)
    try:
        if total_size <= S3_MULTIPART_THRESHOLD:
            put_url = s3_presign_url(cfg, "PUT", key, expires=1800)
            meta = {
                "code": code,
                "key": key,
                "kind": kind,
                "total_size": total_size,
                "expires_in": expires_in,
                "burn": burn,
                "max_downloads": max_downloads,
                "kdf": kdf_version(data.get("kdf")),
                "ip_hash": ip_hash,
                "multipart": False,
                "s3_upload_id": "",
                "created": int(time.time()),
            }
            with open(_direct_meta_path(session_id), "w", encoding="utf-8") as fh:
                json.dump(meta, fh)
            return jsonify(
                {
                    "direct": True,
                    "session_id": session_id,
                    "upload_ticket": issue_upload_ticket(),
                    "multipart": False,
                    "url": put_url,
                }
            )
        part_size = max(8 * 1024 * 1024, (total_size + 999) // 1000)
        num_parts = (total_size + part_size - 1) // part_size
        _h, body = s3_small(cfg, "POST", key, query={"uploads": ""})
        m = re.search(rb"<UploadId>([^<]+)</UploadId>", body)
        if not m:
            return jsonify({"direct": False})
        s3_uid = m.group(1).decode()
        urls = [
            s3_presign_url(cfg, "PUT", key, expires=3600, query={"partNumber": str(i), "uploadId": s3_uid})
            for i in range(1, num_parts + 1)
        ]
        meta = {
            "code": code,
            "key": key,
            "kind": kind,
            "total_size": total_size,
            "expires_in": expires_in,
            "burn": burn,
            "max_downloads": max_downloads,
            "kdf": kdf_version(data.get("kdf")),
            "ip_hash": ip_hash,
            "multipart": True,
            "s3_upload_id": s3_uid,
            "num_parts": num_parts,
            "created": int(time.time()),
        }
        with open(_direct_meta_path(session_id), "w", encoding="utf-8") as fh:
            json.dump(meta, fh)
        return jsonify(
            {
                "direct": True,
                "session_id": session_id,
                "upload_ticket": issue_upload_ticket(),
                "multipart": True,
                "part_size": part_size,
                "urls": urls,
            }
        )
    except StorageError:
        return jsonify({"direct": False})


@public_bp.route("/api/upload/direct/complete", methods=["POST"])
def upload_direct_complete():
    data = request.get_json(silent=True) or {}
    mpath = _direct_meta_path(data.get("session_id", ""))
    if not mpath or not os.path.exists(mpath):
        return jsonify({"error": "no_session"}), 404
    try:
        with open(mpath, encoding="utf-8") as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        return jsonify({"error": "no_session"}), 404
    cfg = s3_cfg()
    try:
        if meta["multipart"]:
            etags = data.get("etags") or []
            if len(etags) != meta.get("num_parts"):
                return jsonify({"error": "missing_parts"}), 400
            xml_parts = ["<CompleteMultipartUpload>"]
            for idx, etag in enumerate(etags, 1):
                clean = str(etag).strip().strip('"')
                if not re.fullmatch(r"[A-Za-z0-9._-]+", clean):
                    return jsonify({"error": "bad_etag"}), 400
                xml_parts.append(f'<Part><PartNumber>{idx}</PartNumber><ETag>"{clean}"</ETag></Part>')
            xml_parts.append("</CompleteMultipartUpload>")
            _h, body = s3_small(
                cfg,
                "POST",
                meta["key"],
                query={"uploadId": meta["s3_upload_id"]},
                data="".join(xml_parts).encode(),
            )
            if b"<Error>" in body:
                raise StorageError("S3 multipart complete failed")
        actual_size = s3_head_size(cfg, meta["key"])
        if actual_size != meta["total_size"]:
            try:
                s3_small(cfg, "DELETE", meta["key"])
            except Exception:
                pass
            return jsonify({"error": "size_mismatch"}), 400
        err = validate_requested_code(meta["code"])
        if err:
            try:
                s3_small(cfg, "DELETE", meta["key"])
            except Exception:
                pass
            return err
        now = int(time.time())
        max_dl = _parse_max_downloads(meta.get("max_downloads", 0), meta["burn"])
        with db() as conn:
            conn.execute(
                "INSERT INTO items "
                "(code, kind, size, created, expires, burn, backend, storage_key, ip_hash, kdf, encrypted, max_downloads)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    meta["code"],
                    meta["kind"],
                    actual_size,
                    now,
                    now + meta["expires_in"],
                    meta["burn"],
                    "s3",
                    meta["key"],
                    meta["ip_hash"],
                    meta["kdf"],
                    1,
                    max_dl,
                ),
            )
        emit_webhook_event(
            "share.created",
            {
                "code": meta["code"],
                "kind": meta["kind"],
                "size": actual_size,
                "expires_at": now + meta["expires_in"],
                "encrypted": True,
                "burn": bool(meta["burn"]),
                "max_downloads": max_dl,
            },
        )
        return jsonify(
            {
                "code": meta["code"],
                "expires_at": now + meta["expires_in"],
                "size": actual_size,
                "backend": "s3",
                "max_downloads": max_dl,
            }
        )
    except sqlite3.IntegrityError:
        storage_delete("s3", meta["key"])
        return jsonify({"error": "code_taken"}), 409
    except (StorageError, FileNotFoundError) as e:
        return jsonify({"error": "storage_error", "detail": str(e)}), 502
    finally:
        try:
            os.remove(mpath)
        except OSError:
            pass


@public_bp.route("/api/upload/direct/abort", methods=["POST"])
def upload_direct_abort():
    data = request.get_json(silent=True) or {}
    mpath = _direct_meta_path(data.get("session_id", ""))
    if mpath and os.path.exists(mpath):
        try:
            with open(mpath, encoding="utf-8") as fh:
                meta = json.load(fh)
            if meta.get("multipart") and meta.get("s3_upload_id"):
                s3_small(s3_cfg(), "DELETE", meta["key"], query={"uploadId": meta["s3_upload_id"]})
        except Exception:
            pass
        try:
            os.remove(mpath)
        except OSError:
            pass
    return jsonify({"ok": True})


@public_bp.route("/api/upload/direct3/init", methods=["POST"])
def upload_direct3_init():
    if get_setting("default_backend") != "s3":
        return jsonify({"direct": False})
    cfg = s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return jsonify({"direct": False})
    data = request.get_json(silent=True) or {}
    try:
        expires_in = int(data.get("expires_in", 86400))
        sizes = [int(x) for x in (data.get("sizes") or [])]
    except (TypeError, ValueError):
        return jsonify({"error": "bad_params"}), 400
    if expires_in not in EXPIRY_OPTIONS or not (1 <= len(sizes) <= effective_max_files()):
        return jsonify({"error": "bad_params"}), 400
    if any(sz <= 0 or sz > effective_single_bytes() + 32 * 1024 * 1024 for sz in sizes):
        return jsonify({"error": "too_large"}), 413
    total = sum(sizes)
    requested_code = (data.get("code") or "").strip().upper()
    if requested_code:
        err = validate_requested_code(requested_code)
        if err:
            return err
    err = turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
    if err:
        return err
    ip_hash = client_ip_hash()
    err = limits_error("file", total, ip_hash)
    if err:
        return err
    burn = 1 if data.get("burn") else 0
    max_downloads = _parse_max_downloads(data.get("max_downloads"), burn)
    cver = crypto_version(data.get("crypto_ver", 3)) or 3
    code = requested_code or new_code()
    session_id = secrets.token_hex(8)
    files_meta = []
    out_files = []
    try:
        for i, sz in enumerate(sizes):
            key = s3_object_key(cfg, code, suffix=str(i))
            if sz <= V3_PART_SIZE:
                url = s3_presign_url(cfg, "PUT", key, expires=3600)
                files_meta.append(
                    {"key": key, "size": sz, "multipart": False, "s3_upload_id": "", "num_parts": 1}
                )
                out_files.append({"multipart": False, "url": url})
            else:
                part_size = V3_PART_SIZE
                num_parts = (sz + part_size - 1) // part_size
                _h, body = s3_small(cfg, "POST", key, query={"uploads": ""})
                m = re.search(rb"<UploadId>([^<]+)</UploadId>", body)
                if not m:
                    raise StorageError("multipart init failed")
                uid = m.group(1).decode()
                urls = [
                    s3_presign_url(cfg, "PUT", key, expires=7200, query={"partNumber": str(n), "uploadId": uid})
                    for n in range(1, num_parts + 1)
                ]
                files_meta.append(
                    {
                        "key": key,
                        "size": sz,
                        "multipart": True,
                        "s3_upload_id": uid,
                        "num_parts": num_parts,
                        "part_size": part_size,
                    }
                )
                out_files.append({"multipart": True, "part_size": part_size, "urls": urls})
    except StorageError:
        for fm in files_meta:
            if fm["multipart"]:
                try:
                    s3_small(cfg, "DELETE", fm["key"], query={"uploadId": fm["s3_upload_id"]})
                except Exception:
                    pass
        return jsonify({"direct": False})
    meta = {
        "code": code,
        "kind": "file",
        "total_size": total,
        "expires_in": expires_in,
        "burn": burn,
        "max_downloads": max_downloads,
        "kdf": kdf_version(data.get("kdf")),
        "crypto_ver": cver,
        "ip_hash": ip_hash,
        "files": files_meta,
        "created": int(time.time()),
        "v3": True,
    }
    with open(_direct_meta_path(session_id), "w", encoding="utf-8") as fh:
        json.dump(meta, fh)
    return jsonify(
        {
            "direct": True,
            "session_id": session_id,
            "upload_ticket": issue_upload_ticket(),
            "files": out_files,
        }
    )


@public_bp.route("/api/upload/direct3/complete", methods=["POST"])
def upload_direct3_complete():
    data = request.get_json(silent=True) or {}
    mpath = _direct_meta_path(data.get("session_id", ""))
    if not mpath or not os.path.exists(mpath):
        return jsonify({"error": "no_session"}), 404
    try:
        with open(mpath, encoding="utf-8") as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        return jsonify({"error": "no_session"}), 404
    if not meta.get("v3"):
        return jsonify({"error": "bad_session"}), 400
    cfg = s3_cfg()
    etags_all = data.get("etags") or []
    try:
        for idx, fm in enumerate(meta["files"]):
            if fm["multipart"]:
                etags = etags_all[idx] if idx < len(etags_all) else []
                if len(etags) != fm["num_parts"]:
                    return jsonify({"error": "missing_parts"}), 400
                xml = ["<CompleteMultipartUpload>"]
                for n, etag in enumerate(etags, 1):
                    clean = str(etag).strip().strip('"')
                    if not re.fullmatch(r"[A-Za-z0-9._-]+", clean):
                        return jsonify({"error": "bad_etag"}), 400
                    xml.append(f'<Part><PartNumber>{n}</PartNumber><ETag>"{clean}"</ETag></Part>')
                xml.append("</CompleteMultipartUpload>")
                _h, body = s3_small(
                    cfg,
                    "POST",
                    fm["key"],
                    query={"uploadId": fm["s3_upload_id"]},
                    data="".join(xml).encode(),
                )
                if b"<Error>" in body:
                    raise StorageError("S3 multipart complete failed")
            if s3_head_size(cfg, fm["key"]) != fm["size"]:
                raise StorageError("size_mismatch")
        err = validate_requested_code(meta["code"])
        if err:
            for fm in meta["files"]:
                storage_delete("s3", fm["key"])
            return err
        now = int(time.time())
        max_dl = _parse_max_downloads(meta.get("max_downloads", 0), meta["burn"])
        manifest = json.dumps([{"key": fm["key"], "size": fm["size"]} for fm in meta["files"]])
        with db() as conn:
            conn.execute(
                "INSERT INTO items "
                "(code, kind, size, created, expires, burn, backend, storage_key, ip_hash, kdf, files, encrypted, max_downloads, crypto_ver)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    meta["code"],
                    "file",
                    meta["total_size"],
                    now,
                    now + meta["expires_in"],
                    meta["burn"],
                    "s3",
                    meta["files"][0]["key"],
                    meta["ip_hash"],
                    meta["kdf"],
                    manifest,
                    1,
                    max_dl,
                    meta.get("crypto_ver", 3),
                ),
            )
        emit_webhook_event(
            "share.created",
            {
                "code": meta["code"],
                "kind": "file",
                "size": meta["total_size"],
                "file_count": len(meta["files"]),
                "expires_at": now + meta["expires_in"],
                "encrypted": True,
                "burn": bool(meta["burn"]),
                "max_downloads": max_dl,
            },
        )
        return jsonify(
            {
                "code": meta["code"],
                "expires_at": now + meta["expires_in"],
                "size": meta["total_size"],
                "backend": "s3",
                "max_downloads": max_dl,
            }
        )
    except sqlite3.IntegrityError:
        for fm in meta["files"]:
            storage_delete("s3", fm["key"])
        return jsonify({"error": "code_taken"}), 409
    except (StorageError, FileNotFoundError) as e:
        return jsonify({"error": "storage_error", "detail": str(e)}), 502
    finally:
        try:
            os.remove(mpath)
        except OSError:
            pass


@public_bp.route("/api/upload/direct3/abort", methods=["POST"])
def upload_direct3_abort():
    data = request.get_json(silent=True) or {}
    mpath = _direct_meta_path(data.get("session_id", ""))
    if mpath and os.path.exists(mpath):
        try:
            with open(mpath, encoding="utf-8") as fh:
                meta = json.load(fh)
            cfg = s3_cfg()
            for fm in meta.get("files", []):
                if fm.get("multipart") and fm.get("s3_upload_id"):
                    try:
                        s3_small(cfg, "DELETE", fm["key"], query={"uploadId": fm["s3_upload_id"]})
                    except Exception:
                        pass
                storage_delete("s3", fm["key"])
        except Exception:
            pass
        try:
            os.remove(mpath)
        except OSError:
            pass
    return jsonify({"ok": True})


# ---- Lookup & Fetch routes ------------------------------------------------ #
@public_bp.route("/api/item/<code>")
def item_info(code):
    if pickup_blocked():
        return jsonify({"error": "too_many_attempts"}), 429
    norm = code.strip().upper()
    row = get_item(norm)
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    if row is not None:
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

    pickup_failed()
    return jsonify({"error": "not_found"}), 404


@public_bp.route("/api/fetch/<code>/url")
def fetch_direct_url(code):
    if pickup_blocked():
        return jsonify({"error": "too_many_attempts"}), 429
    code = code.upper()
    row = get_item(code)
    if row is None:
        pickup_failed()
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    max_dl = int(row["max_downloads"] or 0)
    if row["burn"] or max_dl > 0 or row["backend"] != "s3":
        return jsonify({"direct": False})
    cfg = s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return jsonify({"direct": False})
    try:
        key = row["storage_key"] or (code + ".bin")
        url = s3_presign_url(cfg, "GET", key, expires=900)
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
    if pickup_blocked():
        return jsonify({"error": "too_many_attempts"}), 429
    code = code.upper()
    row = get_item(code)
    if row is None:
        pickup_failed()
        return jsonify({"error": "not_found"}), 404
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
    ttl = 1800 if is_limited else 3600

    urls = []
    fallback_urls = None
    dl_token = issue_download_token(code, ttl=ttl)
    if row["backend"] == "s3":
        cfg = s3_cfg()
        if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
            return jsonify({"direct": False})
        try:
            urls = [s3_presign_url(cfg, "GET", f["key"], expires=ttl) for f in manifest]
            if cfg.get("public_domain"):
                direct_cfg = dict(cfg, public_domain="")
                fallback_urls = [s3_presign_url(direct_cfg, "GET", f["key"], expires=ttl) for f in manifest]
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
    if pickup_blocked():
        return jsonify({"error": "too_many_attempts"}), 429
    code = code.upper()
    data = request.get_json(silent=True) or {}
    dl_token = str(data.get("dl_token") or request.args.get("dl_token") or "").strip()
    if not verify_download_token(code, dl_token):
        return jsonify({"error": "invalid_token"}), 403
    row = get_item(code, include_burned=True)
    if row is None:
        pickup_failed()
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"ok": True})
    max_dl = int(row["max_downloads"] or 0)
    eff_cap = 1 if row["burn"] else max_dl
    if eff_cap > 0 and row["downloads"] >= eff_cap:
        delete_item(code)
    return jsonify({"ok": True})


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
    if range_header and allow_range and total > 0:
        m = re.fullmatch(r"bytes=(\d*)-(\d*)", range_header.strip())
        if m and (m.group(1) or m.group(2)):
            if not m.group(1):
                start = max(0, total - int(m.group(2)))
                end = total - 1
            else:
                start = int(m.group(1))
                end = int(m.group(2)) if m.group(2) else total - 1
            end = min(end, total - 1)
            if start >= total:
                return current_app.response_class(
                    b"", status=416, headers={"Content-Range": f"bytes */{total}"}
                )
            if start > 0 or end < total - 1:
                status = 206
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
    if pickup_blocked():
        return jsonify({"error": "too_many_attempts"}), 429
    code = code.upper()
    row = get_item(code)
    if row is None:
        pickup_failed()
        return jsonify({"error": "not_found"}), 404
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
        ttl = 1800 if is_limited else 3600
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
