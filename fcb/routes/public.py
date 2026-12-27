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
    strict_bool,
    strict_int,
)
from fcb.db import (
    db,
    effective_max_bytes,
    effective_max_files,
    effective_single_bytes,
    get_setting,
    pickup_code_length,
    new_code,
    release_code_reservation,
    setting_int,
)
from fcb.security import (
    build_content_disposition,
    client_ip_hash,
    disk_guard_error,
    issue_download_token,
    issue_upload_ticket,
    item_instance_key,
    json_dict,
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
# Code reservations (M5) live as long as an upload session may: cleanup
# expires sessions after ~4h, so reserve for that window and renew on
# part/complete activity. Single-shot only needs to cover spool+store.
RESERVE_TTL_SECONDS = 4 * 3600
SINGLE_SHOT_RESERVE_TTL = 3600
JSON_BODY_MAX = 1024 * 1024  # init/complete/abort payloads (incl. etag lists)


def _parse_max_downloads(raw_val, burn):
    """Strict max_downloads (M19): returns the cap, or None on an invalid
    value (non-integer, negative, bool, float string) so callers answer
    400 instead of silently falling back to unlimited. Absent/empty = 0
    (unlimited), burn forces 1 -- but an explicitly invalid value is
    rejected even when burn is set."""
    if raw_val in (None, ""):
        return 1 if burn else 0
    v = strict_int(raw_val)
    if v is None or v < 0:
        return None
    if burn:
        return 1
    return min(v, MAX_DOWNLOADS_CAP)


def _parse_burn(raw_val):
    """Strict burn flag (M19): 0/1, or None on an invalid value so callers
    answer 400. Absent/empty = 0. JSON "false" is False (never burn);
    "yes" and other truthy strings are invalid."""
    if raw_val in (None, ""):
        return 0
    v = strict_bool(raw_val)
    if v is None:
        return None
    return 1 if v else 0


def _json_data():
    """Parse a JSON object body (L1). Returns (data, None) or
    (None, error_response): non-object JSON (array/string/number) and
    oversized bodies are 400/413 before any field access, instead of
    AttributeError 500s on data.get()."""
    if request.content_length and request.content_length > JSON_BODY_MAX:
        return None, (jsonify({"error": "too_large"}), 413)
    data = json_dict()
    if data is None:
        return None, (jsonify({"error": "bad_json"}), 400)
    return data, None


def _str_field(data, key):
    """String field from a JSON body; non-strings become "" (L1)."""
    v = data.get(key)
    return v if isinstance(v, str) else ""


def _requested_code(data):
    """Extract+normalize a requested custom code from a JSON body.
    Returns (code, error_response_or_None)."""
    raw = data.get("code")
    if raw in (None, ""):
        return "", None
    if not isinstance(raw, str):
        return "", (jsonify({"error": "bad_code"}), 400)
    code = raw.strip().upper()
    if not (pickup_code_length() <= len(code) <= 10) or any(c not in CODE_ALPHABET for c in code):
        return "", (jsonify({"error": "bad_code"}), 400)
    return code, None


def _try_claim(claim_path):
    """Atomically claim a session for complete/abort (M4) via O_EXCL
    lock file. Exactly one concurrent caller wins; losers must not
    touch the session or its storage objects."""
    try:
        fd = os.open(claim_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except (FileExistsError, FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return False
    try:
        os.write(fd, f"{os.getpid()} {int(time.time())}".encode())
    except OSError:
        pass
    finally:
        os.close(fd)
    return True


def _release_claim(claim_path):
    try:
        os.remove(claim_path)
    except OSError:
        pass


def _write_json_atomic(path, obj):
    tmp = path + ".tmp-" + secrets.token_hex(4)
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)
    os.replace(tmp, path)


def _read_result(path):
    """Idempotent-complete tombstone (M4): the stored success result of
    an already-completed session, or None."""
    try:
        with open(path, encoding="utf-8") as fh:
            result = json.load(fh)
    except (OSError, ValueError):
        return None
    return result if isinstance(result, dict) and result.get("code") else None


def _is_range_subrequest(is_limited):
    """True for a Range continuation that must not consume another
    download (L14): only the initial request (no Range, or Range
    starting at byte 0) counts; resumes at offset > 0 do not. Limited
    (burn/max_downloads) items never allow Range, so every request
    counts there."""
    range_header = request.headers.get("Range")
    return bool(range_header) and not is_limited and not range_header.strip().startswith("bytes=0-")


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
    now = int(time.time())
    inst = row["instance_id"] if "instance_id" in row.keys() else None
    with db() as conn:
        if effective_cap > 0:
            cur = conn.execute(
                "UPDATE items SET downloads = downloads + 1 "
                "WHERE code = ? AND downloads < ? AND expires > ? "
                "AND (instance_id IS ? OR instance_id IS NULL OR ? IS NULL)",
                (code, effective_cap, now, inst, inst),
            )
            if cur.rowcount == 0:
                return False, 0
            new_row = conn.execute(
                "SELECT downloads, expires, created FROM items WHERE code = ?", (code,)
            ).fetchone()
            downloads = new_row["downloads"]
            if downloads >= effective_cap:
                # Transfer grace (L18): the signed-URL/token window
                # (now+ttl+60) must be covered even when the item was
                # about to expire, so extend expiry up to that window --
                # MAX direction, never shorten below the current expiry.
                # The extension is capped (created+7d, or expires+ttl+60
                # for long-lived items whose created+7d is already past)
                # so a final download cannot make an item immortal; the
                # cap is reached only once, since downloads<cap guards
                # re-entry.
                cap = max(new_row["created"] + 7 * 86400, new_row["expires"] + ttl + 60)
                grace = min(now + ttl + 60, cap)
                conn.execute(
                    "UPDATE items SET expires = MAX(expires, ?) WHERE code = ?",
                    (grace, code),
                )
            return True, downloads
        cur = conn.execute(
            "UPDATE items SET downloads = downloads + 1, "
            "expires = MAX(expires, ?) "
            "WHERE code = ? AND expires > ? "
            "AND (instance_id IS ? OR instance_id IS NULL OR ? IS NULL)",
            (now + ttl, code, now, inst, inst),
        )
        if cur.rowcount == 0:
            return False, 0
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
    max_dl = _parse_max_downloads(max_downloads, burn)
    if max_dl is None:
        # Callers validate first and 400; never silently store unlimited.
        raise ValueError("bad_max_downloads")
    backend = get_setting("default_backend")
    if backend not in BACKENDS:
        backend = "local"
    storage_key = storage_save(backend, code, tmp_path, no_store=bool(burn) or kind == "text")
    now = int(time.time())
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
    except Exception:
        # Any other insert failure must not orphan the stored blob.
        try:
            storage_delete(backend, storage_key)
        except Exception:
            pass
        raise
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
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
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


@public_bp.route("/healthz")
def healthz():
    """Liveness only (process up, no DB/storage probe): Docker
    HEALTHCHECK uses this so a storage outage degrades instead of
    restart-looping the container."""
    return jsonify({"ok": True, "version": APP_VERSION})


@public_bp.route("/api/health")
def health():
    """Readiness: DB reachable + tmp/blob dirs writable. Remote storage
    backends are deliberately not probed (flapping/cost/credentials)."""
    try:
        with db() as conn:
            conn.execute("SELECT 1").fetchone()
        for d in (paths.tmp_dir, paths.blob_dir):
            if not os.path.isdir(d) or not os.access(d, os.W_OK):
                return jsonify({"ok": False, "error": "storage_unwritable"}), 503
    except Exception:
        return jsonify({"ok": False, "error": "db_unavailable"}), 503
    return jsonify({"ok": True, "version": APP_VERSION})


@public_bp.route("/api/config")
def public_config():
    # M10: p2p_ice_servers is deliberately NOT exposed here -- it may
    # contain TURN credentials. ICE config is issued only to paired
    # P2P participants by the p2p routes.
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
            "pickup_code_length": pickup_code_length(),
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
    """Legacy single-shot upload.

    H3: nothing touches request.files/request.form (which spools the
    whole multipart body to disk) until the cheap header checks pass:
    uploads_enabled, a Content-Length cap derived from the configured
    single/total limits, the disk guard, and -- when Turnstile is
    enabled -- the captcha/ticket credentials from the
    X-Turnstile-Response / X-Upload-Ticket headers. When Turnstile is
    enabled there is NO form-field fallback for credentials: parsing
    the form to find them is exactly the unauthenticated fill-disk
    hole. The form-field fallback remains only when Turnstile is
    disabled (compat for old clients; it also drives ticket chaining).
    Turnstile/ticket is checked BEFORE the code-occupancy lookup so
    this cannot be used as a code-existence oracle."""
    if get_setting("uploads_enabled") != "1":
        return jsonify({"error": "uploads_disabled"}), 403
    declared = request.content_length or 0
    # Pre-parse body cap: blob is bounded by min(total, single+16MiB)
    # for files and less for text; allow 1MiB of multipart overhead.
    body_cap = min(effective_max_bytes(), effective_single_bytes() + 16 * 1024 * 1024)
    if declared > body_cap + 1024 * 1024:
        return jsonify({"error": "too_large"}), 413
    if declared:
        err = disk_guard_error(declared)
        if err:
            return err
    turnstile_enabled = bool(
        get_setting("turnstile_site_key") and get_setting("turnstile_secret_key")
    )
    header_ticket = request.headers.get("X-Upload-Ticket", "")
    header_response = request.headers.get("X-Turnstile-Response", "")
    header_checked = False
    if turnstile_enabled or header_ticket or header_response:
        err = turnstile_error(header_response, header_ticket)
        if err:
            return err
        header_checked = True
    # --- body parsing starts here ---
    blob = request.files.get("blob")
    if blob is None:
        return jsonify({"error": "missing_blob"}), 400
    kind = request.form.get("kind", "")
    if kind not in ("file", "text"):
        return jsonify({"error": "bad_kind"}), 400
    expires_in = strict_int(request.form.get("expires_in", "86400"))
    if expires_in not in EXPIRY_OPTIONS:
        return jsonify({"error": "bad_expiry"}), 400
    burn = _parse_burn(request.form.get("burn"))
    if burn is None:
        return jsonify({"error": "bad_burn"}), 400
    max_downloads = _parse_max_downloads(request.form.get("max_downloads"), burn)
    if max_downloads is None:
        return jsonify({"error": "bad_max_downloads"}), 400
    kdf = kdf_version(request.form.get("kdf"))
    if kdf is None:
        return jsonify({"error": "bad_kdf"}), 400
    requested_code = (request.form.get("code") or "").strip().upper()
    if requested_code and (
        not (pickup_code_length() <= len(requested_code) <= 10)
        or any(c not in CODE_ALPHABET for c in requested_code)
    ):
        return jsonify({"error": "bad_code"}), 400
    if not header_checked:
        # Turnstile disabled only (see docstring): form-field compat.
        err = turnstile_error(
            request.form.get("cf_turnstile_response", ""), request.form.get("upload_ticket", "")
        )
        if err:
            return err
    # M5: reserve the requested code for this request before spooling,
    # so a concurrent upload cannot snipe it mid-transfer.
    owner = "single-" + secrets.token_hex(8)
    if requested_code:
        err = validate_requested_code(
            requested_code, owner=owner, reserve_ttl=SINGLE_SHOT_RESERVE_TTL
        )
        if err:
            return err
    try:
        ip_hash = client_ip_hash()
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
                err = validate_requested_code(
                    requested_code, owner=owner, reserve_ttl=SINGLE_SHOT_RESERVE_TTL
                )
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
    finally:
        if requested_code:
            release_code_reservation(requested_code, owner=owner)


# ---- Chunked single-blob upload (legacy + text fallback) ------------------ #
def _session_dir(upload_id, prefix="up-"):
    if not isinstance(upload_id, str) or not re.fullmatch(r"[a-f0-9]{16}", upload_id):
        return None
    return os.path.join(paths.tmp_dir, prefix + upload_id)


def _load_session(upload_id, prefix="up-"):
    sdir = _session_dir(upload_id, prefix=prefix)
    if not sdir or not os.path.isdir(sdir):
        return None, None
    try:
        with open(os.path.join(sdir, "meta.json"), encoding="utf-8") as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        return None, None
    if not isinstance(meta, dict):
        return None, None
    return sdir, meta


def _session_claim_path(sdir):
    return os.path.join(sdir, ".claimed")


def _session_result_path(sdir):
    return os.path.join(sdir, "result.json")


def _renew_reservation(meta, owner):
    """Re-validate/renew this session's code reservation (M5). Returns
    an error response or None. No-op for sessions without a code yet."""
    code = meta.get("code") or ""
    if not code:
        return None
    return validate_requested_code(code, owner=owner, reserve_ttl=RESERVE_TTL_SECONDS)


def _finish_session(sdir, meta, owner, result):
    """Success path (M4/M5): drop parts+meta, keep an idempotent result
    tombstone until cleanup, release claim and code reservation."""
    try:
        for name in os.listdir(sdir):
            if name in (".claimed", "result.json"):
                continue
            try:
                os.remove(os.path.join(sdir, name))
            except OSError:
                pass
    except OSError:
        pass
    try:
        _write_json_atomic(_session_result_path(sdir), result)
    except OSError:
        pass
    _release_claim(_session_claim_path(sdir))
    if meta.get("code"):
        release_code_reservation(meta["code"], owner=owner)


def _abort_session_dir(sdir, prefix="up-"):
    """Abort a chunked/v3 session (M4/M5). Returns an error response if
    a complete is in progress (session must not be deleted under it),
    else None. Idempotent for unknown/finished sessions; aborting a
    completed tombstone only removes the tombstone, never the item."""
    if not sdir or not os.path.isdir(sdir):
        return None
    if _read_result(_session_result_path(sdir)) is not None:
        shutil.rmtree(sdir, ignore_errors=True)
        return None
    _sdir, meta = _load_session(os.path.basename(sdir)[len(prefix):], prefix=prefix)
    if meta is None:
        shutil.rmtree(sdir, ignore_errors=True)
        return None
    if not _try_claim(_session_claim_path(sdir)):
        return jsonify({"error": "complete_in_progress"}), 409
    if meta.get("code"):
        owner = os.path.basename(sdir)[len(prefix):]
        release_code_reservation(meta["code"], owner=owner)
    shutil.rmtree(sdir, ignore_errors=True)
    return None


def _part_body_too_large():
    """H3 pre-parse cap for part endpoints: reject an oversized chunk
    body from Content-Length before request.form/files spool it."""
    declared = request.content_length or 0
    return declared > UPLOAD_CHUNK_MAX + 64 * 1024


def _write_part_atomic(part_path, stream):
    """Write an uploaded chunk to a temp name and rename into place, so
    a concurrent complete never reads a half-written part and a failed
    overwrite keeps the previous part. Returns size, or -1 if the
    chunk exceeds UPLOAD_CHUNK_MAX."""
    tmp_path = part_path + ".tmp-" + secrets.token_hex(4)
    size = 0
    try:
        with open(tmp_path, "wb") as out:
            while True:
                data = stream.read(1024 * 256)
                if not data:
                    break
                size += len(data)
                if size > UPLOAD_CHUNK_MAX:
                    return -1
                out.write(data)
        os.replace(tmp_path, part_path)
        return size
    finally:
        try:
            os.remove(tmp_path)
        except OSError:
            pass


@public_bp.route("/api/upload/init", methods=["POST"])
def upload_init():
    data, err = _json_data()
    if err:
        return err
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
    # M6: single-file cap applies on its own (was ANDed with the total
    # cap, letting max_single_mb be bypassed via chunked init).
    if kind == "file" and total_size > effective_single_bytes() + 16 * 1024 * 1024:
        return jsonify({"error": "too_large"}), 413
    kdf = kdf_version(data.get("kdf"))
    if kdf is None:
        return jsonify({"error": "bad_kdf"}), 400
    requested_code, err = _requested_code(data)
    if err:
        return err
    burn = _parse_burn(data.get("burn"))
    if burn is None:
        return jsonify({"error": "bad_burn"}), 400
    max_downloads = _parse_max_downloads(data.get("max_downloads"), burn)
    if max_downloads is None:
        return jsonify({"error": "bad_max_downloads"}), 400
    err = turnstile_error(_str_field(data, "cf_turnstile_response"), _str_field(data, "upload_ticket"))
    if err:
        return err
    ip_hash = client_ip_hash()
    err = limits_error(kind, total_size, ip_hash)
    if err:
        return err
    upload_id = secrets.token_hex(8)
    # M5: reserve the requested code for this session up front.
    if requested_code:
        err = validate_requested_code(
            requested_code, owner=upload_id, reserve_ttl=RESERVE_TTL_SECONDS
        )
        if err:
            return err
    sdir = _session_dir(upload_id)
    try:
        os.makedirs(sdir, exist_ok=True)
        meta = {
            "type": "chunked",
            "kind": kind,
            "expires_in": expires_in,
            "burn": burn,
            "max_downloads": max_downloads,
            "code": requested_code,
            "code_requested": bool(requested_code),
            "kdf": kdf,
            "total_size": total_size,
            "chunks": chunks,
            "ip_hash": ip_hash,
            "created": int(time.time()),
        }
        _write_json_atomic(os.path.join(sdir, "meta.json"), meta)
    except OSError:
        if requested_code:
            release_code_reservation(requested_code, owner=upload_id)
        return jsonify({"error": "storage_error"}), 502
    return jsonify({"upload_id": upload_id, "upload_ticket": issue_upload_ticket()})


@public_bp.route("/api/upload/part", methods=["POST"])
def upload_part():
    if _part_body_too_large():
        return jsonify({"error": "chunk_too_large"}), 413
    upload_id = request.form.get("upload_id", "")
    sdir, meta = _load_session(upload_id)
    if meta is None or session_type(meta) != "chunked":
        return jsonify({"error": "no_session"}), 404
    if os.path.exists(_session_claim_path(sdir)):
        return jsonify({"error": "complete_in_progress"}), 409
    index = strict_int(request.form.get("index", "-1"))
    if index is None:
        return jsonify({"error": "bad_index"}), 400
    if not (0 <= index < meta["chunks"]):
        return jsonify({"error": "bad_index"}), 400
    chunk = request.files.get("chunk")
    if chunk is None:
        return jsonify({"error": "missing_chunk"}), 400
    # M5: keep the reservation alive across a long upload; fail fast
    # if the code was lost (reservation expired and code sniped).
    err = _renew_reservation(meta, upload_id)
    if err:
        return err
    path = os.path.join(sdir, f"part-{index:05d}")
    try:
        size = _write_part_atomic(path, chunk.stream)
        if size < 0:
            return jsonify({"error": "chunk_too_large"}), 413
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
        if not os.path.exists(_session_claim_path(sdir)):
            if meta.get("code"):
                release_code_reservation(meta["code"], owner=upload_id)
            shutil.rmtree(sdir, ignore_errors=True)
        return jsonify({"error": "too_large"}), 413
    return jsonify({"ok": True, "received": len(part_names)})


@public_bp.route("/api/upload/complete", methods=["POST"])
def upload_complete():
    data, err = _json_data()
    if err:
        return err
    upload_id = data.get("upload_id", "")
    sdir = _session_dir(upload_id)
    if sdir:
        result = _read_result(_session_result_path(sdir))
        if result is not None:
            return jsonify(result)
    sdir, meta = _load_session(upload_id)
    if meta is None or session_type(meta) != "chunked":
        return jsonify({"error": "no_session"}), 404
    # M4: exactly one concurrent complete wins the claim; the loser
    # gets 409 (or the idempotent result) and touches nothing.
    if not _try_claim(_session_claim_path(sdir)):
        result = _read_result(_session_result_path(sdir))
        if result is not None:
            return jsonify(result)
        return jsonify({"error": "complete_in_progress"}), 409
    claim = _session_claim_path(sdir)
    try:
        os.utime(sdir, None)
    except OSError:
        pass
    parts = []
    for i in range(meta["chunks"]):
        p = os.path.join(sdir, f"part-{i:05d}")
        if not os.path.exists(p):
            _release_claim(claim)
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
            _release_claim(claim)
            return jsonify({"error": "size_mismatch"}), 400
        err = limits_error(
            meta["kind"], size, meta["ip_hash"], already_on_disk=size,
            exclude_session_id=upload_id,
        )
        if err:
            _release_claim(claim)
            return err
        code = meta["code"]
        if code:
            err = _renew_reservation(meta, upload_id)
            if err:
                _release_claim(claim)
                return err
        else:
            # Reserve a generated code too, so insert cannot collide.
            for _ in range(5):
                code = new_code()
                if not validate_requested_code(
                    code, owner=upload_id, reserve_ttl=SINGLE_SHOT_RESERVE_TTL
                ):
                    meta = dict(meta, code=code)
                    break
            else:
                _release_claim(claim)
                return jsonify({"error": "code_taken"}), 409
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
    except CodeTakenError:
        _release_claim(claim)
        return jsonify({"error": "code_taken"}), 409
    except StorageError as e:
        _release_claim(claim)
        return storage_error_response(e)
    except Exception:
        _release_claim(claim)
        raise
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
    _finish_session(sdir, meta, upload_id, result)
    return jsonify(result)


@public_bp.route("/api/upload/abort", methods=["POST"])
def upload_abort():
    data, err = _json_data()
    if err:
        return err
    err = _abort_session_dir(_session_dir(data.get("upload_id", "")))
    if err:
        return err
    return jsonify({"ok": True})


# ---- NEW: Server-side v3/v4 streaming multi-file E2EE for ALL backends ---- #
@public_bp.route("/api/upload/v3/init", methods=["POST"])
def upload_v3_init():
    """Chunked per-file streaming E2EE upload for local/WebDAV/FTP/SFTP (no 500MB cap)."""
    data, err = _json_data()
    if err:
        return err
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
    requested_code, err = _requested_code(data)
    if err:
        return err
    burn = _parse_burn(data.get("burn"))
    if burn is None:
        return jsonify({"error": "bad_burn"}), 400
    max_downloads = _parse_max_downloads(data.get("max_downloads"), burn)
    if max_downloads is None:
        return jsonify({"error": "bad_max_downloads"}), 400
    err = turnstile_error(_str_field(data, "cf_turnstile_response"), _str_field(data, "upload_ticket"))
    if err:
        return err
    ip_hash = client_ip_hash()
    err = limits_error("file", total, ip_hash)
    if err:
        return err
    upload_id = secrets.token_hex(8)
    if requested_code:
        err = validate_requested_code(
            requested_code, owner=upload_id, reserve_ttl=RESERVE_TTL_SECONDS
        )
        if err:
            return err
    sdir = _session_dir(upload_id, prefix="up3-")
    try:
        os.makedirs(sdir, exist_ok=True)
        meta = {
            "type": "chunked3",
            "code": requested_code,
            "code_requested": bool(requested_code),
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
        _write_json_atomic(os.path.join(sdir, "meta.json"), meta)
    except OSError:
        if requested_code:
            release_code_reservation(requested_code, owner=upload_id)
        return jsonify({"error": "storage_error"}), 502
    return jsonify({"upload_id": upload_id, "upload_ticket": issue_upload_ticket()})


@public_bp.route("/api/upload/v3/part", methods=["POST"])
def upload_v3_part():
    if _part_body_too_large():
        return jsonify({"error": "chunk_too_large"}), 413
    upload_id = request.form.get("upload_id", "")
    sdir, meta = _load_session(upload_id, prefix="up3-")
    if meta is None or session_type(meta) != "chunked3":
        return jsonify({"error": "no_session"}), 404
    if os.path.exists(_session_claim_path(sdir)):
        return jsonify({"error": "complete_in_progress"}), 409
    fi = strict_int(request.form.get("file_index", "-1"))
    pi = strict_int(request.form.get("part_index", "-1"))
    if fi is None or pi is None:
        return jsonify({"error": "bad_index"}), 400
    if not (0 <= fi < len(meta["sizes"])) or not (0 <= pi < meta["parts"][fi]):
        return jsonify({"error": "bad_index"}), 400
    chunk = request.files.get("chunk")
    if chunk is None:
        return jsonify({"error": "missing_chunk"}), 400
    err = _renew_reservation(meta, upload_id)
    if err:
        return err
    part_path = os.path.join(sdir, f"f{fi:03d}-p{pi:05d}")
    try:
        size = _write_part_atomic(part_path, chunk.stream)
        if size < 0:
            return jsonify({"error": "chunk_too_large"}), 413
        # Guard disk usage against oversized aggregate parts
        received = 0
        for name in os.listdir(sdir):
            if name.startswith("f") and ".tmp-" not in name:
                try:
                    received += os.path.getsize(os.path.join(sdir, name))
                except OSError:
                    pass
    except FileNotFoundError:
        return jsonify({"error": "no_session"}), 404
    if received > meta["total_size"]:
        if not os.path.exists(_session_claim_path(sdir)):
            if meta.get("code"):
                release_code_reservation(meta["code"], owner=upload_id)
            shutil.rmtree(sdir, ignore_errors=True)
        return jsonify({"error": "too_large"}), 413
    return jsonify({"ok": True})


@public_bp.route("/api/upload/v3/complete", methods=["POST"])
def upload_v3_complete():
    data, err = _json_data()
    if err:
        return err
    upload_id = data.get("upload_id", "")
    sdir = _session_dir(upload_id, prefix="up3-")
    if sdir:
        result = _read_result(_session_result_path(sdir))
        if result is not None:
            return jsonify(result)
    sdir, meta = _load_session(upload_id, prefix="up3-")
    if meta is None or session_type(meta) != "chunked3":
        return jsonify({"error": "no_session"}), 404
    if not _try_claim(_session_claim_path(sdir)):
        result = _read_result(_session_result_path(sdir))
        if result is not None:
            return jsonify(result)
        return jsonify({"error": "complete_in_progress"}), 409
    claim = _session_claim_path(sdir)
    try:
        os.utime(sdir, None)
    except OSError:
        pass

    # Verify all parts exist first (session kept for retry, M4)
    for fi, pc in enumerate(meta["parts"]):
        for pi in range(pc):
            if not os.path.exists(os.path.join(sdir, f"f{fi:03d}-p{pi:05d}")):
                _release_claim(claim)
                return jsonify({"error": "missing_parts"}), 400

    backend = get_setting("default_backend")
    if backend not in BACKENDS:
        backend = "local"
    code = meta["code"]
    if code:
        err = _renew_reservation(meta, upload_id)
        if err:
            _release_claim(claim)
            return err
    else:
        for _ in range(5):
            code = new_code()
            if not validate_requested_code(
                code, owner=upload_id, reserve_ttl=SINGLE_SHOT_RESERVE_TTL
            ):
                meta = dict(meta, code=code)
                break
        else:
            _release_claim(claim)
            return jsonify({"error": "code_taken"}), 409

    err = limits_error(
        "file", meta["total_size"], meta["ip_hash"],
        already_on_disk=meta["total_size"], exclude_session_id=upload_id,
    )
    if err:
        _release_claim(claim)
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
        if max_dl is None:
            raise ValueError("bad_max_downloads")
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
    except sqlite3.IntegrityError:
        # Own freshly-saved objects only (claim excludes a concurrent
        # winner sharing them); parts are kept so complete can retry.
        for sf in saved_files:
            storage_delete(backend, sf["key"])
        _release_claim(claim)
        return jsonify({"error": "code_taken"}), 409
    except ValueError:
        for sf in saved_files:
            storage_delete(backend, sf["key"])
        _release_claim(claim)
        return jsonify({"error": "size_mismatch"}), 400
    except StorageError as e:
        for sf in saved_files:
            storage_delete(backend, sf["key"])
        _release_claim(claim)
        return storage_error_response(e)
    except Exception:
        for sf in saved_files:
            storage_delete(backend, sf["key"])
        _release_claim(claim)
        raise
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
    result = {
        "code": code,
        "expires_at": now + meta["expires_in"],
        "size": meta["total_size"],
        "backend": backend,
        "max_downloads": max_dl,
    }
    _finish_session(sdir, meta, upload_id, result)
    return jsonify(result)


@public_bp.route("/api/upload/v3/abort", methods=["POST"])
def upload_v3_abort():
    data, err = _json_data()
    if err:
        return err
    err = _abort_session_dir(
        _session_dir(data.get("upload_id", ""), prefix="up3-"), prefix="up3-"
    )
    if err:
        return err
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


def _direct_claim_path(mpath):
    return mpath + ".claimed"


def _direct_result_path(mpath):
    return mpath + ".result"


def _direct_result(session_id):
    mpath = direct_meta_path(session_id)
    if not mpath:
        return None
    return _read_result(_direct_result_path(mpath))


def _finish_direct(mpath, meta, session_id, result):
    """Success path (M4/M5): keep an idempotent result tombstone until
    cleanup, drop the session meta, release claim and reservation.
    The uploaded object now belongs to the item and is never deleted
    by a duplicate complete/abort."""
    try:
        _write_json_atomic(_direct_result_path(mpath), result)
    except OSError:
        pass
    remove_meta(mpath)
    _release_claim(_direct_claim_path(mpath))
    if meta.get("code"):
        release_code_reservation(meta["code"], owner=session_id)


def _claim_direct(session_id, expect_type):
    """Load+claim a direct session for complete (M4). Returns
    (mpath, meta, error_response). A concurrent loser gets 409 (or the
    idempotent result) and must not touch the shared object."""
    result = _direct_result(session_id)
    if result is not None:
        return None, None, jsonify(result)
    mpath, meta = load_direct_session(session_id, expect_type)
    if meta is None:
        return None, None, (jsonify({"error": "no_session"}), 404)
    if meta == "bad_type":
        return None, None, (jsonify({"error": "bad_session"}), 400)
    if not _try_claim(_direct_claim_path(mpath)):
        result = _direct_result(session_id)
        if result is not None:
            return None, None, jsonify(result)
        return None, None, (jsonify({"error": "complete_in_progress"}), 409)
    try:
        os.utime(mpath, None)
    except OSError:
        pass
    return mpath, meta, None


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
    data, err = _json_data()
    if err:
        return err
    if get_setting("default_backend") != "s3":
        return jsonify({"direct": False})
    cfg = s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return jsonify({"direct": False})
    kind = data.get("kind", "")
    if kind not in ("file", "text"):
        return jsonify({"error": "bad_kind"}), 400
    expires_in = strict_int(data.get("expires_in", 86400))
    total_size = strict_int(data.get("total_size", 0))
    if expires_in is None or total_size is None:
        return jsonify({"error": "bad_params"}), 400
    if expires_in not in EXPIRY_OPTIONS or total_size <= 0:
        return jsonify({"error": "bad_params"}), 400
    # M6: single-file cap on its own (was ANDed with the total cap).
    if kind == "file" and total_size > effective_single_bytes() + 16 * 1024 * 1024:
        return jsonify({"error": "too_large"}), 413
    kdf = kdf_version(data.get("kdf"))
    if kdf is None:
        return jsonify({"error": "bad_kdf"}), 400
    requested_code, err = _requested_code(data)
    if err:
        return err
    burn = _parse_burn(data.get("burn"))
    if burn is None:
        return jsonify({"error": "bad_burn"}), 400
    max_downloads = _parse_max_downloads(data.get("max_downloads"), burn)
    if max_downloads is None:
        return jsonify({"error": "bad_max_downloads"}), 400
    err = turnstile_error(_str_field(data, "cf_turnstile_response"), _str_field(data, "upload_ticket"))
    if err:
        return err
    ip_hash = client_ip_hash()
    err = limits_error(kind, total_size, ip_hash, spool=False)
    if err:
        return err
    session_id = secrets.token_hex(8)
    # M5: reserve the code (requested or generated) for this session
    # before handing out presigned URLs, so it cannot be sniped while
    # the client uploads directly to S3.
    code = requested_code
    for _ in range(5):
        if not code:
            code = new_code()
        err = validate_requested_code(code, owner=session_id, reserve_ttl=RESERVE_TTL_SECONDS)
        if not err:
            break
        if requested_code:
            return err
        code = ""
    else:
        return jsonify({"error": "code_taken"}), 409
    key = s3_object_key(cfg, code)
    no_store = bool(burn) or kind == "text"
    try:
        if total_size <= S3_MULTIPART_THRESHOLD:
            put_url = s3_presign_url(
                cfg, "PUT", key, expires=900, content_length=total_size,
                object_cache_control="no-store" if no_store else None,
            )
            meta = {
                "type": "direct", "code": code, "code_requested": bool(requested_code),
                "key": key, "kind": kind,
                "total_size": total_size, "expires_in": expires_in, "burn": burn,
                "max_downloads": max_downloads, "kdf": kdf, "ip_hash": ip_hash,
                "multipart": False, "s3_upload_id": "", "created": int(time.time()),
            }
            _write_json_atomic(direct_meta_path(session_id), meta)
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
            release_code_reservation(code, owner=session_id)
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
            "type": "direct", "code": code, "code_requested": bool(requested_code),
            "key": key, "kind": kind,
            "total_size": total_size, "expires_in": expires_in, "burn": burn,
            "max_downloads": max_downloads, "kdf": kdf, "ip_hash": ip_hash,
            "multipart": True, "s3_upload_id": s3_uid, "num_parts": num_parts,
            "part_size": part_size, "created": int(time.time()),
        }
        _write_json_atomic(direct_meta_path(session_id), meta)
        return jsonify({
            "direct": True, "session_id": session_id,
            "upload_ticket": issue_upload_ticket(), "multipart": True,
            "part_size": part_size, "urls": urls,
        })
    except (StorageError, OSError) as e:
        _log.warning("direct init storage error: %s", e)
        release_code_reservation(code, owner=session_id)
        return jsonify({"direct": False})


@public_bp.route("/api/upload/direct/complete", methods=["POST"])
def upload_direct_complete():
    data, err = _json_data()
    if err:
        return err
    session_id = data.get("session_id", "")
    # M4: atomic claim; a concurrent loser gets 409/idempotent result
    # and never deletes the winner's (shared) object.
    mpath, meta, err = _claim_direct(session_id, "direct")
    if err:
        return err
    claim = _direct_claim_path(mpath)
    cfg = s3_cfg()
    started = time.time()
    _complete_t0 = time.monotonic()
    _mp_ms = 0
    _head_ms = 0
    try:
        if meta["multipart"]:
            _t = time.monotonic()
            try:
                err = complete_multipart(
                    cfg, meta["key"], meta["s3_upload_id"], data.get("etags"), meta.get("num_parts")
                )
            except (StorageError, FileNotFoundError):
                # A previous complete attempt may already have finished
                # the multipart upload; if the object is there with the
                # right size, proceed instead of failing the retry.
                try:
                    actual_size, _etag = s3_head(cfg, meta["key"])
                except (StorageError, FileNotFoundError):
                    raise
                if actual_size != meta["total_size"]:
                    raise
                err = None
            _mp_ms = int((time.monotonic() - _t) * 1000)
            if err:
                _release_claim(claim)
                return err  # session kept: client may retry with fixed etags
        _t = time.monotonic()
        actual_size, _etag = s3_head(cfg, meta["key"])
        _head_ms = int((time.monotonic() - _t) * 1000)
        if actual_size != meta["total_size"]:
            # Keep session+object: the client may re-PUT via its
            # presigned URL and complete again (M4/M5 data preservation).
            _release_claim(claim)
            return jsonify({"error": "size_mismatch"}), 400
        err = limits_error(
            meta["kind"], actual_size, meta["ip_hash"], spool=False,
            exclude_session_id=session_id,
        )
        if err:
            _release_claim(claim)
            return err
        err = _renew_reservation(meta, session_id)
        if err:
            _release_claim(claim)
            return err
        code = meta["code"]
        old_key = meta["key"]
        now = int(time.time())
        max_dl = _parse_max_downloads(meta.get("max_downloads", 0), meta["burn"])
        if max_dl is None:
            _release_claim(claim)
            return jsonify({"error": "bad_max_downloads"}), 400
        with db() as conn:
            conn.execute(
                "INSERT INTO items "
                "(code, kind, size, created, expires, burn, backend, storage_key, ip_hash, kdf, encrypted, max_downloads)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (code, meta["kind"], actual_size, now, now + meta["expires_in"],
                 meta["burn"], "s3", old_key, meta["ip_hash"], meta["kdf"], 1, max_dl),
            )
    except sqlite3.IntegrityError:
        # Code taken despite reservation (expired + sniped). Do NOT
        # delete the object: it is this session's upload, kept for a
        # possible retry; a concurrent winner's object is a different
        # key and is never touched here (M4).
        _release_claim(claim)
        return jsonify({"error": "code_taken"}), 409
    except (StorageError, FileNotFoundError) as e:
        _release_claim(claim)
        return storage_error_response(e)
    except Exception:
        _release_claim(claim)
        raise
    # Rotate off the presigned-PUT key AFTER insert (async callback
    # repoints the row); large objects rotate in background so the
    # code is issued without waiting on a server-side copy.
    _t0 = time.monotonic()
    try:
        final_key = rotate_key_async(
            cfg, old_key, actual_size,
            no_store=bool(meta.get("burn")) or meta["kind"] == "text",
            on_rotated=lambda nk, c=code, ok=old_key: _repoint_item_key(c, ok, nk),
            multipart=bool(meta.get("multipart")),
        )
    except Exception as e:
        # Item already inserted pointing at old_key; rotation failure
        # must not fail the complete or strand the claim.
        _log.warning("direct complete rotate failed for %s: %s", code, e)
        final_key = old_key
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
    result = {
        "code": code, "expires_at": now + meta["expires_in"],
        "size": actual_size, "backend": "s3", "max_downloads": max_dl,
    }
    _finish_direct(mpath, meta, session_id, result)
    _log.info("direct complete done size=%d elapsed=%.2fs", actual_size, time.time() - started)
    return jsonify(result)


@public_bp.route("/api/upload/direct/abort", methods=["POST"])
def upload_direct_abort():
    data, err = _json_data()
    if err:
        return err
    session_id = data.get("session_id", "")
    mpath = direct_meta_path(session_id)
    if mpath and _read_result(_direct_result_path(mpath)) is not None:
        # Already completed: abort only clears the tombstone, never
        # the live item's object.
        remove_meta(mpath)
        try:
            os.remove(_direct_result_path(mpath))
        except OSError:
            pass
        return jsonify({"ok": True})
    mpath, meta = load_direct_session(session_id, "direct")
    if isinstance(meta, dict):
        if not _try_claim(_direct_claim_path(mpath)):
            return jsonify({"error": "complete_in_progress"}), 409
        cfg = s3_cfg()
        if meta.get("multipart"):
            abort_multipart(cfg, meta["key"], meta.get("s3_upload_id"))
        storage_delete("s3", meta["key"])
        if meta.get("code"):
            release_code_reservation(meta["code"], owner=session_id)
        remove_meta(mpath)
        _release_claim(_direct_claim_path(mpath))
    return jsonify({"ok": True})


@public_bp.route("/api/upload/direct3/init", methods=["POST"])
def upload_direct3_init():
    data, err = _json_data()
    if err:
        return err
    if get_setting("default_backend") != "s3":
        return jsonify({"direct": False})
    cfg = s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return jsonify({"direct": False})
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
    cver = crypto_version(data.get("crypto_ver", 4), default=4)
    if cver is None or cver == 0:
        return jsonify({"error": "bad_crypto_ver"}), 400
    requested_code, err = _requested_code(data)
    if err:
        return err
    burn = _parse_burn(data.get("burn"))
    if burn is None:
        return jsonify({"error": "bad_burn"}), 400
    max_downloads = _parse_max_downloads(data.get("max_downloads"), burn)
    if max_downloads is None:
        return jsonify({"error": "bad_max_downloads"}), 400
    err = turnstile_error(_str_field(data, "cf_turnstile_response"), _str_field(data, "upload_ticket"))
    if err:
        return err
    ip_hash = client_ip_hash()
    err = limits_error("file", total, ip_hash, spool=False)
    if err:
        return err
    session_id = secrets.token_hex(8)
    # M5: reserve requested/generated code for this session at init.
    code = requested_code
    for _ in range(5):
        if not code:
            code = new_code()
        err = validate_requested_code(code, owner=session_id, reserve_ttl=RESERVE_TTL_SECONDS)
        if not err:
            break
        if requested_code:
            return err
        code = ""
    else:
        return jsonify({"error": "code_taken"}), 409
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
        release_code_reservation(code, owner=session_id)
        return jsonify({"direct": False})
    meta = {
        "type": "direct3", "code": code, "code_requested": bool(requested_code),
        "kind": "file", "total_size": total,
        "expires_in": expires_in, "burn": burn, "max_downloads": max_downloads,
        "kdf": kdf, "crypto_ver": cver, "ip_hash": ip_hash, "files": files_meta,
        "created": int(time.time()), "v3": True,
    }
    try:
        _write_json_atomic(direct_meta_path(session_id), meta)
    except OSError:
        release_code_reservation(code, owner=session_id)
        return jsonify({"direct": False})
    return jsonify({
        "direct": True, "session_id": session_id,
        "upload_ticket": issue_upload_ticket(), "files": out_files,
    })


@public_bp.route("/api/upload/direct3/complete", methods=["POST"])
def upload_direct3_complete():
    data, err = _json_data()
    if err:
        return err
    session_id = data.get("session_id", "")
    mpath, meta, err = _claim_direct(session_id, "direct3")
    if err:
        return err
    claim = _direct_claim_path(mpath)
    cfg = s3_cfg()
    etags_all = data.get("etags") or []
    started = time.time()
    try:
        for idx, fm in enumerate(meta["files"]):
            if fm["multipart"]:
                etags = etags_all[idx] if isinstance(etags_all, list) and idx < len(etags_all) else []
                try:
                    err = complete_multipart(cfg, fm["key"], fm["s3_upload_id"], etags, fm["num_parts"])
                except (StorageError, FileNotFoundError):
                    # Already completed by a previous attempt? Proceed
                    # if the object is present with the right size.
                    try:
                        actual, _etag = s3_head(cfg, fm["key"])
                    except (StorageError, FileNotFoundError):
                        raise
                    if actual != fm["size"]:
                        raise
                    err = None
                if err:
                    # Keep the whole session (incl. already-completed
                    # files) so the client can retry with fixed etags.
                    _release_claim(claim)
                    return err
            actual, _etag = s3_head(cfg, fm["key"])
            if actual != fm["size"]:
                _release_claim(claim)
                return jsonify({"error": "size_mismatch"}), 400
        err = limits_error(
            "file", meta["total_size"], meta["ip_hash"], spool=False,
            exclude_session_id=session_id,
        )
        if err:
            _release_claim(claim)
            return err
        err = _renew_reservation(meta, session_id)
        if err:
            _release_claim(claim)
            return err
        code = meta["code"]
        now = int(time.time())
        max_dl = _parse_max_downloads(meta.get("max_downloads", 0), meta["burn"])
        if max_dl is None:
            _release_claim(claim)
            return jsonify({"error": "bad_max_downloads"}), 400
        manifest = json.dumps([{"key": fm["key"], "size": fm["size"]} for fm in meta["files"]])
        with db() as conn:
            conn.execute(
                "INSERT INTO items "
                "(code, kind, size, created, expires, burn, backend, storage_key, ip_hash, kdf, files, encrypted, max_downloads, crypto_ver)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (code, "file", meta["total_size"], now, now + meta["expires_in"],
                 meta["burn"], "s3", meta["files"][0]["key"], meta["ip_hash"],
                 meta["kdf"], manifest, 1, max_dl, meta.get("crypto_ver", 3)),
            )
    except sqlite3.IntegrityError:
        # Never delete the session's objects on a code conflict (M4):
        # they are kept for a possible retry, and a concurrent
        # winner's keys are different objects entirely.
        _release_claim(claim)
        return jsonify({"error": "code_taken"}), 409
    except (StorageError, FileNotFoundError) as e:
        _release_claim(claim)
        return storage_error_response(e)
    except Exception:
        _release_claim(claim)
        raise
    for fm in meta["files"]:
        old_key = fm["key"]
        try:
            new_key = rotate_key_async(
                cfg, old_key, fm["size"], no_store=bool(meta.get("burn")),
                on_rotated=lambda nk, c=code, ok=old_key: _repoint_item_key(c, ok, nk),
                multipart=bool(fm.get("multipart")),
            )
        except Exception as e:
            _log.warning("direct3 complete rotate failed for %s: %s", code, e)
            new_key = old_key
        if new_key != old_key:
            _repoint_item_key(code, old_key, new_key)
    emit_webhook_event("share.created", {
        "code": code, "kind": "file", "size": meta["total_size"],
        "file_count": len(meta["files"]), "expires_at": now + meta["expires_in"],
        "encrypted": True, "burn": bool(meta["burn"]), "max_downloads": max_dl,
    })
    result = {
        "code": code, "expires_at": now + meta["expires_in"],
        "size": meta["total_size"], "backend": "s3", "max_downloads": max_dl,
    }
    _finish_direct(mpath, meta, session_id, result)
    _log.info("direct3 complete done size=%d files=%d elapsed=%.2fs",
              meta["total_size"], len(meta["files"]), time.time() - started)
    return jsonify(result)


@public_bp.route("/api/upload/direct3/abort", methods=["POST"])
def upload_direct3_abort():
    data, err = _json_data()
    if err:
        return err
    session_id = data.get("session_id", "")
    mpath = direct_meta_path(session_id)
    if mpath and _read_result(_direct_result_path(mpath)) is not None:
        remove_meta(mpath)
        try:
            os.remove(_direct_result_path(mpath))
        except OSError:
            pass
        return jsonify({"ok": True})
    mpath, meta = load_direct_session(session_id, "direct3")
    if isinstance(meta, dict):
        if not _try_claim(_direct_claim_path(mpath)):
            return jsonify({"error": "complete_in_progress"}), 409
        cfg = s3_cfg()
        for fm in meta.get("files", []):
            if fm.get("multipart"):
                abort_multipart(cfg, fm["key"], fm.get("s3_upload_id"))
            storage_delete("s3", fm["key"])
        if meta.get("code"):
            release_code_reservation(meta["code"], owner=session_id)
        remove_meta(mpath)
        _release_claim(_direct_claim_path(mpath))
    return jsonify({"ok": True})


def _zip_entries_checked(backend, manifest):
    """Verify every manifest entry exists BEFORE streaming a ZIP (H4),
    so a missing blob is an error response, not a silently truncated
    200 archive. Returns (entries, None) or (None, error_response).
    S3 uses HEAD; other backends probe by opening the stream and
    pulling the first chunk (there is no generic exists API), then
    close it -- the entry is re-opened lazily during streaming, and
    any failure there propagates instead of being skipped."""
    entries = []
    for idx, entry in enumerate(manifest):
        if not isinstance(entry, dict) or not isinstance(entry.get("key"), str):
            return None, (jsonify({"error": "not_found"}), 404)
        name = entry.get("name") or f"file-{idx}"
        try:
            if backend == "s3":
                actual = s3_head_size(s3_cfg(), entry["key"])
                expected = entry.get("size")
                if isinstance(expected, int) and actual != expected:
                    return None, (jsonify({"error": "storage_error"}), 502)
            else:
                stream = storage_stream(backend, entry["key"])
                try:
                    next(iter(stream), None)
                finally:
                    try:
                        stream.close()
                    except Exception:
                        pass
        except FileNotFoundError:
            return None, (jsonify({"error": "not_found"}), 404)
        except StorageError:
            return None, (jsonify({"error": "storage_error"}), 502)
        entries.append((name, entry["key"]))
    return entries, None


def _zip_response(backend, entries, code, on_complete=None):
    def _gen():
        try:
            for name, key in entries:
                # No silent skip: a blob that vanished after the
                # pre-check aborts the stream loudly (H4).
                yield name, storage_stream(backend, key)
        finally:
            if on_complete is not None:
                on_complete()

    return Response(
        stream_with_context(stream_zip_entries(_gen())),
        mimetype="application/zip",
        headers={
            "Content-Disposition": build_content_disposition(f"parcel-{code}.zip"),
            "Cache-Control": "no-store",
            "X-Accel-Buffering": "no",
        },
    )


# ---- Lookup & Fetch routes ------------------------------------------------ #
@public_bp.route("/api/item/<code>")
def item_info(code):
    norm = code.strip().upper()
    if pickup_blocked(norm, namespace="item"):
        return jsonify({"error": "too_many_attempts"}), 429
    row = get_item(norm)
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    if row is not None:
        pickup_succeeded(norm, namespace="item")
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
        pickup_succeeded(norm, namespace="collect")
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
        # H1: fallback_code (which embeds the E2EE secret) is never
        # selected or returned here; it is delivered only to the
        # paired receiver via the p2p routes.
        room = conn.execute(
            "SELECT code, files_json, total_size, state, created, expires "
            "FROM p2p_rooms WHERE code = ? AND expires > ? AND state != 'closed'",
            (norm, now),
        ).fetchone()
    if room is not None:
        pickup_succeeded(norm, namespace="p2p")
        files_meta = json.loads(room["files_json"] or "[]")
        return jsonify(
            {
                "code": room["code"],
                "kind": "p2p",
                "size": room["total_size"],
                "files": files_meta,
                "file_count": len(files_meta),
                "p2p_state": room["state"],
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
        pickup_succeeded(norm, namespace="inbox")
        return jsonify({"code": inbox["code"], "kind": "inbox"})

    pickup_failed(norm, namespace="item")
    return jsonify({"error": "not_found"}), 404


@public_bp.route("/api/fetch/<code>/url")
def fetch_direct_url(code):
    # M2: HEAD must not consume a download or mint a URL.
    if request.method == "HEAD":
        return jsonify({"error": "method_not_allowed"}), 405
    code = code.upper()
    if pickup_blocked(code, namespace="item"):
        return jsonify({"error": "too_many_attempts"}), 429
    row = get_item(code)
    if row is None:
        pickup_failed(code, namespace="item")
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    pickup_succeeded(code, namespace="item")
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
    # M2: HEAD must not consume burn/max_downloads or mint URLs/token.
    if request.method == "HEAD":
        return jsonify({"error": "method_not_allowed"}), 405
    code = code.upper()
    if pickup_blocked(code, namespace="item"):
        return jsonify({"error": "too_many_attempts"}), 429
    row = get_item(code)
    if row is None:
        pickup_failed(code, namespace="item")
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    pickup_succeeded(code, namespace="item")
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
    # M3: bind the token to this item instance, so it cannot be
    # replayed against a different item that later reuses the code.
    # Repeated use within the TTL for THIS item remains allowed
    # (multi-file fetch / Range resume).
    dl_token = issue_download_token(code, ttl=ttl, item_key=item_instance_key(row))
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
    row = get_item(code, include_burned=True)
    if row is None:
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    # M3: token must belong to this item instance.
    if not verify_download_token(code, dl_token, item_key=item_instance_key(row)):
        return jsonify({"error": "invalid_token"}), 403
    if row["encrypted"]:
        return jsonify({"error": "encrypted_item"}), 400
    try:
        manifest = json.loads(row["files"] or "[]")
    except Exception:
        return jsonify({"error": "not_found"}), 404
    if not manifest:
        return jsonify({"error": "not_found"}), 404
    # H4: verify all entries exist before any ZIP bytes stream.
    entries, err = _zip_entries_checked(row["backend"], manifest)
    if err:
        return err
    if request.method == "HEAD":
        return Response(
            b"", mimetype="application/zip",
            headers={
                "Content-Disposition": build_content_disposition(f"parcel-{code}.zip"),
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",
            },
        )
    return _zip_response(row["backend"], entries, code)


@public_bp.route("/api/fetch/<code>/file/<int:idx>")
def fetch_manifest_file(code, idx):
    """Stream individual file from a multi-file manifest with full HTTP Range support."""
    code = code.upper()
    dl_token = request.args.get("dl_token", "")
    row = get_item(code, include_burned=True)
    if row is None:
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    if not verify_download_token(code, dl_token, item_key=item_instance_key(row)):
        return jsonify({"error": "invalid_token"}), 403
    try:
        manifest = json.loads(row["files"] or "[]")
    except Exception:
        return jsonify({"error": "not_found"}), 404
    if not (0 <= idx < len(manifest)):
        return jsonify({"error": "not_found"}), 404
    entry = manifest[idx]
    if not isinstance(entry, dict) or not isinstance(entry.get("key"), str):
        return jsonify({"error": "not_found"}), 404
    total = strict_int(entry.get("size"))
    if total is None or total < 0:
        return jsonify({"error": "not_found"}), 404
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
    if pickup_blocked(code, namespace="item"):
        return jsonify({"error": "too_many_attempts"}), 429
    data, err = _json_data()
    if err:
        return err
    dl_token = str(data.get("dl_token") or request.args.get("dl_token") or "").strip()
    row = get_item(code, include_burned=True)
    if row is None:
        pickup_failed(code, namespace="item")
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"ok": True})
    if not verify_download_token(code, dl_token, item_key=item_instance_key(row)):
        return jsonify({"error": "invalid_token"}), 403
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
    if pickup_blocked(code, namespace="item"):
        return jsonify({"error": "too_many_attempts"}), 429
    row = get_item(code)
    if row is None:
        pickup_failed(code, namespace="item")
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    pickup_succeeded(code, namespace="item")

    total = int(row["size"])
    max_dl = int(row["max_downloads"] or 0)
    eff_cap = 1 if row["burn"] else max_dl
    is_limited = eff_cap > 0
    # HEAD is handled inside _serve_range_stream before any consume.
    is_range_sub = _is_range_subrequest(is_limited)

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
