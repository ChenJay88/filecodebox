# -*- coding: utf-8 -*-
"""Reverse Collect Box blueprint: write-isolated submissions + owner management + streaming ZIP.

Bug-audit 2026-12-28 notes:
- M12/L25: submit honours ``uploads_enabled`` and the site-wide size
  ceilings (``max_file_size_mb`` total / ``max_single_mb`` single file) in
  addition to the box's own ``max_file_size``. A collect submission is a
  single file (or text note), so the effective ceiling is
  ``min(box limit if set, max_single_mb, max_file_size_mb)``. This is a
  deliberate behaviour change: raising a box limit above the site limit no
  longer lets anonymous submitters exceed the site cap.
- Pre-parse: feature toggles, pickup lock, box state, Content-Length and
  header-carried Turnstile/ticket (``X-Turnstile-Response`` /
  ``X-Upload-Ticket``) are checked before ``request.files``/``request.form``
  trigger multipart spooling. Body-carried Turnstile fields remain as a
  fallback for existing clients.
- H6/M8: the submission row, box counters and per-IP daily quota are
  committed in one BEGIN IMMEDIATE transaction that re-checks the parent
  box still exists / is open / is unexpired (INSERT ... WHERE EXISTS).
  A box deleted mid-submit therefore rejects the submission (and the
  just-uploaded blob is removed) instead of accept-then-vanish.
- M18: MIME-family rules (``image/*``) are decided by extension family or
  magic-byte sniffing, never by the user-supplied Content-Type; downloads
  derive Content-Type from an extension whitelist, never the stored
  user-supplied MIME.
"""
import hmac
import inspect
import itertools
import json
import mimetypes
import os
import secrets
import time

from flask import Blueprint, Response, current_app, jsonify, request, stream_with_context

from fcb.cleanup import delete_collect_box
from fcb.config import (
    ABS_MAX_BYTES,
    BACKENDS,
    CODE_ALPHABET,
    EXPIRY_OPTIONS,
    local_day_start,
    paths,
    strict_int,
)
from fcb.db import (
    code_in_use,
    db,
    effective_max_bytes,
    effective_single_bytes,
    get_setting,
    pickup_code_length,
    setting_int,
)
from fcb.security import (
    build_content_disposition,
    client_ip_hash,
    disk_guard_error,
    hash_token,
    is_admin_authenticated,
    pickup_blocked,
    pickup_failed,
    pickup_succeeded,
    sanitize_filename,
    storage_error_response,
    turnstile_error,
)
from fcb.storage import StorageError, storage_delete, storage_save, storage_stream
from fcb.webhooks import emit_webhook_event
from fcb.zip_stream import stream_zip_entries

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


# M1: namespaced pickup-failure buckets (see fcb.security).
_PICKUP_NS = "namespace" in inspect.signature(pickup_blocked).parameters


def _pickup_blocked(code):
    return pickup_blocked(code, namespace="collect") if _PICKUP_NS else pickup_blocked(code)


def _pickup_failed(code):
    if _PICKUP_NS:
        pickup_failed(code, namespace="collect")
    else:
        pickup_failed(code)


def _pickup_succeeded(code):
    if _PICKUP_NS:
        pickup_succeeded(code, namespace="collect")
    else:
        pickup_succeeded(code)


collect_bp = Blueprint("collect", __name__)

MAX_COLLECT_FILES = 100
MAX_TITLE_LEN = 120
MAX_DESC_LEN = 2000
MAX_SENDER_NOTE_LEN = 200
MAX_BOXES_PER_IP_HOUR = 30
_MULTIPART_OVERHEAD = 1024 * 1024


def _normalize_exts(raw_exts):
    if isinstance(raw_exts, str):
        raw_exts = [s.strip() for s in raw_exts.split(",")]
    if not isinstance(raw_exts, list) or not raw_exts:
        return ["*"]
    cleaned = []
    for item in raw_exts:
        v = str(item or "").strip().lower()
        if not v:
            continue
        if v == "*":
            return ["*"]
        if v not in cleaned:
            cleaned.append(v[:32])
    return cleaned or ["*"]


# --- M18: extension / magic-byte based type checks ----------------------- #
_SNIFF_RULES = (
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"BM", "image/bmp"),
    (b"%PDF-", "application/pdf"),
    (b"PK\x03\x04", "application/zip"),
    (b"\x1f\x8b", "application/gzip"),
    (b"ID3", "audio/mpeg"),
    (b"\xff\xfb", "audio/mpeg"),
    (b"OggS", "audio/ogg"),
    (b"fLaC", "audio/flac"),
)


def _sniff_mime(head):
    if not head:
        return None
    for magic, mime in _SNIFF_RULES:
        if head.startswith(magic):
            return mime
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "audio/wav"
    if len(head) >= 12 and head[4:8] == b"ftyp":
        return "video/mp4"
    return None


def _ext_allowed(filename, mime, allowed_exts, head=b""):
    """Decide by extension family / magic bytes. The user-supplied ``mime``
    is deliberately ignored: it is attacker-controlled (M18)."""
    if not allowed_exts or "*" in allowed_exts:
        return True
    ext = os.path.splitext(filename)[1].lower()
    guessed = mimetypes.guess_type(filename)[0] or ""
    sniffed = _sniff_mime(head) or ""
    for rule in allowed_exts:
        r = str(rule).strip().lower()
        if not r:
            continue
        if r.endswith("/*"):
            family = r[:-2]
            if guessed.split("/", 1)[0] == family or sniffed.split("/", 1)[0] == family:
                return True
        elif "/" in r:  # exact MIME rule, e.g. image/png
            if guessed == r or sniffed == r:
                return True
        elif r.startswith("."):
            if ext == r:
                return True
        elif ext == f".{r}":
            return True
    return False


# Content-Type for downloads: extension whitelist only, never the stored
# user-supplied MIME, and never active-content types (M18).
_BLOCKED_DOWNLOAD_MIMES = {
    "text/html",
    "application/xhtml+xml",
    "image/svg+xml",
    "text/javascript",
    "application/javascript",
    "text/x-html",
}


def _safe_download_mime(filename):
    guessed = mimetypes.guess_type(filename or "")[0]
    if not guessed or guessed in _BLOCKED_DOWNLOAD_MIMES:
        return "application/octet-stream"
    return guessed


def _get_manage_token():
    # Header only: ?token= leaks into logs/history. Downloads fetch a
    # blob with this header instead of navigating to a token URL.
    return (request.headers.get("X-Collect-Token") or "").strip()


def _require_owner_box(drop_code):
    code = drop_code.strip().upper()
    token = _get_manage_token()
    if not token:
        return None, (jsonify({"error": "forbidden"}), 403)
    with db() as conn:
        box = conn.execute("SELECT * FROM collect_boxes WHERE drop_code = ?", (code,)).fetchone()
    if not box:
        return None, (jsonify({"error": "not_found"}), 404)
    if box["expires"] <= int(time.time()):
        delete_collect_box(box["id"])
        return None, (jsonify({"error": "expired"}), 410)
    if not hmac.compare_digest(hash_token(token), box["manage_token_hash"]):
        return None, (jsonify({"error": "forbidden"}), 403)
    return box, None


def _public_box_dict(box):
    return {
        "drop_code": box["drop_code"],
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


def _turnstile_enabled():
    return bool(get_setting("turnstile_site_key") and get_setting("turnstile_secret_key"))


def _header_turnstile_check():
    """Pre-parse Turnstile/ticket check from headers.

    Returns (error_response_or_None, checked_bool). When Turnstile is
    enabled and the client sent X-Upload-Ticket / X-Turnstile-Response,
    verify before the multipart body is parsed/spooled. Otherwise the
    caller falls back to body fields after parsing."""
    if not _turnstile_enabled():
        return None, True  # nothing to check, ever
    ticket = request.headers.get("X-Upload-Ticket", "")
    response = request.headers.get("X-Turnstile-Response", "")
    if ticket or response:
        return turnstile_error(response, ticket), True
    # H3: Turnstile enabled => credentials must arrive via headers so they
    # are verified before the multipart body is spooled; no body fallback.
    return (jsonify({"error": "captcha_required"}), 403), True


def _body_turnstile_check(payload):
    """Fallback: Turnstile fields carried in the (already parsed) body."""
    if not _turnstile_enabled():
        return None
    resp = request.form.get("cf_turnstile_response", "") or payload.get("cf_turnstile_response", "")
    ticket = request.form.get("upload_ticket", "") or payload.get("upload_ticket", "")
    if not isinstance(resp, str) or not isinstance(ticket, str):
        return jsonify({"error": "bad_params"}), 400
    return turnstile_error(resp, ticket)


def _site_ceiling(box):
    """L25: min(box limit if set, site single-file, site total)."""
    ceiling = min(effective_single_bytes(), effective_max_bytes())
    box_cap = int(box["max_file_size"] or 0)
    if box_cap > 0:
        ceiling = min(ceiling, box_cap)
    return ceiling


@collect_bp.route("/api/collect/create", methods=["POST"])
def collect_create():
    if get_setting("collect_enabled") != "1":
        return jsonify({"error": "collect_disabled"}), 403
    admin = is_admin_authenticated()
    if get_setting("uploads_enabled") != "1" and not admin:
        return jsonify({"error": "uploads_disabled"}), 403
    data = json_dict()
    if data is None:
        return jsonify({"error": "bad_json"}), 400
    for field in ("title", "description", "cf_turnstile_response", "upload_ticket"):
        if field in data and not isinstance(data[field], str):
            return jsonify({"error": "bad_params"}), 400
    raw_exts = data.get("allowed_exts")
    if raw_exts is not None and not isinstance(raw_exts, (str, list)):
        return jsonify({"error": "bad_params"}), 400
    if isinstance(raw_exts, list) and any(not isinstance(x, str) for x in raw_exts):
        return jsonify({"error": "bad_params"}), 400
    if not admin:
        err = turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
        if err:
            return err

    title = (data.get("title") or "").strip()[:MAX_TITLE_LEN]
    if not title:
        return jsonify({"error": "missing_title"}), 400
    description = (data.get("description") or "").strip()[:MAX_DESC_LEN]
    max_files = strict_int(data.get("max_files", 20))
    max_file_size = strict_int(data.get("max_file_size", 0))
    expires_in = strict_int(data.get("expires_in", 86400))
    if max_files is None or max_file_size is None or expires_in is None:
        return jsonify({"error": "bad_params"}), 400
    if not (1 <= max_files <= MAX_COLLECT_FILES) \
            or not (0 <= max_file_size <= ABS_MAX_BYTES):
        return jsonify({"error": "bad_params"}), 400
    if expires_in not in EXPIRY_OPTIONS:
        return jsonify({"error": "bad_expiry"}), 400

    allowed_exts = _normalize_exts(raw_exts)
    now = int(time.time())
    expires = now + expires_in
    ip_hash = client_ip_hash()
    manage_token = secrets.token_urlsafe(32)
    drop_code = None

    # M8: per-IP hourly count + insert in one BEGIN IMMEDIATE transaction.
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not admin:
            recent = conn.execute(
                "SELECT COUNT(*) AS c FROM collect_boxes WHERE ip_hash = ? AND created >= ?",
                (ip_hash, now - 3600),
            ).fetchone()["c"]
            if recent >= MAX_BOXES_PER_IP_HOUR:
                return jsonify({"error": "rate_limited"}), 429
        for _ in range(200):
            cand = "".join(secrets.choice(CODE_ALPHABET) for _ in range(pickup_code_length()))
            if not code_in_use(conn, cand):
                drop_code = cand
                break
        if drop_code is None:
            return jsonify({"error": "rate_limited"}), 429
        conn.execute(
            "INSERT INTO collect_boxes "
            "(drop_code, manage_token_hash, title, description, max_files, max_file_size, "
            "allowed_exts, created, expires, is_closed, ip_hash) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                drop_code,
                hash_token(manage_token),
                title,
                description,
                max_files,
                max_file_size,
                json.dumps(allowed_exts),
                now,
                expires,
                0,
                ip_hash,
            ),
        )
    return jsonify(
        {
            "drop_code": drop_code,
            "manage_token": manage_token,
            "title": title,
            "expires_at": expires,
            "max_files": max_files,
            "allowed_exts": allowed_exts,
        }
    )


@collect_bp.route("/api/collect/<drop_code>")
def collect_public_info(drop_code):
    """Public drop box info — strictly write-isolated (never exposes submissions)."""
    code = drop_code.strip().upper()
    if _pickup_blocked(code):
        return jsonify({"error": "too_many_attempts"}), 429
    with db() as conn:
        box = conn.execute("SELECT * FROM collect_boxes WHERE drop_code = ?", (code,)).fetchone()
    if not box:
        _pickup_failed(code)
        return jsonify({"error": "not_found"}), 404
    if box["expires"] <= int(time.time()):
        delete_collect_box(box["id"])
        return jsonify({"error": "expired"}), 410
    _pickup_succeeded(code)
    return jsonify(_public_box_dict(box))


def _collect_submit_gate(box, size):
    """Advisory early gate (fast fail): per-box total cap + per-IP daily
    caps + disk guard. The authoritative quota/parent check runs inside
    the insert transaction (_insert_submission_atomic); this only avoids
    spooling/uploading blobs that are obviously over a cap."""
    ip_hash = client_ip_hash()
    box_cap_mb = setting_int("collect_max_total_mb_per_box", 10240)
    if box_cap_mb > 0 and box["total_size"] + size > box_cap_mb * 1024 * 1024:
        return jsonify({"error": "box_full"}), 429
    per_day = setting_int("collect_submit_per_ip_day", 100)
    ip_cap_mb = setting_int("collect_max_bytes_per_ip_day_mb", 5120)
    if per_day > 0 or ip_cap_mb > 0:
        with db() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS c, COALESCE(SUM(size),0) AS s FROM collect_submissions "
                "WHERE ip_hash = ? AND created >= ?",
                (ip_hash, local_day_start()),
            ).fetchone()
        if per_day > 0 and row["c"] >= per_day:
            return jsonify({"error": "rate_limited"}), 429
        if ip_cap_mb > 0 and row["s"] + size > ip_cap_mb * 1024 * 1024:
            return jsonify({"error": "ip_bytes_limited"}), 429
    return disk_guard_error(size, already_on_disk=size)


def _insert_submission_atomic(box, kind, filename, mime, size, backend, storage_key,
                              text_content, sender_note, ip_hash):
    """H6/M8: insert + counters + per-IP quota in one BEGIN IMMEDIATE txn.

    Re-reads the parent box under the write lock: if it was deleted,
    closed or expired while the blob uploaded, the submission is rejected
    (caller deletes the blob) instead of being accepted then vanishing.
    Returns (submission_id, None) or (None, error_response)."""
    now = int(time.time())
    per_day = setting_int("collect_submit_per_ip_day", 100)
    ip_cap = setting_int("collect_max_bytes_per_ip_day_mb", 5120) * 1024 * 1024
    total_cap = setting_int("collect_max_total_mb_per_box", 10240) * 1024 * 1024
    day_start = local_day_start()
    outcome = None
    sub_id = None
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        fresh = conn.execute(
            "SELECT * FROM collect_boxes WHERE id = ?", (box["id"],)
        ).fetchone()
        if fresh is None:
            outcome = (jsonify({"error": "not_found"}), 404)
        elif fresh["expires"] <= now:
            outcome = (jsonify({"error": "expired"}), 410)
        elif fresh["is_closed"]:
            outcome = (jsonify({"error": "box_closed"}), 403)
        else:
            if per_day > 0 or ip_cap > 0:
                row = conn.execute(
                    "SELECT COUNT(*) AS c, COALESCE(SUM(size),0) AS s "
                    "FROM collect_submissions WHERE ip_hash = ? AND created >= ?",
                    (ip_hash, day_start),
                ).fetchone()
                if per_day > 0 and row["c"] >= per_day:
                    outcome = (jsonify({"error": "rate_limited"}), 429)
                elif ip_cap > 0 and row["s"] + size > ip_cap:
                    outcome = (jsonify({"error": "ip_bytes_limited"}), 429)
            if outcome is None:
                cur = conn.execute(
                    "UPDATE collect_boxes SET submitted_count = submitted_count + 1, "
                    "total_size = total_size + ? "
                    "WHERE id = ? AND is_closed = 0 AND expires > ? "
                    "AND submitted_count < max_files "
                    "AND (? <= 0 OR total_size + ? <= ?)",
                    (size, box["id"], now, total_cap, size, total_cap),
                )
                if cur.rowcount == 0:
                    outcome = (jsonify({"error": "box_full"}), 403)
                else:
                    sub_cur = conn.execute(
                        "INSERT INTO collect_submissions "
                        "(box_id, kind, filename, mime, size, backend, storage_key, "
                        "text_content, sender_note, created, ip_hash) "
                        "SELECT ?,?,?,?,?,?,?,?,?,?,? "
                        "WHERE EXISTS (SELECT 1 FROM collect_boxes "
                        "WHERE id = ? AND is_closed = 0 AND expires > ?)",
                        (box["id"], kind, filename, mime, size, backend, storage_key,
                         text_content, sender_note, now, ip_hash, box["id"], now),
                    )
                    if sub_cur.rowcount == 0:
                        outcome = (jsonify({"error": "not_found"}), 404)
                    else:
                        sub_id = sub_cur.lastrowid
        if outcome is not None:
            # Undo any partial write (counter bump) before db() commits.
            conn.rollback()
    return sub_id, outcome


@collect_bp.route("/api/collect/<drop_code>/submit", methods=["POST"])
def collect_submit(drop_code):
    # --- pre-parse checks (before request.files/form spool the body) --- #
    if get_setting("collect_enabled") != "1":
        return jsonify({"error": "collect_disabled"}), 403
    if get_setting("uploads_enabled") != "1" and not is_admin_authenticated():
        return jsonify({"error": "uploads_disabled"}), 403  # M12
    code = drop_code.strip().upper()
    if _pickup_blocked(code):
        return jsonify({"error": "too_many_attempts"}), 429
    with db() as conn:
        box = conn.execute("SELECT * FROM collect_boxes WHERE drop_code = ?", (code,)).fetchone()
    if not box:
        _pickup_failed(code)
        return jsonify({"error": "not_found"}), 404
    if box["expires"] <= int(time.time()):
        delete_collect_box(box["id"])
        return jsonify({"error": "expired"}), 410
    if box["is_closed"]:
        return jsonify({"error": "box_closed"}), 403
    if box["submitted_count"] >= box["max_files"]:
        return jsonify({"error": "box_full"}), 403
    ceiling = _site_ceiling(box)
    declared = request.content_length or 0
    if declared > ceiling + _MULTIPART_OVERHEAD:
        return jsonify({"error": "too_large"}), 413
    err, turnstile_checked = _header_turnstile_check()
    if err:
        return err

    # --- body parsing starts here --- #
    payload = {}
    if "json" in (request.mimetype or ""):
        payload = json_dict()
        if payload is None:
            return jsonify({"error": "bad_json"}), 400
    if not turnstile_checked:
        err = _body_turnstile_check(payload)
        if err:
            return err
    _pickup_succeeded(code)

    sender_note = request.form.get("sender_note")
    if sender_note is None:
        sender_note = payload.get("sender_note", "")
    if not isinstance(sender_note, str):
        return jsonify({"error": "bad_params"}), 400
    sender_note = sender_note.strip()[:MAX_SENDER_NOTE_LEN]
    ip_hash = client_ip_hash()
    allowed_exts = json.loads(box["allowed_exts"] or '["*"]')

    up_file = request.files.get("file")
    if up_file is not None:
        filename = sanitize_filename(up_file.filename or "file")
        tmp_path = os.path.join(paths.tmp_dir, "col-" + secrets.token_hex(8) + ".part")
        size = 0
        head = b""
        try:
            with open(tmp_path, "wb") as out:
                while True:
                    chunk = up_file.stream.read(256 * 1024)
                    if not chunk:
                        break
                    if len(head) < 512:
                        head += chunk[: 512 - len(head)]
                    size += len(chunk)
                    if size > ceiling:
                        return jsonify({"error": "too_large"}), 413
                    out.write(chunk)
            if size == 0:
                return jsonify({"error": "empty"}), 400
            if not _ext_allowed(filename, up_file.mimetype, allowed_exts, head):
                return jsonify({"error": "ext_not_allowed", "allowed_exts": allowed_exts}), 403
            err = _collect_submit_gate(box, size)
            if err:
                return err

            backend = get_setting("default_backend")
            if backend not in BACKENDS:
                backend = "local"
            storage_key = storage_save(backend, f"COL{code}", tmp_path, no_store=True)
            sub_id, outcome = _insert_submission_atomic(
                box, "file", filename, _safe_download_mime(filename), size,
                backend, storage_key, None, sender_note, ip_hash,
            )
            if outcome is not None:
                storage_delete(backend, storage_key)
                return outcome
        except StorageError as exc:
            return storage_error_response(exc)
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

        emit_webhook_event(
            "collect.submitted",
            {"code": code, "title": box["title"], "kind": "file", "size": size},
        )
        return jsonify({"ok": True, "submission_id": sub_id, "filename": filename, "size": size})

    # Text submission
    if not _ext_allowed("note.txt", "text/plain", allowed_exts):
        return jsonify({"error": "ext_not_allowed", "allowed_exts": allowed_exts}), 403
    text = request.form.get("text") if "text" in request.form else payload.get("text")
    if text is not None and not isinstance(text, str):
        return jsonify({"error": "bad_params"}), 400
    text = text or ""
    if not text:
        return jsonify({"error": "empty"}), 400
    max_chars = setting_int("max_text_chars", 200000)
    if len(text) > max_chars:
        return jsonify({"error": "too_large"}), 413
    size = len(text.encode("utf-8"))
    if size > ceiling:
        return jsonify({"error": "too_large"}), 413
    err = _collect_submit_gate(box, size)
    if err:
        return err
    sub_id, outcome = _insert_submission_atomic(
        box, "text", "note.txt", "text/plain; charset=utf-8", size,
        "local", None, text, sender_note, ip_hash,
    )
    if outcome is not None:
        return outcome

    emit_webhook_event(
        "collect.submitted",
        {"code": code, "title": box["title"], "kind": "text", "size": size},
    )
    return jsonify({"ok": True, "submission_id": sub_id, "size": size})


@collect_bp.route("/api/collect/manage/<drop_code>")
def collect_manage_view(drop_code):
    box, err = _require_owner_box(drop_code)
    if err:
        return err
    with db() as conn:
        subs = conn.execute(
            "SELECT id, kind, filename, mime, size, text_content, sender_note, created "
            "FROM collect_submissions WHERE box_id = ? ORDER BY id DESC",
            (box["id"],),
        ).fetchall()
    return jsonify(
        {
            "box": _public_box_dict(box),
            "submissions": [dict(s) for s in subs],
        }
    )


@collect_bp.route("/api/collect/manage/<drop_code>/toggle", methods=["POST"])
def collect_manage_toggle(drop_code):
    box, err = _require_owner_box(drop_code)
    if err:
        return err
    data = json_dict()
    if data is None:
        return jsonify({"error": "bad_json"}), 400
    if "is_closed" in data:
        parsed = strict_bool(data["is_closed"])
        if parsed is None:
            return jsonify({"error": "bad_params"}), 400
        new_closed = 1 if parsed else 0
    else:
        new_closed = 0 if box["is_closed"] else 1
    with db() as conn:
        conn.execute("UPDATE collect_boxes SET is_closed = ? WHERE id = ?", (new_closed, box["id"]))
    return jsonify({"ok": True, "is_closed": bool(new_closed)})


@collect_bp.route("/api/collect/manage/<drop_code>/file/<int:sub_id>")
def collect_manage_download(drop_code, sub_id):
    box, err = _require_owner_box(drop_code)
    if err:
        return err
    with db() as conn:
        sub = conn.execute(
            "SELECT * FROM collect_submissions WHERE id = ? AND box_id = ?",
            (sub_id, box["id"]),
        ).fetchone()
    if not sub:
        return jsonify({"error": "not_found"}), 404
    if sub["kind"] == "text":
        data = (sub["text_content"] or "").encode("utf-8")
        return Response(
            data,
            mimetype="text/plain; charset=utf-8",
            headers={
                "Content-Disposition": build_content_disposition(sub["filename"] or f"note-{sub_id}.txt"),
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )
    try:
        stream = storage_stream(sub["backend"], sub["storage_key"])
    except FileNotFoundError:
        return jsonify({"error": "not_found"}), 404
    except StorageError:
        return jsonify({"error": "storage_error"}), 502
    return current_app.response_class(
        stream,
        # M18: derived from the extension whitelist, never the stored
        # user-supplied MIME (a .txt submitted as text/html stays text).
        mimetype=_safe_download_mime(sub["filename"]),
        headers={
            "Content-Disposition": build_content_disposition(sub["filename"] or "file"),
            "Content-Length": str(sub["size"]),
            "Cache-Control": "no-store",
            "X-Accel-Buffering": "no",
            "X-Content-Type-Options": "nosniff",
        },
    )


def _peek_entry_stream(backend, key, size):
    """Open a storage stream and read its first chunk now, so a missing
    blob fails before ZIP headers are sent instead of silently producing
    an incomplete archive (H4). Returns an iterable of chunks."""
    stream = storage_stream(backend, key)
    iterator = iter(stream)
    first = next(iterator, b"")
    if size > 0 and not first:
        raise FileNotFoundError("blob missing or empty")
    return itertools.chain([first] if first else [], iterator)


@collect_bp.route("/api/collect/manage/<drop_code>/zip")
def collect_manage_zip(drop_code):
    box, err = _require_owner_box(drop_code)
    if err:
        return err
    with db() as conn:
        subs = conn.execute(
            "SELECT * FROM collect_submissions WHERE box_id = ? ORDER BY id ASC",
            (box["id"],),
        ).fetchall()
    if not subs:
        return jsonify({"error": "empty_box"}), 404

    # H4: validate every entry up front; a missing blob is a 502, never a
    # silently incomplete ZIP.
    entries = []
    for s in subs:
        if s["kind"] == "text":
            name = s["filename"] or f"note-{s['id']}.txt"
            entries.append((name, [(s["text_content"] or "").encode("utf-8")]))
        else:
            name = s["filename"] or f"file-{s['id']}"
            if not s["storage_key"]:
                return jsonify({"error": "missing_entry", "filename": name}), 502
            try:
                entries.append((name, _peek_entry_stream(s["backend"], s["storage_key"], s["size"])))
            except (FileNotFoundError, StorageError):
                return jsonify({"error": "missing_entry", "filename": name}), 502

    zip_name = sanitize_filename(f"{box['title']}-{box['drop_code']}.zip")
    return Response(
        stream_with_context(stream_zip_entries(iter(entries))),
        mimetype="application/zip",
        headers={
            "Content-Disposition": build_content_disposition(zip_name),
            "Cache-Control": "no-store",
            "X-Accel-Buffering": "no",
        },
    )


@collect_bp.route("/api/collect/manage/<drop_code>/sub/<int:sub_id>", methods=["DELETE"])
def collect_manage_delete_sub(drop_code, sub_id):
    box, err = _require_owner_box(drop_code)
    if err:
        return err
    # M9: atomically claim the row (DELETE + counter decrement in one
    # BEGIN IMMEDIATE txn); only the claim winner touches storage/counters,
    # so concurrent deletes cannot double-decrement.
    sub = None
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT * FROM collect_submissions WHERE id = ? AND box_id = ?",
            (sub_id, box["id"]),
        ).fetchone()
        if row is not None:
            cur = conn.execute(
                "DELETE FROM collect_submissions WHERE id = ? AND box_id = ?",
                (sub_id, box["id"]),
            )
            if cur.rowcount == 1:
                sub = dict(row)
                conn.execute(
                    "UPDATE collect_boxes SET submitted_count = MAX(0, submitted_count - 1), "
                    "total_size = MAX(0, total_size - ?) WHERE id = ?",
                    (sub["size"], box["id"]),
                )
    if sub is None:
        return jsonify({"error": "not_found"}), 404
    if sub["storage_key"] and not storage_delete(sub["backend"], sub["storage_key"]):
        # M17: surface the failure and restore row + counters so the owner
        # can retry instead of believing the submission is gone.
        try:
            with db() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "INSERT INTO collect_submissions "
                    "(id, box_id, kind, filename, mime, size, backend, storage_key, "
                    "text_content, sender_note, created, ip_hash) "
                    "SELECT ?,?,?,?,?,?,?,?,?,?,?,? "
                    "WHERE EXISTS (SELECT 1 FROM collect_boxes WHERE id = ?)",
                    (sub["id"], sub["box_id"], sub["kind"], sub["filename"], sub["mime"],
                     sub["size"], sub["backend"], sub["storage_key"], sub["text_content"],
                     sub["sender_note"], sub["created"], sub.get("ip_hash"), box["id"]),
                )
                conn.execute(
                    "UPDATE collect_boxes SET submitted_count = submitted_count + 1, "
                    "total_size = total_size + ? WHERE id = ?",
                    (sub["size"], box["id"]),
                )
        except Exception:
            pass
        return jsonify({"error": "storage_error"}), 502
    return jsonify({"ok": True})


@collect_bp.route("/api/collect/manage/<drop_code>", methods=["DELETE"])
def collect_manage_destroy(drop_code):
    box, err = _require_owner_box(drop_code)
    if err:
        return err
    if not delete_collect_box(box["id"]):  # M17
        return jsonify({"error": "delete_failed"}), 502
    return jsonify({"ok": True})
