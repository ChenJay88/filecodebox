# -*- coding: utf-8 -*-
"""Reverse Collect Box blueprint: write-isolated submissions + owner management + streaming ZIP."""
import hmac
import json
import os
import secrets
import time

from flask import Blueprint, Response, current_app, jsonify, request, stream_with_context

from fcb.cleanup import delete_collect_box
from fcb.config import BACKENDS, EXPIRY_OPTIONS, local_day_start, paths, strict_int
from fcb.db import db, effective_single_bytes, get_setting, new_code, setting_int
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

collect_bp = Blueprint("collect", __name__)

MAX_COLLECT_FILES = 100
MAX_TITLE_LEN = 120
MAX_DESC_LEN = 2000
MAX_SENDER_NOTE_LEN = 200
MAX_BOXES_PER_IP_HOUR = 30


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


def _ext_allowed(filename, mime, allowed_exts):
    if not allowed_exts or "*" in allowed_exts:
        return True
    ext = os.path.splitext(filename)[1].lower()
    mime_base = (mime or "").split(";", 1)[0].strip().lower()
    for rule in allowed_exts:
        r = str(rule).strip().lower()
        if not r:
            continue
        if r.endswith("/*") and mime_base.startswith(r[:-1]):
            return True
        if r.startswith(".") and ext == r:
            return True
        if not r.startswith(".") and ext == f".{r}":
            return True
    return False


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


@collect_bp.route("/api/collect/create", methods=["POST"])
def collect_create():
    if get_setting("collect_enabled") != "1":
        return jsonify({"error": "collect_disabled"}), 403
    if get_setting("uploads_enabled") != "1" and not is_admin_authenticated():
        return jsonify({"error": "uploads_disabled"}), 403
    data = request.get_json(silent=True) or {}
    if not is_admin_authenticated():
        err = turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
        if err:
            return err

    title = str(data.get("title") or "").strip()[:MAX_TITLE_LEN]
    if not title:
        return jsonify({"error": "missing_title"}), 400
    description = str(data.get("description") or "").strip()[:MAX_DESC_LEN]
    max_files = strict_int(data.get("max_files", 20))
    max_file_size = strict_int(data.get("max_file_size", 0))
    expires_in = strict_int(data.get("expires_in", 86400))
    if max_files is None or max_file_size is None or expires_in is None:
        return jsonify({"error": "bad_params"}), 400
    if not (1 <= max_files <= MAX_COLLECT_FILES) or max_file_size < 0:
        return jsonify({"error": "bad_params"}), 400
    if expires_in not in EXPIRY_OPTIONS:
        return jsonify({"error": "bad_expiry"}), 400

    allowed_exts = _normalize_exts(data.get("allowed_exts"))
    now = int(time.time())
    expires = now + expires_in
    ip_hash = client_ip_hash()

    if not is_admin_authenticated():
        with db() as conn:
            recent = conn.execute(
                "SELECT COUNT(*) AS c FROM collect_boxes WHERE ip_hash = ? AND created >= ?",
                (ip_hash, now - 3600),
            ).fetchone()["c"]
        if recent >= MAX_BOXES_PER_IP_HOUR:
            return jsonify({"error": "rate_limited"}), 429

    drop_code = new_code()
    manage_token = secrets.token_urlsafe(32)

    with db() as conn:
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
    if pickup_blocked(code):
        return jsonify({"error": "too_many_attempts"}), 429
    with db() as conn:
        box = conn.execute("SELECT * FROM collect_boxes WHERE drop_code = ?", (code,)).fetchone()
    if not box:
        pickup_failed(code)
        return jsonify({"error": "not_found"}), 404
    if box["expires"] <= int(time.time()):
        delete_collect_box(box["id"])
        return jsonify({"error": "expired"}), 410
    pickup_succeeded(code)
    return jsonify(_public_box_dict(box))


def _collect_submit_gate(box, size):
    """Per-box total cap (default 10 GB) + per-IP daily delivery caps,
    mirroring the inbox limits. Plaintext submissions are server-readable,
    so anonymous volume must be bounded like every other upload path."""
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


@collect_bp.route("/api/collect/<drop_code>/submit", methods=["POST"])
def collect_submit(drop_code):
    if get_setting("collect_enabled") != "1":
        return jsonify({"error": "collect_disabled"}), 403
    code = drop_code.strip().upper()
    if pickup_blocked(code):
        return jsonify({"error": "too_many_attempts"}), 429
    with db() as conn:
        box = conn.execute("SELECT * FROM collect_boxes WHERE drop_code = ?", (code,)).fetchone()
    if not box:
        pickup_failed(code)
        return jsonify({"error": "not_found"}), 404
    pickup_succeeded(code)
    if box["expires"] <= int(time.time()):
        delete_collect_box(box["id"])
        return jsonify({"error": "expired"}), 410
    if box["is_closed"]:
        return jsonify({"error": "box_closed"}), 403
    if box["submitted_count"] >= box["max_files"]:
        return jsonify({"error": "box_full"}), 403
    # Turnstile/ticket on submit (plaintext anonymous write path).
    _payload = request.get_json(silent=True) or {}
    err = turnstile_error(
        request.form.get("cf_turnstile_response", "") or _payload.get("cf_turnstile_response", ""),
        request.form.get("upload_ticket", "") or _payload.get("upload_ticket", ""),
    )
    if err:
        return err

    sender_note = str(
        request.form.get("sender_note")
        or (request.get_json(silent=True) or {}).get("sender_note")
        or ""
    ).strip()[:MAX_SENDER_NOTE_LEN]

    up_file = request.files.get("file")
    now = int(time.time())

    if up_file is not None:
        filename = sanitize_filename(up_file.filename or "file")
        mime = (up_file.mimetype or "application/octet-stream")[:128]
        allowed_exts = json.loads(box["allowed_exts"] or '["*"]')
        if not _ext_allowed(filename, mime, allowed_exts):
            return jsonify({"error": "ext_not_allowed", "allowed_exts": allowed_exts}), 403

        site_cap = effective_single_bytes()
        box_cap = int(box["max_file_size"] or 0)
        max_bytes = min(site_cap, box_cap) if box_cap > 0 else site_cap

        tmp_path = os.path.join(paths.tmp_dir, "col-" + secrets.token_hex(8) + ".part")
        size = 0
        try:
            with open(tmp_path, "wb") as out:
                while True:
                    chunk = up_file.stream.read(256 * 1024)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > max_bytes:
                        return jsonify({"error": "too_large"}), 413
                    out.write(chunk)
            if size == 0:
                return jsonify({"error": "empty"}), 400
            err = _collect_submit_gate(box, size)
            if err:
                return err

            backend = get_setting("default_backend")
            if backend not in BACKENDS:
                backend = "local"
            storage_key = storage_save(backend, f"COL{code}", tmp_path, no_store=True)

            box_cap = setting_int("collect_max_total_mb_per_box", 10240) * 1024 * 1024
            with db() as conn:
                cur = conn.execute(
                    "UPDATE collect_boxes SET submitted_count = submitted_count + 1, "
                    "total_size = total_size + ? "
                    "WHERE id = ? AND is_closed = 0 AND submitted_count < max_files "
                    "AND (? <= 0 OR total_size + ? <= ?)",
                    (size, box["id"], box_cap, size, box_cap),
                )
                if cur.rowcount == 0:
                    storage_delete(backend, storage_key)
                    return jsonify({"error": "box_full"}), 403
                sub_cur = conn.execute(
                    "INSERT INTO collect_submissions "
                    "(box_id, kind, filename, mime, size, backend, storage_key, sender_note, created, ip_hash) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (box["id"], "file", filename, mime, size, backend, storage_key,
                     sender_note, now, client_ip_hash()),
                )
                sub_id = sub_cur.lastrowid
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
    allowed_exts = json.loads(box["allowed_exts"] or '["*"]')
    if not _ext_allowed("note.txt", "text/plain", allowed_exts):
        return jsonify({"error": "ext_not_allowed", "allowed_exts": allowed_exts}), 403
    payload = request.get_json(silent=True) or {}
    text = request.form.get("text") if "text" in request.form else payload.get("text")
    text = str(text or "")
    if not text:
        return jsonify({"error": "empty"}), 400
    max_chars = setting_int("max_text_chars", 200000)
    if len(text) > max_chars:
        return jsonify({"error": "too_large"}), 413
    size = len(text.encode("utf-8"))
    box_cap = int(box["max_file_size"] or 0)
    if box_cap > 0 and size > box_cap:
        return jsonify({"error": "too_large"}), 413
    err = _collect_submit_gate(box, size)
    if err:
        return err
    total_cap = setting_int("collect_max_total_mb_per_box", 10240) * 1024 * 1024
    with db() as conn:
        cur = conn.execute(
            "UPDATE collect_boxes SET submitted_count = submitted_count + 1, "
            "total_size = total_size + ? "
            "WHERE id = ? AND is_closed = 0 AND submitted_count < max_files "
            "AND (? <= 0 OR total_size + ? <= ?)",
            (size, box["id"], total_cap, size, total_cap),
        )
        if cur.rowcount == 0:
            return jsonify({"error": "box_full"}), 403
        sub_cur = conn.execute(
            "INSERT INTO collect_submissions "
            "(box_id, kind, filename, mime, size, backend, text_content, sender_note, created, ip_hash) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (box["id"], "text", "note.txt", "text/plain; charset=utf-8", size, "local",
             text, sender_note, now, client_ip_hash()),
        )
        sub_id = sub_cur.lastrowid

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
    data = request.get_json(silent=True) or {}
    if "is_closed" in data:
        new_closed = 1 if data["is_closed"] else 0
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
        mimetype=sub["mime"] or "application/octet-stream",
        headers={
            "Content-Disposition": build_content_disposition(sub["filename"] or "file"),
            "Content-Length": str(sub["size"]),
            "Cache-Control": "no-store",
            "X-Accel-Buffering": "no",
        },
    )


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

    def _entry_iter():
        for s in subs:
            if s["kind"] == "text":
                name = s["filename"] or f"note-{s['id']}.txt"
                yield name, [(s["text_content"] or "").encode("utf-8")]
            else:
                try:
                    yield s["filename"] or f"file-{s['id']}", storage_stream(
                        s["backend"], s["storage_key"]
                    )
                except (FileNotFoundError, StorageError):
                    continue

    zip_name = sanitize_filename(f"{box['title']}-{box['drop_code']}.zip")
    return Response(
        stream_with_context(stream_zip_entries(_entry_iter())),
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
    with db() as conn:
        sub = conn.execute(
            "SELECT * FROM collect_submissions WHERE id = ? AND box_id = ?",
            (sub_id, box["id"]),
        ).fetchone()
        if not sub:
            return jsonify({"error": "not_found"}), 404
        if sub["storage_key"] and not storage_delete(sub["backend"], sub["storage_key"]):
            return jsonify({"error": "storage_error"}), 502
        conn.execute("DELETE FROM collect_submissions WHERE id = ?", (sub_id,))
        conn.execute(
            "UPDATE collect_boxes SET submitted_count = MAX(0, submitted_count - 1), "
            "total_size = MAX(0, total_size - ?) WHERE id = ?",
            (sub["size"], box["id"]),
        )
    return jsonify({"ok": True})


@collect_bp.route("/api/collect/manage/<drop_code>", methods=["DELETE"])
def collect_manage_destroy(drop_code):
    box, err = _require_owner_box(drop_code)
    if err:
        return err
    delete_collect_box(box["id"])
    return jsonify({"ok": True})
