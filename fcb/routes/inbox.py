# -*- coding: utf-8 -*-
"""Inbox (收件箱): owner creates a drop box; anyone with the link can submit
a file encrypted to the owner's public key (ECDH P-256 in the browser).
The private key and manage token live only in the manage link's fragment;
the server stores the public key, a hash of the token, and ciphertext.
Schema and crypto bundle format are identical to v1 so live boxes, files
and manage links survive the v2 upgrade."""
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time

from flask import Blueprint, jsonify, request

from fcb.cleanup import delete_inbox
from fcb.config import BACKENDS, CODE_ALPHABET, paths, strict_int
from fcb.db import code_in_use, db, get_setting, setting_int
from fcb.routes.public import (
    V3_PART_SIZE,
    abort_multipart,
    complete_multipart,
    direct_meta_path,
    load_direct_session,
    part_len,
    parse_range,
    remove_meta,
)
from fcb.security import (
    client_ip_hash,
    disk_guard_error,
    inflight_sessions,
    issue_upload_ticket,
    pickup_blocked,
    pickup_failed,
    pickup_succeeded,
    storage_error_response,
    turnstile_error,
)
from fcb.config import local_day_start
from fcb.storage import (
    StorageError,
    rotate_key_async,
    s3_cfg,
    s3_head,
    s3_presign_url,
    s3_small,
    storage_delete,
    storage_save,
    storage_stream,
)

_log = logging.getLogger("filecodebox")
inbox_bp = Blueprint("inbox", __name__)

INBOX_EXPIRY_OPTIONS = {86400, 604800, 2592000}  # 1d / 7d / 30d
INBOX_MAX_FILE_OPTIONS = {100 * 1024 * 1024, 500 * 1024 * 1024, 1024 * 1024 * 1024}


def _inbox_row(code):
    with db() as conn:
        return conn.execute("SELECT * FROM inboxes WHERE code = ?", (code.upper(),)).fetchone()


def _inbox_public(row):
    now = int(time.time())
    return {
        "code": row["code"], "name": row["name"], "note": row["note"],
        "pubkey": row["pubkey"], "max_file_bytes": row["max_file_bytes"],
        "created": row["created"], "expires": row["expires"],
        "closed": bool(row["closed"]), "expired": row["expires"] <= now,
    }


def _inbox_manage_ok(row):
    token = request.headers.get("X-Inbox-Token", "")
    if not token:
        return False
    digest = hashlib.sha256(token.encode()).hexdigest()
    return hmac.compare_digest(digest, row["token_hash"])


def _inbox_submit_gate(row, size, spool=True, exclude_inflight=0):
    """Shared checks before accepting a submission. Caps: per-file (box
    setting), files per box, submissions/IP/day, total bytes per box
    (default 10 GB) and delivery bytes/IP/day (default 5 GB).
    In-flight inbox sessions count toward both byte caps."""
    now = int(time.time())
    if row["expires"] <= now:
        return jsonify({"error": "inbox_expired"}), 410
    if row["closed"]:
        return jsonify({"error": "inbox_closed"}), 403
    if get_setting("uploads_enabled") != "1":
        return jsonify({"error": "uploads_disabled"}), 403
    if size is None or size <= 0 or size > row["max_file_bytes"] + 16 * 1024 * 1024:
        return jsonify({"error": "too_large"}), 413
    ip_hash = client_ip_hash()
    all_inflight = inflight_sessions()
    inflight = [x for x in all_inflight if x["type"] == "inbox"]
    if exclude_inflight and inflight:
        for i, sess in enumerate(inflight):
            if sess["ip_hash"] == ip_hash and sess["inbox"] == row["code"]:
                inflight = inflight[:i] + inflight[i + 1:]
                break
    max_sessions = setting_int("max_inflight_sessions", 200)
    if max_sessions > 0 and len(all_inflight) >= max_sessions and not exclude_inflight:
        return jsonify({"error": "too_many_inflight"}), 429
    max_per_ip = setting_int("max_inflight_per_ip", 20)
    if max_per_ip > 0 and not exclude_inflight:
        if len([x for x in all_inflight if x["ip_hash"] == ip_hash]) >= max_per_ip:
            return jsonify({"error": "too_many_inflight"}), 429
    with db() as conn:
        cap = setting_int("inbox_max_files_per_box", 500)
        if cap > 0:
            cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM inbox_files WHERE inbox_code = ?", (row["code"],)
            ).fetchone()["c"]
            if cnt >= cap:
                return jsonify({"error": "inbox_full"}), 429
        per_day = setting_int("inbox_submit_per_ip_day", 100)
        if per_day > 0:
            cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM inbox_files WHERE ip_hash = ? AND created >= ?",
                (ip_hash, local_day_start()),
            ).fetchone()["c"]
            if cnt >= per_day:
                return jsonify({"error": "rate_limited"}), 429
        box_cap_mb = setting_int("inbox_max_total_mb_per_box", 10240)
        if box_cap_mb > 0:
            used = conn.execute(
                "SELECT COALESCE(SUM(size),0) AS s FROM inbox_files WHERE inbox_code = ?",
                (row["code"],)).fetchone()["s"]
            declared = sum(x["size"] for x in inflight if x["inbox"] == row["code"])
            if used + declared + size > box_cap_mb * 1024 * 1024:
                return jsonify({"error": "inbox_full"}), 429
        ip_cap_mb = setting_int("inbox_max_bytes_per_ip_day_mb", 5120)
        if ip_cap_mb > 0:
            used = conn.execute(
                "SELECT COALESCE(SUM(size),0) AS s FROM inbox_files"
                " WHERE ip_hash = ? AND created >= ?",
                (ip_hash, local_day_start())).fetchone()["s"]
            declared = sum(x["size"] for x in inflight if x["ip_hash"] == ip_hash)
            if used + declared + size > ip_cap_mb * 1024 * 1024:
                return jsonify({"error": "ip_bytes_limited"}), 429
    return disk_guard_error(size, spool=spool)


def _inbox_crypto_fields(data):
    """Validate the wrapped-key bundle. All values are base64url
    ciphertext / public material; the server cannot decrypt."""
    out = {}
    for key, limit in (("wrapped_key", 512), ("eph_pub", 512), ("wrap_iv", 64),
                       ("meta_ct", 8192), ("meta_iv", 64)):
        val = str(data.get(key) or "")
        if not val or len(val) > limit or not re.fullmatch(r"[A-Za-z0-9_-]+", val):
            return None
        out[key] = val
    return out


def _inbox_insert_file(code, size, backend, storage_key, crypto, ip_hash):
    now = int(time.time())
    with db() as conn:
        cur = conn.execute(
            "INSERT INTO inbox_files (inbox_code, size, backend, storage_key, wrapped_key,"
            " eph_pub, wrap_iv, meta_ct, meta_iv, created, ip_hash)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (code, size, backend, storage_key, crypto["wrapped_key"], crypto["eph_pub"],
             crypto["wrap_iv"], crypto["meta_ct"], crypto["meta_iv"], now, ip_hash),
        )
        return cur.lastrowid


@inbox_bp.route("/api/inbox/create", methods=["POST"])
def inbox_create():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name") or "").strip()[:80]
    note = str(data.get("note") or "").strip()[:300]
    pubkey = str(data.get("pubkey") or "")
    expires_in = strict_int(data.get("expires_in", 604800))
    max_file_bytes = strict_int(data.get("max_file_bytes", 100 * 1024 * 1024))
    if expires_in is None or max_file_bytes is None:
        return jsonify({"error": "bad_params"}), 400
    if not name or expires_in not in INBOX_EXPIRY_OPTIONS \
            or max_file_bytes not in INBOX_MAX_FILE_OPTIONS \
            or not (20 <= len(pubkey) <= 512) \
            or not re.fullmatch(r"[A-Za-z0-9_-]+", pubkey):
        return jsonify({"error": "bad_params"}), 400
    if get_setting("uploads_enabled") != "1":
        return jsonify({"error": "uploads_disabled"}), 403
    err = turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
    if err:
        return err
    ip_hash = client_ip_hash()
    with db() as conn:
        cap = setting_int("inbox_max_total", 500)
        if cap > 0:
            total = conn.execute("SELECT COUNT(*) AS c FROM inboxes").fetchone()["c"]
            if total >= cap:
                return jsonify({"error": "storage_full"}), 429
        per_day = setting_int("inbox_create_per_ip_day", 20)
        if per_day > 0:
            cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM inboxes WHERE ip_hash = ? AND created >= ?",
                (ip_hash, local_day_start()),
            ).fetchone()["c"]
            if cnt >= per_day:
                return jsonify({"error": "rate_limited"}), 429
        while True:
            code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(6))
            if not code_in_use(conn, code):
                break
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        conn.execute(
            "INSERT INTO inboxes (code, name, note, pubkey, token_hash, max_file_bytes,"
            " created, expires, closed, ip_hash) VALUES (?,?,?,?,?,?,?,?,0,?)",
            (code, name, note, pubkey, hashlib.sha256(token.encode()).hexdigest(),
             max_file_bytes, now, now + expires_in, ip_hash),
        )
    return jsonify({"code": code, "token": token, "expires_at": now + expires_in,
                    "upload_ticket": issue_upload_ticket()})


@inbox_bp.route("/api/inbox/<code>")
def inbox_info(code):
    code = code.upper()
    if pickup_blocked(code):
        return jsonify({"error": "too_many_attempts"}), 429
    row = _inbox_row(code)
    if row is None:
        pickup_failed(code)
        return jsonify({"error": "not_found"}), 404
    pickup_succeeded(code)
    return jsonify(_inbox_public(row))


@inbox_bp.route("/api/inbox/<code>/submit/init", methods=["POST"])
def inbox_submit_init(code):
    code = code.upper()
    if pickup_blocked(code):
        return jsonify({"error": "too_many_attempts"}), 429
    row = _inbox_row(code)
    if row is None:
        pickup_failed(code)
        return jsonify({"error": "not_found"}), 404
    data = request.get_json(silent=True) or {}
    size = strict_int(data.get("size", 0))
    if size is None:
        return jsonify({"error": "bad_params"}), 400
    crypto = _inbox_crypto_fields(data)
    if crypto is None:
        return jsonify({"error": "bad_params"}), 400
    err = turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
    if err:
        return err
    err = _inbox_submit_gate(row, size, spool=False)
    if err:
        return err
    if get_setting("default_backend") != "s3":
        return jsonify({"direct": False, "upload_ticket": issue_upload_ticket()})
    cfg = s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return jsonify({"direct": False, "upload_ticket": issue_upload_ticket()})
    session_id = secrets.token_hex(8)
    key = "%s/inbox-%s-%s.bin" % (cfg["prefix"], row["code"], secrets.token_hex(16))
    try:
        if size <= V3_PART_SIZE + 12:
            url = s3_presign_url(cfg, "PUT", key, expires=900, content_length=size,
                                 object_cache_control="no-store")
            meta = {"type": "inbox", "inbox": row["code"], "size": size, "key": key,
                    "multipart": False, "s3_upload_id": "", "num_parts": 1,
                    "crypto": crypto, "ip_hash": client_ip_hash(),
                    "created": int(time.time())}
            out = {"direct": True, "session_id": session_id, "multipart": False,
                   "url": url, "cache_control": "no-store"}
        else:
            part_size = V3_PART_SIZE
            num_parts = (size + part_size - 1) // part_size
            _h, body = s3_small(cfg, "POST", key, query={"uploads": ""},
                                extra={"Cache-Control": "no-store"})
            m = re.search(rb"<UploadId>([^<]+)</UploadId>", body)
            if not m:
                raise StorageError("multipart init failed")
            uid = m.group(1).decode()
            urls = [s3_presign_url(cfg, "PUT", key, expires=1800,
                    query={"partNumber": str(n), "uploadId": uid},
                    content_length=part_len(size, part_size, n))
                    for n in range(1, num_parts + 1)]
            meta = {"type": "inbox", "inbox": row["code"], "size": size, "key": key,
                    "multipart": True, "s3_upload_id": uid, "num_parts": num_parts,
                    "crypto": crypto, "ip_hash": client_ip_hash(),
                    "created": int(time.time())}
            out = {"direct": True, "session_id": session_id, "multipart": True,
                   "part_size": part_size, "urls": urls}
    except StorageError:
        return jsonify({"direct": False, "upload_ticket": issue_upload_ticket()})
    with open(direct_meta_path(session_id), "w", encoding="utf-8") as fh:
        json.dump(meta, fh)
    out["upload_ticket"] = issue_upload_ticket()
    return jsonify(out)


@inbox_bp.route("/api/inbox/<code>/submit/complete", methods=["POST"])
def inbox_submit_complete(code):
    data = request.get_json(silent=True) or {}
    mpath, meta = load_direct_session(data.get("session_id", ""), "inbox")
    if meta is None:
        return jsonify({"error": "no_session"}), 404
    if meta == "bad_type":
        return jsonify({"error": "bad_session"}), 400
    if meta.get("inbox") != code.upper():
        return jsonify({"error": "bad_session"}), 400
    row = _inbox_row(code)
    if row is None:
        return jsonify({"error": "not_found"}), 404
    err = _inbox_submit_gate(row, meta["size"], spool=False, exclude_inflight=1)
    if err:
        cfg = s3_cfg()
        if meta.get("multipart"):
            abort_multipart(cfg, meta["key"], meta.get("s3_upload_id"))
        storage_delete("s3", meta["key"])
        remove_meta(mpath)
        return err
    cfg = s3_cfg()
    completed = False
    try:
        if meta["multipart"]:
            err = complete_multipart(cfg, meta["key"], meta["s3_upload_id"],
                                     data.get("etags"), meta["num_parts"])
            if err:
                return err  # session kept for etag retry
        completed = True
        actual, _etag = s3_head(cfg, meta["key"])
        if actual != meta["size"]:
            raise StorageError("size_mismatch")
        old_key = meta["key"]
        fid = _inbox_insert_file(row["code"], meta["size"], "s3", old_key,
                                 meta["crypto"], meta["ip_hash"])

        def _repoint(new_key, _old=old_key, _fid=fid):
            with db() as conn:
                conn.execute(
                    "UPDATE inbox_files SET storage_key = ? WHERE id = ? AND storage_key = ?",
                    (new_key, _fid, _old),
                )

        final_key = rotate_key_async(cfg, old_key, actual, no_store=True, on_rotated=_repoint, multipart=bool(meta.get("multipart")))
        if final_key != old_key:
            _repoint(final_key)
        remove_meta(mpath)
        return jsonify({"ok": True, "id": fid})
    except (StorageError, FileNotFoundError) as e:
        if completed:
            storage_delete("s3", meta["key"])
        else:
            abort_multipart(cfg, meta["key"], meta.get("s3_upload_id"))
        remove_meta(mpath)
        return storage_error_response(e)


@inbox_bp.route("/api/inbox/<code>/submit/abort", methods=["POST"])
def inbox_submit_abort(code):
    data = request.get_json(silent=True) or {}
    mpath, meta = load_direct_session(data.get("session_id", ""), "inbox")
    if isinstance(meta, dict) and meta.get("inbox") == code.upper():
        cfg = s3_cfg()
        if meta.get("multipart"):
            abort_multipart(cfg, meta["key"], meta.get("s3_upload_id"))
        storage_delete("s3", meta["key"])
        remove_meta(mpath)
    return jsonify({"ok": True})


@inbox_bp.route("/api/inbox/<code>/submit", methods=["POST"])
def inbox_submit_spool(code):
    """Fallback when direct-to-S3 is unavailable: ciphertext spools through
    the server into the configured backend."""
    if pickup_blocked(code.upper()):
        return jsonify({"error": "too_many_attempts"}), 429
    row = _inbox_row(code)
    if row is None:
        pickup_failed(code.upper())
        return jsonify({"error": "not_found"}), 404
    crypto = _inbox_crypto_fields(request.form)
    if crypto is None:
        return jsonify({"error": "bad_params"}), 400
    err = turnstile_error(request.form.get("cf_turnstile_response", ""),
                          request.form.get("upload_ticket", ""))
    if err:
        return err
    f = request.files.get("file")
    if f is None:
        return jsonify({"error": "bad_params"}), 400
    declared = request.content_length or 0
    if declared:
        err = _inbox_submit_gate(row, min(declared, row["max_file_bytes"] + 16 * 1024 * 1024))
        if err:
            return err
    tmp_path = os.path.join(paths.tmp_dir, "inbox-" + secrets.token_hex(8) + ".bin")
    size = 0
    try:
        with open(tmp_path, "wb") as out:
            while True:
                chunk = f.stream.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > row["max_file_bytes"] + 16 * 1024 * 1024:
                    return jsonify({"error": "too_large"}), 413
                out.write(chunk)
        err = _inbox_submit_gate(row, size)
        if err:
            return err
        backend = get_setting("default_backend")
        if backend not in BACKENDS:
            backend = "local"
        storage_key = storage_save(
            backend, "inbox-%s-%s" % (row["code"], secrets.token_hex(16)),
            tmp_path, no_store=True,
        )
        fid = _inbox_insert_file(row["code"], size, backend, storage_key, crypto,
                                 client_ip_hash())
        return jsonify({"ok": True, "id": fid, "upload_ticket": issue_upload_ticket()})
    except StorageError as e:
        return storage_error_response(e)
    finally:
        try:
            os.remove(tmp_path)
        except OSError:
            pass


@inbox_bp.route("/api/inbox/<code>/manage")
def inbox_manage_list(code):
    row = _inbox_row(code)
    if row is None:
        return jsonify({"error": "not_found"}), 404
    if not _inbox_manage_ok(row):
        return jsonify({"error": "forbidden"}), 403
    with db() as conn:
        files = conn.execute(
            "SELECT id, size, backend, wrapped_key, eph_pub, wrap_iv, meta_ct, meta_iv, created"
            " FROM inbox_files WHERE inbox_code = ? ORDER BY created, id", (row["code"],)
        ).fetchall()
    out = _inbox_public(row)
    out["files"] = [dict(r) for r in files]
    return jsonify(out)


@inbox_bp.route("/api/inbox/<code>/close", methods=["POST"])
def inbox_close(code):
    row = _inbox_row(code)
    if row is None:
        return jsonify({"error": "not_found"}), 404
    if not _inbox_manage_ok(row):
        return jsonify({"error": "forbidden"}), 403
    with db() as conn:
        conn.execute("UPDATE inboxes SET closed = 1 WHERE code = ?", (row["code"],))
    return jsonify({"ok": True})


def _inbox_file_row(code, fid):
    row = _inbox_row(code)
    if row is None or not _inbox_manage_ok(row):
        return None, None
    with db() as conn:
        frow = conn.execute(
            "SELECT * FROM inbox_files WHERE id = ? AND inbox_code = ?", (fid, row["code"])
        ).fetchone()
    return row, frow


@inbox_bp.route("/api/inbox/<code>/files/<int:fid>/url")
def inbox_file_url(code, fid):
    row, frow = _inbox_file_row(code, fid)
    if row is None:
        return jsonify({"error": "forbidden"}), 403
    if frow is None:
        return jsonify({"error": "not_found"}), 404
    if frow["backend"] != "s3":
        return jsonify({"direct": False})
    cfg = s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return jsonify({"direct": False})
    # Submissions are private: always a signed short-lived URL, never the
    # unsigned public domain.
    url = s3_presign_url(cfg, "GET", frow["storage_key"], expires=1800,
                         cache_control="no-store")
    return jsonify({"direct": True, "url": url, "fallback_url": None, "size": frow["size"]})


@inbox_bp.route("/api/inbox/<code>/files/<int:fid>")
def inbox_file_stream(code, fid):
    row, frow = _inbox_file_row(code, fid)
    if row is None:
        return jsonify({"error": "forbidden"}), 403
    if frow is None:
        return jsonify({"error": "not_found"}), 404
    total = frow["size"]
    status, start, end = 200, 0, total - 1
    range_header = request.headers.get("Range")
    if range_header:
        parsed = parse_range(range_header, total)
        if parsed == "invalid":
            from flask import current_app
            return current_app.response_class(
                b"", status=416, headers={"Content-Range": "bytes */%d" % total})
        if parsed:
            start, end, status = parsed
    try:
        stream = storage_stream(frow["backend"], frow["storage_key"], start, end)
    except FileNotFoundError:
        return jsonify({"error": "not_found"}), 404
    except StorageError as e:
        return storage_error_response(e)
    from flask import current_app
    headers = {"Accept-Ranges": "bytes", "X-Accel-Buffering": "no",
               "Cache-Control": "no-store", "Content-Length": str(end - start + 1),
               "Content-Disposition": "attachment; filename=cipher.bin"}
    if status == 206:
        headers["Content-Range"] = "bytes %d-%d/%d" % (start, end, total)
    return current_app.response_class(stream, status=status,
                                      mimetype="application/octet-stream", headers=headers)
