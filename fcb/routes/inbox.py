# -*- coding: utf-8 -*-
"""Inbox (收件箱): owner creates a drop box; anyone with the link can submit
a file encrypted to the owner's public key (ECDH P-256 in the browser).
The private key and manage token live only in the manage link's fragment;
the server stores the public key, a hash of the token, and ciphertext.
Schema and crypto bundle format are identical to v1 so live boxes, files
and manage links survive the v2 upgrade.

Bug-audit 2026-12-28 notes:
- L25: site ceilings apply on top of the box limit. A submission is one
  (ciphertext) file, so the plain-size cap is
  ``min(box max_file_bytes, max_single_mb, max_file_size_mb)`` plus a
  small crypto-expansion allowance (1% + 64 KiB, capped at 16 MiB --
  chunk tags/IVs are tiny; the old flat +16 MiB let a 1 MiB site limit
  accept ~17 MiB). Deliberate behaviour change, see _inbox_ceiling.
- H6/M8: file row + quota checks commit in one BEGIN IMMEDIATE
  transaction re-checking the parent inbox exists/open/unexpired
  (INSERT ... WHERE EXISTS). Init/spool gates are advisory fast-fails;
  the insert transaction is authoritative, so concurrent submits cannot
  exceed per-IP/per-box quotas and a deleted inbox cannot accept-then-
  vanish a submission (the blob is removed on rejection).
- M4: direct-to-S3 complete/abort atomically claim the session meta by
  rename; the loser never deletes the winner's object. A retryable etag
  validation error renames the meta back so the client can retry.
- M13: expired inboxes answer 410 on manage/list/url/stream.
- Pre-parse: toggles, pickup lock, box state, Content-Length and header
  Turnstile/ticket are checked before multipart parsing spools the body.
"""
import hashlib
import hmac
import inspect
import json
import logging
import os
import re
import secrets
import time

from flask import Blueprint, jsonify, request

from fcb.cleanup import delete_inbox  # noqa: F401  (re-exported for admin/tests)
from fcb.config import BACKENDS, CODE_ALPHABET, local_day_start, paths, strict_int
from fcb.db import (
    code_in_use,
    db,
    effective_max_bytes,
    effective_single_bytes,
    get_setting,
    pickup_code_length,
    setting_int,
)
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
from fcb.storage import (
    StorageError,
    prefixed_key,
    rotate_key_async,
    s3_cfg,
    s3_head,
    s3_presign_url,
    s3_small,
    storage_delete,
    storage_save,
    storage_stream,
)

try:  # core contract; fallback keeps merge order free
    from fcb.security import json_dict
except ImportError:  # pragma: no cover
    def json_dict():
        data = request.get_json(silent=True)
        if data is None:
            return {}
        return data if isinstance(data, dict) else None


# M1: namespaced pickup-failure buckets.
_PICKUP_NS = "namespace" in inspect.signature(pickup_blocked).parameters


def _pickup_blocked(code):
    return pickup_blocked(code, namespace="inbox") if _PICKUP_NS else pickup_blocked(code)


def _pickup_failed(code):
    if _PICKUP_NS:
        pickup_failed(code, namespace="inbox")
    else:
        pickup_failed(code)


def _pickup_succeeded(code):
    if _PICKUP_NS:
        pickup_succeeded(code, namespace="inbox")
    else:
        pickup_succeeded(code)


_log = logging.getLogger("filecodebox")
inbox_bp = Blueprint("inbox", __name__)

INBOX_EXPIRY_OPTIONS = {86400, 604800, 2592000}  # 1d / 7d / 30d
INBOX_MAX_FILE_OPTIONS = {100 * 1024 * 1024, 500 * 1024 * 1024, 1024 * 1024 * 1024}
_MULTIPART_OVERHEAD = 1024 * 1024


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


def _inbox_ceiling(row):
    """L25 effective ciphertext ceiling for one submission (see docstring)."""
    plain = min(int(row["max_file_bytes"]), effective_single_bytes(), effective_max_bytes())
    overhead = min(16 * 1024 * 1024, max(64 * 1024, plain // 100))
    return plain + overhead


def _inbox_submit_gate(row, size, spool=True, exclude_inflight=0, session_admitted=False):
    """Advisory shared checks before accepting a submission. Caps: per-file
    (box + site ceilings), files per box, submissions/IP/day, total bytes
    per box and delivery bytes/IP/day. In-flight inbox sessions count
    toward both byte caps. Authoritative re-check: _inbox_insert_atomic."""
    now = int(time.time())
    if row["expires"] <= now:
        return jsonify({"error": "inbox_expired"}), 410
    if row["closed"]:
        return jsonify({"error": "inbox_closed"}), 403
    if get_setting("uploads_enabled") != "1":
        return jsonify({"error": "uploads_disabled"}), 403
    if size is None or size <= 0 or size > _inbox_ceiling(row):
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
    if max_sessions > 0 and len(all_inflight) >= max_sessions \
            and not exclude_inflight and not session_admitted:
        return jsonify({"error": "too_many_inflight"}), 429
    max_per_ip = setting_int("max_inflight_per_ip", 20)
    if max_per_ip > 0 and not exclude_inflight and not session_admitted:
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
        val = data.get(key)
        if not isinstance(val, str) or not val or len(val) > limit \
                or not re.fullmatch(r"[A-Za-z0-9_-]+", val):
            return None
        out[key] = val
    return out


def _inbox_insert_atomic(code, size, backend, storage_key, crypto, ip_hash):
    """H6/M8 authoritative insert. Returns (file_id, None) or
    (None, error_response); caller deletes the blob on error."""
    now = int(time.time())
    cap_files = setting_int("inbox_max_files_per_box", 500)
    per_day = setting_int("inbox_submit_per_ip_day", 100)
    box_cap = setting_int("inbox_max_total_mb_per_box", 10240) * 1024 * 1024
    ip_cap = setting_int("inbox_max_bytes_per_ip_day_mb", 5120) * 1024 * 1024
    day_start = local_day_start()
    outcome = None
    fid = None
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM inboxes WHERE code = ?", (code,)).fetchone()
        if row is None:
            outcome = (jsonify({"error": "not_found"}), 404)
        elif row["expires"] <= now:
            outcome = (jsonify({"error": "inbox_expired"}), 410)
        elif row["closed"]:
            outcome = (jsonify({"error": "inbox_closed"}), 403)
        elif size > _inbox_ceiling(row):
            outcome = (jsonify({"error": "too_large"}), 413)
        else:
            if cap_files > 0:
                cnt = conn.execute(
                    "SELECT COUNT(*) AS c FROM inbox_files WHERE inbox_code = ?", (code,)
                ).fetchone()["c"]
                if cnt >= cap_files:
                    outcome = (jsonify({"error": "inbox_full"}), 429)
            if outcome is None and (per_day > 0 or ip_cap > 0):
                agg = conn.execute(
                    "SELECT COUNT(*) AS c, COALESCE(SUM(size),0) AS s FROM inbox_files "
                    "WHERE ip_hash = ? AND created >= ?",
                    (ip_hash, day_start),
                ).fetchone()
                if per_day > 0 and agg["c"] >= per_day:
                    outcome = (jsonify({"error": "rate_limited"}), 429)
                elif ip_cap > 0 and agg["s"] + size > ip_cap:
                    outcome = (jsonify({"error": "ip_bytes_limited"}), 429)
            if outcome is None and box_cap > 0:
                used = conn.execute(
                    "SELECT COALESCE(SUM(size),0) AS s FROM inbox_files WHERE inbox_code = ?",
                    (code,),
                ).fetchone()["s"]
                if used + size > box_cap:
                    outcome = (jsonify({"error": "inbox_full"}), 429)
            if outcome is None:
                cur = conn.execute(
                    "INSERT INTO inbox_files (inbox_code, size, backend, storage_key, "
                    "wrapped_key, eph_pub, wrap_iv, meta_ct, meta_iv, created, ip_hash) "
                    "SELECT ?,?,?,?,?,?,?,?,?,?,? "
                    "WHERE EXISTS (SELECT 1 FROM inboxes WHERE code = ? "
                    "AND closed = 0 AND expires > ?)",
                    (code, size, backend, storage_key, crypto["wrapped_key"],
                     crypto["eph_pub"], crypto["wrap_iv"], crypto["meta_ct"],
                     crypto["meta_iv"], now, ip_hash, code, now),
                )
                if cur.rowcount == 0:
                    outcome = (jsonify({"error": "not_found"}), 404)
                else:
                    fid = cur.lastrowid
        if outcome is not None:
            conn.rollback()
    return fid, outcome


def _turnstile_enabled():
    return bool(get_setting("turnstile_site_key") and get_setting("turnstile_secret_key"))


def _header_turnstile_check():
    """(error, checked): verify header ticket/response before body parse."""
    if not _turnstile_enabled():
        return None, True
    ticket = request.headers.get("X-Upload-Ticket", "")
    response = request.headers.get("X-Turnstile-Response", "")
    if ticket or response:
        return turnstile_error(response, ticket), True
    # H3: Turnstile enabled => credentials must arrive via headers so they
    # are verified before the multipart body is spooled; no body fallback.
    return (jsonify({"error": "captcha_required"}), 403), True


@inbox_bp.route("/api/inbox/create", methods=["POST"])
def inbox_create():
    if get_setting("uploads_enabled") != "1":
        return jsonify({"error": "uploads_disabled"}), 403
    data = json_dict()
    if data is None:
        return jsonify({"error": "bad_json"}), 400
    for field in ("name", "note", "pubkey", "cf_turnstile_response", "upload_ticket"):
        if field in data and not isinstance(data[field], str):
            return jsonify({"error": "bad_params"}), 400
    name = (data.get("name") or "").strip()[:80]
    note = (data.get("note") or "").strip()[:300]
    pubkey = data.get("pubkey") or ""
    expires_in = strict_int(data.get("expires_in", 604800))
    max_file_bytes = strict_int(data.get("max_file_bytes", 100 * 1024 * 1024))
    if expires_in is None or max_file_bytes is None:
        return jsonify({"error": "bad_params"}), 400
    if not name or expires_in not in INBOX_EXPIRY_OPTIONS \
            or max_file_bytes not in INBOX_MAX_FILE_OPTIONS \
            or not (20 <= len(pubkey) <= 512) \
            or not re.fullmatch(r"[A-Za-z0-9_-]+", pubkey):
        return jsonify({"error": "bad_params"}), 400
    err = turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
    if err:
        return err
    ip_hash = client_ip_hash()
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    code = None
    # M8: caps + insert in one BEGIN IMMEDIATE transaction.
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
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
        for _ in range(200):
            cand = "".join(secrets.choice(CODE_ALPHABET) for _ in range(pickup_code_length()))
            if not code_in_use(conn, cand):
                code = cand
                break
        if code is None:
            return jsonify({"error": "storage_full"}), 429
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
    if _pickup_blocked(code):
        return jsonify({"error": "too_many_attempts"}), 429
    row = _inbox_row(code)
    if row is None:
        _pickup_failed(code)
        return jsonify({"error": "not_found"}), 404
    _pickup_succeeded(code)
    # Public info intentionally still answers for expired boxes with
    # expired=true so the submit page can explain itself; manage/list/
    # url/stream are 410 (M13) and submit gates reject with 410.
    return jsonify(_inbox_public(row))


@inbox_bp.route("/api/inbox/<code>/submit/init", methods=["POST"])
def inbox_submit_init(code):
    code = code.upper()
    if _pickup_blocked(code):
        return jsonify({"error": "too_many_attempts"}), 429
    row = _inbox_row(code)
    if row is None:
        _pickup_failed(code)
        return jsonify({"error": "not_found"}), 404
    data = json_dict()
    if data is None:
        return jsonify({"error": "bad_json"}), 400
    for field in ("cf_turnstile_response", "upload_ticket"):
        if field in data and not isinstance(data[field], str):
            return jsonify({"error": "bad_params"}), 400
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
    _pickup_succeeded(code)
    if get_setting("default_backend") != "s3":
        return jsonify({"direct": False, "upload_ticket": issue_upload_ticket()})
    cfg = s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return jsonify({"direct": False, "upload_ticket": issue_upload_ticket()})
    session_id = secrets.token_hex(8)
    # prefixed_key: empty s3_prefix must not yield "/inbox-..." (double
    # slash in the presigned URL breaks SigV4 on some S3-compatible stores).
    key = prefixed_key(cfg["prefix"],
                       "inbox-%s-%s.bin" % (row["code"], secrets.token_hex(16)))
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


def _claim_direct_session(session_id, code):
    """M4 atomic session claim by rename.

    Returns (claimed_path, meta, error_response). Exactly one of
    complete/abort wins the rename; the loser gets an error (complete)
    or a no-op (abort) and must not touch the shared object. The claimed
    filename no longer matches dup-*.json, so inflight accounting stops
    counting the session being completed."""
    if not isinstance(session_id, str):
        return None, None, (jsonify({"error": "bad_session"}), 400)
    mpath, meta = load_direct_session(session_id, "inbox")
    if meta is None:
        return None, None, (jsonify({"error": "no_session"}), 404)
    if meta == "bad_type" or meta.get("inbox") != code.upper():
        return None, None, (jsonify({"error": "bad_session"}), 400)
    claimed = mpath + ".claimed-" + secrets.token_hex(6)
    try:
        os.rename(mpath, claimed)
    except OSError:
        return None, None, (jsonify({"error": "session_claimed"}), 409)
    return claimed, meta, None


def _unclaim_direct_session(claimed_path, session_id):
    """Rename a claimed meta back for etag retry (best effort)."""
    target = direct_meta_path(session_id)
    if not target:
        remove_meta(claimed_path)
        return
    try:
        os.rename(claimed_path, target)
    except OSError:
        remove_meta(claimed_path)


@inbox_bp.route("/api/inbox/<code>/submit/complete", methods=["POST"])
def inbox_submit_complete(code):
    data = json_dict()
    if data is None:
        return jsonify({"error": "bad_json"}), 400
    mpath, meta, err = _claim_direct_session(data.get("session_id", ""), code)
    if err:
        return err
    row = _inbox_row(code)
    if row is None:
        cfg = s3_cfg()
        if meta.get("multipart"):
            abort_multipart(cfg, meta["key"], meta.get("s3_upload_id"))
        storage_delete("s3", meta["key"])
        remove_meta(mpath)
        return jsonify({"error": "not_found"}), 404
    err = _inbox_submit_gate(row, meta["size"], spool=False, session_admitted=True)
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
                _unclaim_direct_session(mpath, data.get("session_id", ""))
                return err  # session kept for etag retry
        completed = True
        actual, _etag = s3_head(cfg, meta["key"])
        if actual != meta["size"]:
            raise StorageError("size_mismatch")
        old_key = meta["key"]
        fid, outcome = _inbox_insert_atomic(
            row["code"], meta["size"], "s3", old_key, meta["crypto"], meta["ip_hash"]
        )
        if outcome is not None:
            storage_delete("s3", old_key)
            remove_meta(mpath)
            return outcome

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
    data = json_dict()
    if data is None:
        return jsonify({"error": "bad_json"}), 400
    mpath, meta, err = _claim_direct_session(data.get("session_id", ""), code)
    if err:
        # Already claimed by complete (or gone): abort is a no-op and must
        # never delete the object the completer now owns (M4).
        return jsonify({"ok": True})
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
    # --- pre-parse checks (before request.form/files spool the body) --- #
    if get_setting("uploads_enabled") != "1":
        return jsonify({"error": "uploads_disabled"}), 403
    code = code.upper()
    if _pickup_blocked(code):
        return jsonify({"error": "too_many_attempts"}), 429
    row = _inbox_row(code)
    if row is None:
        _pickup_failed(code)
        return jsonify({"error": "not_found"}), 404
    if row["expires"] <= int(time.time()):
        return jsonify({"error": "inbox_expired"}), 410
    if row["closed"]:
        return jsonify({"error": "inbox_closed"}), 403
    ceiling = _inbox_ceiling(row)
    declared = request.content_length or 0
    if declared > ceiling + _MULTIPART_OVERHEAD:
        return jsonify({"error": "too_large"}), 413
    err, turnstile_checked = _header_turnstile_check()
    if err:
        return err

    # --- body parsing starts here --- #
    crypto = _inbox_crypto_fields(request.form)
    if crypto is None:
        return jsonify({"error": "bad_params"}), 400
    if not turnstile_checked:
        err = turnstile_error(request.form.get("cf_turnstile_response", ""),
                              request.form.get("upload_ticket", ""))
        if err:
            return err
    _pickup_succeeded(code)
    f = request.files.get("file")
    if f is None:
        return jsonify({"error": "bad_params"}), 400
    if declared:
        err = _inbox_submit_gate(row, min(declared, ceiling))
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
                if size > ceiling:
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
        fid, outcome = _inbox_insert_atomic(
            row["code"], size, backend, storage_key, crypto, client_ip_hash()
        )
        if outcome is not None:
            storage_delete(backend, storage_key)
            return outcome
        return jsonify({"ok": True, "id": fid, "upload_ticket": issue_upload_ticket()})
    except StorageError as e:
        return storage_error_response(e)
    finally:
        try:
            os.remove(tmp_path)
        except OSError:
            pass


def _manage_row_or_error(code):
    """(row, error): 404 unknown, 403 bad token, 410 expired (M13)."""
    row = _inbox_row(code)
    if row is None:
        return None, (jsonify({"error": "not_found"}), 404)
    if not _inbox_manage_ok(row):
        return None, (jsonify({"error": "forbidden"}), 403)
    if row["expires"] <= int(time.time()):
        return None, (jsonify({"error": "inbox_expired"}), 410)
    return row, None


@inbox_bp.route("/api/inbox/<code>/manage")
def inbox_manage_list(code):
    row, err = _manage_row_or_error(code)
    if err:
        return err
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
    if json_dict() is None:
        return jsonify({"error": "bad_json"}), 400
    row = _inbox_row(code)
    if row is None:
        return jsonify({"error": "not_found"}), 404
    if not _inbox_manage_ok(row):
        return jsonify({"error": "forbidden"}), 403
    with db() as conn:
        conn.execute("UPDATE inboxes SET closed = 1 WHERE code = ?", (row["code"],))
    return jsonify({"ok": True})


def _inbox_file_row(code, fid):
    row, err = _manage_row_or_error(code)
    if err:
        return None, None, err
    with db() as conn:
        frow = conn.execute(
            "SELECT * FROM inbox_files WHERE id = ? AND inbox_code = ?", (fid, row["code"])
        ).fetchone()
    return row, frow, None


@inbox_bp.route("/api/inbox/<code>/files/<int:fid>/url")
def inbox_file_url(code, fid):
    row, frow, err = _inbox_file_row(code, fid)
    if err:
        return err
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
    row, frow, err = _inbox_file_row(code, fid)
    if err:
        return err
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
               "Content-Disposition": "attachment; filename=cipher.bin",
               "X-Content-Type-Options": "nosniff"}
    if status == 206:
        headers["Content-Range"] = "bytes %d-%d/%d" % (start, end, total)
    return current_app.response_class(stream, status=status,
                                      mimetype="application/octet-stream", headers=headers)
