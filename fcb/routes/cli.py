# -*- coding: utf-8 -*-
"""CLI / curl fast upload and raw pickup routes."""
import json
import mimetypes
import os
import secrets
import time

from flask import Blueprint, Response, jsonify, request

from fcb.cleanup import delete_item
from fcb.config import EXPIRY_OPTIONS, paths, strict_int
from fcb.db import (
    effective_max_bytes,
    effective_single_bytes,
    get_setting,
    new_code,
    setting_int,
)
from fcb.routes.public import (
    _atomic_consume_download,
    _is_range_subrequest,
    _parse_burn,
    _parse_max_downloads,
    _serve_range_stream,
    _store_and_insert,
    _zip_entries_checked,
    _zip_response,
    get_item,
)
from fcb.security import (
    build_content_disposition,
    client_ip_hash,
    has_scope,
    is_admin_authenticated,
    pickup_blocked,
    pickup_failed,
    pickup_succeeded,
    plain_upload_limits_error,
    sanitize_filename,
    storage_error_response,
)
from fcb.storage import StorageError
from fcb.webhooks import emit_webhook_event

cli_bp = Blueprint("cli", __name__)

_CLI_UA_TOKENS = ("curl", "wget", "httpie", "powershell", "libcurl", "python-httpx")
_VALID_FORMATS = {"auto", "text", "code", "url", "raw", "json"}


def _is_cli_client():
    accept = (request.headers.get("Accept") or "").lower()
    if "application/json" in accept and "text/plain" not in accept:
        return False
    if "text/plain" in accept:
        return True
    ua = (request.headers.get("User-Agent") or "").lower()
    return any(tok in ua for tok in _CLI_UA_TOKENS)


def _resolve_format():
    fmt = (
        request.args.get("format")
        or request.headers.get("X-FCB-Format")
        or "auto"
    ).strip().lower()
    if fmt not in _VALID_FORMATS:
        return None
    if fmt == "auto":
        return "text" if _is_cli_client() else "json"
    return fmt


def _resolve_expiry():
    # Direct expires_in seconds if provided
    raw_sec = request.args.get("expires_in") or request.headers.get("X-FCB-Expires-In")
    if raw_sec:
        sec = strict_int(raw_sec)
        if sec in EXPIRY_OPTIONS:
            return sec
        return None
    style = (
        request.args.get("expire_style")
        or request.headers.get("X-FCB-Expire-Style")
        or "day"
    ).strip().lower()
    raw_val = (
        request.args.get("expire_value")
        or request.headers.get("X-FCB-Expire-Value")
        or "1"
    ).strip()
    val = strict_int(raw_val)
    if val is None or val <= 0:
        return None
    units = {"minute": 60, "hour": 3600, "day": 86400}
    if style not in units:
        return None
    sec = val * units[style]
    # Clamp to [60, 30 days]
    max_sec = max(EXPIRY_OPTIONS)
    if sec > max_sec:
        return None
    return max(60, sec)


def _format_upload_response(fmt, code, filename, size, expires_at, max_downloads):
    base = request.url_root.rstrip("/")
    share_url = f"{base}/#{code}"
    raw_url = f"{base}/raw/{code}"
    if fmt == "code":
        return Response(code + "\n", mimetype="text/plain; charset=utf-8")
    if fmt == "url":
        return Response(share_url + "\n", mimetype="text/plain; charset=utf-8")
    if fmt == "raw":
        return Response(raw_url + "\n", mimetype="text/plain; charset=utf-8")
    if fmt == "text":
        lines = [
            f"code: {code}",
            f"url:  {share_url}",
            f"raw:  {raw_url}",
            f"size: {size}",
        ]
        return Response("\n".join(lines) + "\n", mimetype="text/plain; charset=utf-8")
    return jsonify(
        {
            "code": code,
            "url": share_url,
            "raw_url": raw_url,
            "filename": filename,
            "size": size,
            "expires_at": expires_at,
            "max_downloads": max_downloads,
        }
    )


def _handle_cli_upload(raw_filename=None):
    if get_setting("cli_enabled") != "1":
        return jsonify({"error": "cli_disabled"}), 403
    is_admin = has_scope("cli")
    if get_setting("uploads_enabled") != "1" and not is_admin:
        return jsonify({"error": "uploads_disabled"}), 403

    fmt = _resolve_format()
    if fmt is None:
        return jsonify({"error": "bad_format"}), 400
    expires_in = _resolve_expiry()
    if expires_in is None:
        return jsonify({"error": "bad_expiry"}), 400

    # M19: strict burn/max_downloads -- "false" never burns, invalid
    # values (incl. legacy "yes") are 400, not silently reinterpreted.
    burn = _parse_burn(request.args.get("burn") or request.headers.get("X-FCB-Burn"))
    if burn is None:
        return jsonify({"error": "bad_burn"}), 400
    max_dl = _parse_max_downloads(
        request.args.get("max_downloads") or request.headers.get("X-FCB-Max-Downloads"), burn
    )
    if max_dl is None:
        return jsonify({"error": "bad_max_downloads"}), 400

    ip_hash = client_ip_hash()
    err = plain_upload_limits_error("file", None, ip_hash, is_admin=is_admin)
    if err:
        return err

    max_bytes = min(effective_max_bytes(), effective_single_bytes())
    if request.content_length and request.content_length > max_bytes + 1024 * 1024:
        return jsonify({"error": "too_large"}), 413
    tmp_path = os.path.join(paths.tmp_dir, "cli-" + secrets.token_hex(8) + ".part")
    size = 0
    kind = "file"
    filename = sanitize_filename(raw_filename or "upload.bin")
    mime = mimetypes.guess_type(filename)[0] or "application/octet-stream"

    try:
        # Handle multipart form upload (`curl -F file=@foo` or `curl -F text=...`)
        if request.mimetype == "multipart/form-data" and (request.files or "text" in request.form):
            if "file" in request.files:
                up = request.files["file"]
                filename = sanitize_filename(raw_filename or up.filename or "upload.bin")
                mime = up.mimetype or mimetypes.guess_type(filename)[0] or "application/octet-stream"
                with open(tmp_path, "wb") as out:
                    while True:
                        buf = up.stream.read(256 * 1024)
                        if not buf:
                            break
                        size += len(buf)
                        if size > max_bytes:
                            return jsonify({"error": "too_large"}), 413
                        out.write(buf)
            elif "text" in request.form:
                kind = "text"
                text_str = request.form.get("text", "")
                if len(text_str) > setting_int("max_text_chars", 200000):
                    return jsonify({"error": "too_large"}), 413
                raw_bytes = text_str.encode("utf-8")
                size = len(raw_bytes)
                filename = sanitize_filename(raw_filename or "note.txt")
                mime = "text/plain; charset=utf-8"
                with open(tmp_path, "wb") as out:
                    out.write(raw_bytes)
            else:
                return jsonify({"error": "empty"}), 400
        else:
            # Streaming raw body (`curl -T file` or `curl --data-binary @file`)
            declared = request.content_length
            if declared is not None and declared > max_bytes:
                return jsonify({"error": "too_large"}), 413
            with open(tmp_path, "wb") as out:
                while True:
                    buf = request.stream.read(256 * 1024)
                    if not buf:
                        break
                    size += len(buf)
                    if size > max_bytes:
                        return jsonify({"error": "too_large"}), 413
                    out.write(buf)
            if filename.endswith((".txt", ".md", ".log", ".json", ".csv")) and size <= setting_int("max_text_chars", 200000) * 3:
                # Keep as file unless explicitly text/plain without filename
                if not raw_filename and (request.mimetype or "").startswith("text/"):
                    kind = "text"
                    mime = "text/plain; charset=utf-8"

        if size == 0:
            return jsonify({"error": "empty"}), 400

        err = plain_upload_limits_error(kind, size, ip_hash, is_admin=is_admin, already_on_disk=size)
        if err:
            return err

        code = new_code()
        res = _store_and_insert(
            tmp_path,
            code,
            kind,
            size,
            expires_in,
            burn,
            0,
            ip_hash,
            max_downloads=max_dl,
            encrypted=0,
            crypto_ver=0,
            meta={"name": filename, "mime": mime, "source": "cli"},
        )
        return _format_upload_response(fmt, code, filename, size, res["expires_at"], res["max_downloads"])
    except StorageError as exc:
        return storage_error_response(exc)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


@cli_bp.route("/upload", methods=["POST", "PUT"])
def cli_upload_root():
    return _handle_cli_upload(None)


@cli_bp.route("/upload/<path:filename>", methods=["PUT", "POST"])
def cli_upload_named(filename):
    return _handle_cli_upload(filename)


@cli_bp.route("/raw/<code>")
def cli_raw_pickup(code):
    if get_setting("cli_enabled") != "1":
        return jsonify({"error": "cli_disabled"}), 403
    code = code.strip().upper()
    if pickup_blocked(code, namespace="item"):
        return jsonify({"error": "too_many_attempts"}), 429
    row = get_item(code)
    if row is None:
        pickup_failed(code, namespace="item")
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    pickup_succeeded(code, namespace="item")

    # Refuse plaintext dump for E2EE items WITHOUT consuming download count or burning
    if row["encrypted"]:
        return jsonify({"error": "encrypted_item", "url": f"{request.url_root.rstrip('/')}/#{code}"}), 400

    max_dl = int(row["max_downloads"] or 0)
    eff_cap = 1 if row["burn"] else max_dl
    is_limited = eff_cap > 0

    # Multi-file plaintext parcel (e.g. from MCP share_parcel): stream ZIP!
    if row["files"]:
        try:
            manifest = json.loads(row["files"])
        except Exception:
            return jsonify({"error": "not_found"}), 404
        if not isinstance(manifest, list) or not manifest:
            return jsonify({"error": "not_found"}), 404
        # H4: verify all entries exist before consuming/streaming, so a
        # missing blob neither burns the item nor yields a bad ZIP.
        entries, err = _zip_entries_checked(row["backend"], manifest)
        if err:
            return err
        if request.method == "HEAD":
            # M2: HEAD never consumes.
            return Response(
                b"", mimetype="application/zip",
                headers={
                    "Content-Disposition": build_content_disposition(f"parcel-{code}.zip"),
                    "Cache-Control": "no-store",
                    "X-Accel-Buffering": "no",
                },
            )
        ok, downloads = _atomic_consume_download(code, row, ttl=1800)
        if not ok:
            return jsonify({"error": "not_found"}), 404
        should_destroy = is_limited and downloads >= eff_cap
        emit_webhook_event("share.picked", {"code": code, "kind": row["kind"], "downloads": downloads})
        return _zip_response(
            row["backend"], entries, code,
            on_complete=(lambda: delete_item(code)) if should_destroy else None,
        )

    filename = f"{code}.bin"
    mime = "application/octet-stream"
    if row["meta"]:
        try:
            m = json.loads(row["meta"])
            filename = m.get("name") or filename
            mime = m.get("mime") or mime
        except Exception:
            pass
    if row["kind"] == "text":
        mime = "text/plain; charset=utf-8"

    # L14: a Range resume (offset > 0) of an unlimited item does not
    # count as another download; only the initial request counts.
    is_range_sub = _is_range_subrequest(is_limited)

    def _consume():
        if is_range_sub:
            return True, None
        ok, downloads = _atomic_consume_download(code, row, ttl=1800)
        if not ok:
            return False, None
        emit_webhook_event("share.picked", {"code": code, "kind": row["kind"], "downloads": downloads})
        cb = (lambda: delete_item(code)) if (is_limited and downloads >= eff_cap) else None
        return True, cb

    return _serve_range_stream(
        row["backend"],
        row["storage_key"] or (code + ".bin"),
        int(row["size"]),
        filename=filename,
        allow_range=not is_limited,
        before_stream=_consume,
        mime=mime,
    )
