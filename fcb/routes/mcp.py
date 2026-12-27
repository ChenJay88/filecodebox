# -*- coding: utf-8 -*-
"""MCP 2.0 Streamable HTTP endpoint (/mcp) and single-use streaming upload tickets (/mcp/upload/<ticket>)."""
import base64
import binascii
import hmac
import json
import mimetypes
import os
import secrets
import sqlite3
import time
import urllib.parse

from flask import Blueprint, jsonify, request

from fcb.cleanup import delete_item
from fcb.config import APP_VERSION, BACKENDS, EXPIRY_OPTIONS, paths
from fcb.db import (
    db,
    effective_max_bytes,
    effective_single_bytes,
    get_setting,
    new_code,
    setting_int,
)
from fcb.routes.collect import _normalize_exts
from fcb.routes.public import (
    _atomic_consume_download,
    _parse_max_downloads,
    _store_and_insert,
    get_item,
)
from fcb.security import (
    client_ip_hash,
    hash_token,
    is_admin_authenticated,
    pickup_blocked,
    pickup_failed,
    pickup_succeeded,
    plain_upload_limits_error,
    sanitize_filename,
    storage_error_response,
)
from fcb.storage import StorageError, storage_delete, storage_read, storage_save, storage_stream
from fcb.webhooks import emit_webhook_event

mcp_bp = Blueprint("mcp", __name__)

MCP_PROTOCOL_VERSION = "2025-03-26"
MAX_MCP_BODY_BYTES = 24 * 1024 * 1024
MAX_PICKUP_PREVIEW_BYTES = 512 * 1024
MAX_PICKUP_B64_BYTES = 4 * 1024 * 1024
MAX_PARCEL_ITEMS = 20
TICKET_TTL_SECONDS = 600


def _jsonrpc_error(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _jsonrpc_result(req_id, result):
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _validate_origin():
    fetch_site = (request.headers.get("Sec-Fetch-Site") or "").lower()
    if fetch_site == "cross-site":
        return False
    origin = request.headers.get("Origin")
    if not origin:
        return True  # Native MCP clients do not send Origin
    try:
        parsed = urllib.parse.urlsplit(origin)
        host = (request.headers.get("Host") or "").lower()
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.netloc
            or parsed.netloc.lower() != host
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            return False
    except Exception:
        return False
    return True


def _resolve_expires_in(args):
    if "expires_in" in args:
        try:
            sec = int(args["expires_in"])
            if 60 <= sec <= max(EXPIRY_OPTIONS):
                return sec
        except (TypeError, ValueError):
            pass
    style = str(args.get("expire_style") or "day").strip().lower()
    try:
        val = int(args.get("expire_value", 1))
    except (TypeError, ValueError):
        val = 1
    units = {"minute": 60, "hour": 3600, "day": 86400}
    sec = max(60, val * units.get(style, 86400))
    return min(sec, max(EXPIRY_OPTIONS))


def _tool_definitions():
    return [
        {
            "name": "share_text",
            "description": "Upload text to FileCodeBox and return a pickup code & share URL.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "expires_in": {"type": "integer", "minimum": 60, "default": 86400},
                    "burn": {"type": "boolean", "default": False},
                    "max_downloads": {"type": "integer", "minimum": 0, "default": 0},
                },
                "required": ["text"],
            },
        },
        {
            "name": "share_file",
            "description": "Upload a base64-encoded file and return a pickup code & share URL.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filename": {"type": "string"},
                    "content_base64": {"type": "string"},
                    "content_type": {"type": "string"},
                    "expires_in": {"type": "integer", "minimum": 60, "default": 86400},
                    "burn": {"type": "boolean", "default": False},
                    "max_downloads": {"type": "integer", "minimum": 0, "default": 0},
                },
                "required": ["filename", "content_base64"],
            },
        },
        {
            "name": "share_parcel",
            "description": "Upload multiple text/base64 files under a single pickup code.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "note": {"type": "string"},
                    "items": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_PARCEL_ITEMS,
                        "items": {
                            "type": "object",
                            "properties": {
                                "filename": {"type": "string"},
                                "text": {"type": "string"},
                                "content_base64": {"type": "string"},
                            },
                            "required": ["filename"],
                        },
                    },
                    "expires_in": {"type": "integer", "minimum": 60, "default": 86400},
                    "burn": {"type": "boolean", "default": False},
                    "max_downloads": {"type": "integer", "minimum": 0, "default": 0},
                },
                "required": ["items"],
            },
        },
        {
            "name": "pickup_code",
            "description": "Retrieve a plaintext share by code (refuses E2EE shares without consuming them).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "code": {"type": "string"},
                    "include_binary_base64": {"type": "boolean", "default": False},
                },
                "required": ["code"],
            },
        },
        {
            "name": "create_drop_slot",
            "description": "Create a reverse Collect Box so a human can submit files/text to the agent.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "description": {"type": "string"},
                    "max_files": {"type": "integer", "minimum": 1, "maximum": 100, "default": 10},
                    "expire_minutes": {"type": "integer", "minimum": 1, "maximum": 43200, "default": 60},
                    "allowed_exts": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["title"],
            },
        },
        {
            "name": "check_drop_slot",
            "description": "Check (or long-poll up to 25s) a Collect Box using its manage_token.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manage_token": {"type": "string"},
                    "wait_seconds": {"type": "integer", "minimum": 0, "maximum": 25, "default": 0},
                },
                "required": ["manage_token"],
            },
        },
        {
            "name": "create_upload_ticket",
            "description": "Issue a single-use streaming PUT upload URL (/mcp/upload/<ticket>) for large files.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filename": {"type": "string"},
                    "expires_in": {"type": "integer", "minimum": 60, "default": 86400},
                    "burn": {"type": "boolean", "default": False},
                    "max_downloads": {"type": "integer", "minimum": 0, "default": 0},
                },
                "required": ["filename"],
            },
        },
    ]


def _read_bounded(backend, key, limit):
    """Read at most limit bytes (never whole large object into RAM)."""
    out = b""
    stream = storage_stream(backend, key, 0, limit - 1)
    try:
        for chunk in stream:
            out += chunk
            if len(out) >= limit:
                break
    finally:
        try:
            stream.close()
        except Exception:
            pass
    return out[:limit]


def _tool_result(structured, summary_text=None):
    return {
        "content": [{"type": "text", "text": summary_text or json.dumps(structured, ensure_ascii=False)}],
        "structuredContent": structured,
    }


def _call_share_text(args, is_admin):
    text = str(args.get("text") or "")
    if not text:
        return None, (400, "text is required")
    if len(text) > setting_int("max_text_chars", 200000):
        return None, (413, "text exceeds max_text_chars")
    raw = text.encode("utf-8")
    ip_hash = client_ip_hash()
    err = plain_upload_limits_error("text", len(raw), ip_hash, is_admin=is_admin)
    if err:
        return None, (err[1], "limit_exceeded")
    expires_in = _resolve_expires_in(args)
    burn = bool(args.get("burn"))
    max_dl = _parse_max_downloads(args.get("max_downloads", 0), burn)
    tmp = os.path.join(paths.tmp_dir, "mcp-" + secrets.token_hex(8) + ".part")
    try:
        with open(tmp, "wb") as fh:
            fh.write(raw)
        code = new_code()
        res = _store_and_insert(
            tmp,
            code,
            "text",
            len(raw),
            expires_in,
            burn,
            0,
            ip_hash,
            max_downloads=max_dl,
            encrypted=0,
            meta={"name": "note.txt", "mime": "text/plain; charset=utf-8", "source": "mcp"},
        )
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    base = request.url_root.rstrip("/")
    return _tool_result(
        {
            "code": code,
            "url": f"{base}/#{code}",
            "raw_url": f"{base}/raw/{code}",
            "size": len(raw),
            "expires_at": res["expires_at"],
        }
    ), None


def _call_share_file(args, is_admin):
    filename = sanitize_filename(args.get("filename") or "file.bin")
    b64 = str(args.get("content_base64") or "").strip()
    if not b64:
        return None, (400, "content_base64 is required")
    try:
        raw = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        return None, (400, "invalid base64")
    if not raw:
        return None, (400, "empty file")
    ip_hash = client_ip_hash()
    err = plain_upload_limits_error("file", len(raw), ip_hash, is_admin=is_admin)
    if err:
        return None, (err[1], "limit_exceeded")
    expires_in = _resolve_expires_in(args)
    burn = bool(args.get("burn"))
    max_dl = _parse_max_downloads(args.get("max_downloads", 0), burn)
    mime = str(args.get("content_type") or mimetypes.guess_type(filename)[0] or "application/octet-stream")[:128]
    tmp = os.path.join(paths.tmp_dir, "mcp-" + secrets.token_hex(8) + ".part")
    try:
        with open(tmp, "wb") as fh:
            fh.write(raw)
        code = new_code()
        res = _store_and_insert(
            tmp,
            code,
            "file",
            len(raw),
            expires_in,
            burn,
            0,
            ip_hash,
            max_downloads=max_dl,
            encrypted=0,
            meta={"name": filename, "mime": mime, "source": "mcp"},
        )
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    base = request.url_root.rstrip("/")
    return _tool_result(
        {
            "code": code,
            "filename": filename,
            "url": f"{base}/#{code}",
            "raw_url": f"{base}/raw/{code}",
            "size": len(raw),
            "expires_at": res["expires_at"],
        }
    ), None


def _call_share_parcel(args, is_admin):
    items = args.get("items") or []
    if not isinstance(items, list) or not (1 <= len(items) <= MAX_PARCEL_ITEMS):
        return None, (400, "items must be a list of 1-20 entries")
    title = str(args.get("title") or "").strip()[:120]
    note = str(args.get("note") or "").strip()[:8192]
    decoded = []
    total_size = 0
    for it in items:
        if not isinstance(it, dict):
            return None, (400, "invalid item")
        fname = sanitize_filename(it.get("filename") or "file")
        if "text" in it and it["text"] is not None:
            raw = str(it["text"]).encode("utf-8")
            mime = "text/plain; charset=utf-8"
        elif "content_base64" in it and it["content_base64"]:
            try:
                raw = base64.b64decode(str(it["content_base64"]), validate=True)
            except (binascii.Error, ValueError):
                return None, (400, f"invalid base64 for {fname}")
            mime = mimetypes.guess_type(fname)[0] or "application/octet-stream"
        else:
            return None, (400, f"item {fname} requires text or content_base64")
        decoded.append((fname, mime, raw))
        total_size += len(raw)

    ip_hash = client_ip_hash()
    err = plain_upload_limits_error("file", total_size, ip_hash, is_admin=is_admin)
    if err:
        return None, (err[1], "limit_exceeded")

    backend = get_setting("default_backend")
    if backend not in BACKENDS:
        backend = "local"
    code = new_code()
    expires_in = _resolve_expires_in(args)
    burn = 1 if args.get("burn") else 0
    max_dl = _parse_max_downloads(args.get("max_downloads", 0), burn)
    manifest = []
    try:
        for idx, (fname, mime, raw) in enumerate(decoded):
            tmp = os.path.join(paths.tmp_dir, f"mcp-p-{secrets.token_hex(6)}-{idx}.part")
            try:
                with open(tmp, "wb") as fh:
                    fh.write(raw)
                key = storage_save(backend, code, tmp, suffix=str(idx), no_store=bool(burn))
                manifest.append({"key": key, "size": len(raw), "name": fname, "mime": mime})
            finally:
                if os.path.exists(tmp):
                    os.remove(tmp)
        now = int(time.time())
        meta = {"title": title, "note": note, "source": "mcp", "parcel": True}
        with db() as conn:
            conn.execute(
                "INSERT INTO items "
                "(code, kind, size, created, expires, burn, backend, storage_key, ip_hash, kdf, files, encrypted, max_downloads, crypto_ver, meta)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    code,
                    "file",
                    total_size,
                    now,
                    now + expires_in,
                    burn,
                    backend,
                    manifest[0]["key"],
                    ip_hash,
                    0,
                    json.dumps(manifest, ensure_ascii=False),
                    0,
                    max_dl,
                    0,
                    json.dumps(meta, ensure_ascii=False),
                ),
            )
    except (StorageError, sqlite3.IntegrityError) as exc:
        for m in manifest:
            storage_delete(backend, m["key"])
        import logging
        logging.getLogger("filecodebox").warning("mcp parcel storage_error: %s", exc)
        return None, (502, "storage_error")

    emit_webhook_event(
        "share.created",
        {
            "code": code,
            "kind": "parcel",
            "size": total_size,
            "file_count": len(manifest),
            "expires_at": now + expires_in,
            "encrypted": False,
        },
    )
    base = request.url_root.rstrip("/")
    return _tool_result(
        {
            "code": code,
            "title": title,
            "file_count": len(manifest),
            "size": total_size,
            "url": f"{base}/#{code}",
            "raw_url": f"{base}/raw/{code}",
            "expires_at": now + expires_in,
        }
    ), None


def _call_pickup_code(args):
    if get_setting("mcp_allow_pickup") != "1":
        return None, (403, "mcp_pickup_disabled")
    code = str(args.get("code") or "").strip().upper()
    if not code:
        return None, (400, "code is required")
    if pickup_blocked(code):
        return None, (429, "too_many_attempts")
    include_b64 = bool(args.get("include_binary_base64"))
    row = get_item(code)
    if row is None:
        pickup_failed(code)
        return None, (404, "not_found")
    if row == "expired":
        return None, (410, "expired")
    pickup_succeeded(code)

    base = request.url_root.rstrip("/")
    # Refuse E2EE without returning ciphertext OR consuming usage!
    if row["encrypted"]:
        return _tool_result(
            {
                "code": code,
                "is_encrypted": True,
                "url": f"{base}/#{code}",
                "message": "End-to-end encrypted item cannot be decrypted via MCP; open URL in browser.",
            }
        ), None

    max_dl = int(row["max_downloads"] or 0)
    eff_cap = 1 if row["burn"] else max_dl
    ok, downloads = _atomic_consume_download(code, row, ttl=1800)
    if not ok:
        return None, (404, "not_found")
    should_destroy = eff_cap > 0 and downloads >= eff_cap
    emit_webhook_event("share.picked", {"code": code, "kind": row["kind"], "downloads": downloads})

    meta = json.loads(row["meta"]) if row["meta"] else {}
    try:
        if row["files"]:
            manifest = json.loads(row["files"])
            items_out = []
            for entry in manifest:
                item_info = {"filename": entry.get("name", "file"), "size": entry["size"]}
                if entry["size"] <= MAX_PICKUP_PREVIEW_BYTES:
                    raw = _read_bounded(row["backend"], entry["key"], MAX_PICKUP_PREVIEW_BYTES)
                    try:
                        item_info["text_preview"] = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        pass
                items_out.append(item_info)
            res = {
                "code": code,
                "type": "parcel",
                "is_encrypted": False,
                "title": meta.get("title", ""),
                "note": meta.get("note", ""),
                "file_count": len(manifest),
                "size": row["size"],
                "items": items_out,
                "raw_url": f"{base}/raw/{code}",
            }
        elif row["kind"] == "text":
            raw = storage_read(row["backend"], row["storage_key"])
            res = {
                "code": code,
                "type": "text",
                "is_encrypted": False,
                "content": raw.decode("utf-8", "replace"),
                "size": row["size"],
            }
        else:
            res = {
                "code": code,
                "type": "file",
                "is_encrypted": False,
                "filename": meta.get("name", f"{code}.bin"),
                "size": row["size"],
                "raw_url": f"{base}/raw/{code}",
            }
            if row["size"] <= MAX_PICKUP_B64_BYTES:
                raw = _read_bounded(row["backend"], row["storage_key"], MAX_PICKUP_B64_BYTES)
                if len(raw) <= MAX_PICKUP_PREVIEW_BYTES:
                    try:
                        res["text_preview"] = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        pass
                if include_b64:
                    res["content_base64"] = base64.b64encode(raw).decode("ascii")
    finally:
        if should_destroy:
            delete_item(code)
    return _tool_result(res), None


def _call_create_drop_slot(args):
    if get_setting("collect_enabled") != "1":
        return None, (403, "collect_disabled")
    title = str(args.get("title") or "").strip()[:120]
    if not title:
        return None, (400, "title is required")
    description = str(args.get("description") or "").strip()[:2000]
    try:
        max_files = max(1, min(100, int(args.get("max_files", 10))))
        expire_minutes = max(1, min(43200, int(args.get("expire_minutes", 60))))
    except (TypeError, ValueError):
        return None, (400, "invalid params")
    allowed_exts = _normalize_exts(args.get("allowed_exts"))
    with db() as conn:
        recent = conn.execute(
            "SELECT COUNT(*) AS c FROM collect_boxes WHERE ip_hash = ? AND created >= ?",
            (client_ip_hash(), int(time.time()) - 3600),
        ).fetchone()["c"]
    if recent >= 30:
        return None, (429, "rate_limited")
    drop_code = new_code()
    manage_token = secrets.token_urlsafe(32)
    now = int(time.time())
    expires = now + expire_minutes * 60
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
                0,
                json.dumps(allowed_exts),
                now,
                expires,
                0,
                client_ip_hash(),
            ),
        )
    base = request.url_root.rstrip("/")
    return _tool_result(
        {
            "drop_code": drop_code,
            "manage_token": manage_token,
            "drop_url": f"{base}/#collect/{drop_code}",
            "expires_at": expires,
        }
    ), None


def _call_check_drop_slot(args):
    manage_token = str(args.get("manage_token") or "").strip()
    if not manage_token:
        return None, (400, "manage_token is required")
    try:
        wait_seconds = max(0, min(25, int(args.get("wait_seconds", 0))))
    except (TypeError, ValueError):
        wait_seconds = 0
    th = hash_token(manage_token)
    deadline = time.monotonic() + wait_seconds

    while True:
        with db() as conn:
            box = conn.execute(
                "SELECT * FROM collect_boxes WHERE manage_token_hash = ?", (th,)
            ).fetchone()
            if not box:
                return None, (404, "drop_slot_not_found")
            subs = conn.execute(
                "SELECT id, kind, filename, mime, size, backend, storage_key, text_content, sender_note, created "
                "FROM collect_submissions WHERE box_id = ? ORDER BY id ASC",
                (box["id"],),
            ).fetchall()
        if subs or time.monotonic() >= deadline:
            break
        time.sleep(0.2)

    out_subs = []
    for s in subs:
        entry = {
            "id": s["id"],
            "kind": s["kind"],
            "filename": s["filename"],
            "size": s["size"],
            "sender_note": s["sender_note"],
            "created": s["created"],
        }
        if s["kind"] == "text":
            entry["text"] = s["text_content"]
        elif s["size"] <= MAX_PICKUP_PREVIEW_BYTES and s["storage_key"]:
            try:
                raw = _read_bounded(s["backend"], s["storage_key"], MAX_PICKUP_PREVIEW_BYTES)
                entry["text_preview"] = raw.decode("utf-8")
            except Exception:
                pass
        out_subs.append(entry)

    return _tool_result(
        {
            "drop_code": box["drop_code"],
            "title": box["title"],
            "is_closed": bool(box["is_closed"]),
            "submitted_count": len(out_subs),
            "submissions": out_subs,
        }
    ), None


def _call_create_upload_ticket(args):
    filename = sanitize_filename(args.get("filename") or "upload.bin")
    expires_in = _resolve_expires_in(args)
    burn = 1 if args.get("burn") else 0
    max_dl = _parse_max_downloads(args.get("max_downloads", 0), burn)
    ticket = secrets.token_urlsafe(24)
    now = int(time.time())
    with db() as conn:
        active = conn.execute(
            "SELECT COUNT(*) AS c FROM mcp_tickets WHERE used = 0 AND expires > ?", (now,)
        ).fetchone()["c"]
        if active >= 200:
            return None, (429, "rate_limited")
        conn.execute("DELETE FROM mcp_tickets WHERE expires <= ? OR used = 1", (now,))
        conn.execute(
            "INSERT INTO mcp_tickets (ticket, filename, expires_in, max_downloads, burn, created, expires, used) "
            "VALUES (?,?,?,?,?,?,?,0)",
            (ticket, filename, expires_in, max_dl, burn, now, now + TICKET_TTL_SECONDS),
        )
    base = request.url_root.rstrip("/")
    return _tool_result(
        {
            "ticket": ticket,
            "upload_url": f"{base}/mcp/upload/{ticket}",
            "method": "PUT",
            "expires_at": now + TICKET_TTL_SECONDS,
        }
    ), None


@mcp_bp.route("/mcp", methods=["POST"])
def mcp_endpoint():
    if get_setting("mcp_enabled") != "1":
        return jsonify({"error": "mcp_disabled"}), 403
    if not _validate_origin():
        return jsonify({"error": "cross_site_forbidden"}), 403

    is_admin = is_admin_authenticated()
    require_token = (get_setting("mcp_require_token") == "1") or (get_setting("uploads_enabled") != "1")
    if require_token and not is_admin:
        return jsonify({"error": "unauthorized"}), 401

    if (request.content_length or 0) > MAX_MCP_BODY_BYTES:
        return jsonify({"error": "payload_too_large"}), 413
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        return jsonify(_jsonrpc_error(None, -32600, "Invalid JSON-RPC request")), 400

    req_id = payload.get("id")
    has_id = "id" in payload and req_id is not None
    method = payload.get("method", "")
    params = payload.get("params") or {}

    # MCP 2.0 Streamable HTTP (2025-03-26): JSON-RPC notifications return 202 Accepted with empty body
    if not has_id and method.startswith("notifications/"):
        return ("", 202)
    if method == "notifications/initialized":
        return ("", 202) if not has_id else jsonify(_jsonrpc_result(req_id, {}))
    if method == "initialize":
        return jsonify(
            _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "filecodebox", "version": APP_VERSION},
                },
            )
        )
    if method == "ping":
        return jsonify(_jsonrpc_result(req_id, {}))
    if method == "tools/list":
        return jsonify(_jsonrpc_result(req_id, {"tools": _tool_definitions()}))
    if method != "tools/call":
        return jsonify(_jsonrpc_error(req_id, -32601, f"Unknown method: {method}")), 400

    tool_name = params.get("name", "")
    tool_args = params.get("arguments") or {}
    if not isinstance(tool_args, dict):
        return jsonify(_jsonrpc_error(req_id, -32602, "arguments must be an object")), 400

    if tool_name == "share_text":
        res, err = _call_share_text(tool_args, is_admin)
    elif tool_name == "share_file":
        res, err = _call_share_file(tool_args, is_admin)
    elif tool_name == "share_parcel":
        res, err = _call_share_parcel(tool_args, is_admin)
    elif tool_name == "pickup_code":
        res, err = _call_pickup_code(tool_args)
    elif tool_name == "create_drop_slot":
        res, err = _call_create_drop_slot(tool_args)
    elif tool_name == "check_drop_slot":
        res, err = _call_check_drop_slot(tool_args)
    elif tool_name == "create_upload_ticket":
        res, err = _call_create_upload_ticket(tool_args)
    else:
        return jsonify(_jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")), 400

    if err:
        http_status, msg = err
        return jsonify(_jsonrpc_error(req_id, -32000, msg)), http_status
    return jsonify(_jsonrpc_result(req_id, res))


@mcp_bp.route("/mcp/upload/<ticket>", methods=["PUT"])
def mcp_ticket_upload(ticket):
    """Single-use streaming PUT upload authorized solely by the issued ticket."""
    if get_setting("mcp_enabled") != "1":
        return jsonify({"error": "mcp_disabled"}), 403
    now = int(time.time())
    with db() as conn:
        row = conn.execute(
            "SELECT * FROM mcp_tickets WHERE ticket = ? AND used = 0 AND expires > ?",
            (ticket, now),
        ).fetchone()
        if not row:
            return jsonify({"error": "invalid_or_expired_ticket"}), 404
        cur = conn.execute(
            "UPDATE mcp_tickets SET used = 1 WHERE ticket = ? AND used = 0", (ticket,)
        )
        if cur.rowcount == 0:
            return jsonify({"error": "invalid_or_expired_ticket"}), 404

    max_bytes = min(effective_max_bytes(), effective_single_bytes())
    tmp = os.path.join(paths.tmp_dir, "mcpt-" + secrets.token_hex(8) + ".part")
    size = 0
    try:
        with open(tmp, "wb") as out:
            while True:
                buf = request.stream.read(256 * 1024)
                if not buf:
                    break
                size += len(buf)
                if size > max_bytes:
                    return jsonify({"error": "too_large"}), 413
                out.write(buf)
        if size == 0:
            return jsonify({"error": "empty"}), 400
        # The single-use ticket itself is the authorization (issued via
        # authenticated MCP), so it bypasses the public uploads toggle
        # but not size/disk/plain caps.
        disk_err = plain_upload_limits_error(
            "file", size, client_ip_hash(), is_admin=is_admin_authenticated(),
            already_on_disk=size, bypass_upload_toggle=True,
        )
        if disk_err:
            return disk_err
        filename = row["filename"]
        mime = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        code = new_code()
        res = _store_and_insert(
            tmp,
            code,
            "file",
            size,
            int(row["expires_in"]),
            bool(row["burn"]),
            0,
            client_ip_hash(),
            max_downloads=int(row["max_downloads"] or 0),
            encrypted=0,
            meta={"name": filename, "mime": mime, "source": "mcp-ticket"},
        )
        base = request.url_root.rstrip("/")
        return jsonify(
            {
                "code": code,
                "filename": filename,
                "size": size,
                "url": f"{base}/#{code}",
                "raw_url": f"{base}/raw/{code}",
                "expires_at": res["expires_at"],
            }
        )
    except StorageError as exc:
        return storage_error_response(exc)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
