# -*- coding: utf-8 -*-
"""MCP 2.0 Streamable HTTP endpoint (/mcp) and single-use streaming upload tickets (/mcp/upload/<ticket>).

Bug-audit 2026-12-28 notes:
- H2: pickup_code never consumes/destroys a burn or download-limited item
  unless its full content is deliverable in this response. Binary content
  needs include_binary_base64=true (<= 4 MiB); larger limited items must
  be picked up via the web URL. Otherwise a structured
  {ok:false, error:"needs_base64"|"too_large_for_mcp", consumed:false}
  result is returned and the item is left untouched. Text is delivered in
  full up to 4 MiB (no truncated-preview-then-burn); unlimited items keep
  preview behaviour since nothing is lost.
- M19/L1: argument types are strict -- burn="false" parses as False via
  strict_bool, burn="yes"/[] and max_downloads=-1/"abc" are 400s, and
  non-object params / non-string method are JSON-RPC 400s, never 500s.
- L9: raw_url is only returned when cli_enabled=1 (otherwise /raw 403s);
  pickup_url (the web pickup link) is always returned instead.
- L15: an upload ticket is claimed only after the body has spooled and
  passed size/limit validation, so a failed PUT does not burn it.
- M13: check_drop_slot refuses expired boxes and disabled collect.
"""
import base64
import binascii
import inspect
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.parse

from flask import Blueprint, jsonify, request

from fcb.cleanup import delete_item
from fcb.config import APP_VERSION, BACKENDS, CODE_ALPHABET, EXPIRY_OPTIONS, paths, strict_int
from fcb.db import (
    code_in_use,
    db,
    effective_max_bytes,
    effective_single_bytes,
    get_setting,
    pickup_code_length,
    new_code,
    setting_int,
)
from fcb.routes.collect import _normalize_exts
from fcb.routes.public import (
    CodeTakenError,
    _atomic_consume_download,
    _parse_max_downloads,
    _store_and_insert,
    get_item,
)
from fcb.security import (
    client_ip_hash,
    hash_token,
    has_scope,
    is_admin_authenticated,
    pickup_blocked,
    pickup_failed,
    pickup_succeeded,
    plain_upload_limits_error,
    sanitize_filename,
    storage_error_response,
)
from fcb.storage import StorageError, storage_delete, storage_save, storage_stream
from fcb.webhooks import emit_webhook_event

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


# M1: pickup buckets namespaced to "item" for MCP pickup.
_PICKUP_NS = "namespace" in inspect.signature(pickup_blocked).parameters


def _pickup_blocked(code):
    return pickup_blocked(code, namespace="item") if _PICKUP_NS else pickup_blocked(code)


def _pickup_failed(code):
    if _PICKUP_NS:
        pickup_failed(code, namespace="item")
    else:
        pickup_failed(code)


def _pickup_succeeded(code):
    if _PICKUP_NS:
        pickup_succeeded(code, namespace="item")
    else:
        pickup_succeeded(code)


mcp_bp = Blueprint("mcp", __name__)

MCP_PROTOCOL_VERSION = "2025-03-26"
MAX_MCP_BODY_BYTES = 24 * 1024 * 1024
MAX_PICKUP_PREVIEW_BYTES = 512 * 1024
MAX_PICKUP_B64_BYTES = 4 * 1024 * 1024
MAX_PARCEL_ITEMS = 20
TICKET_TTL_SECONDS = 600
# Long-poll concurrency cap (per process): check_drop_slot holds a
# gunicorn thread for up to 25s, so bound it well below --threads (40)
# like the SSE cap; excess callers get an immediate 429.
MAX_DROP_SLOT_POLLS = 4
_drop_slot_sem = threading.BoundedSemaphore(MAX_DROP_SLOT_POLLS)
MAX_TICKETS_PER_IP = 20


class _BadArg(Exception):
    """Strict argument-type violation -> 400 (M19/L1)."""


def _arg_str(args, name, default=""):
    v = args.get(name, default)
    if v is None:
        return default
    if not isinstance(v, str):
        raise _BadArg(f"{name} must be a string")
    return v


def _arg_bool(args, name, default=False):
    if name not in args or args[name] is None:
        return default
    v = strict_bool(args[name])
    if v is None:
        raise _BadArg(f"{name} must be a boolean")
    return v


def _arg_int(args, name, default):
    if name not in args or args[name] is None:
        return default
    v = strict_int(args[name])
    if v is None:
        raise _BadArg(f"{name} must be an integer")
    return v


def _burn_and_max_downloads(args):
    burn = _arg_bool(args, "burn", False)
    raw = args.get("max_downloads", 0)
    if raw is not None and raw != "":
        v = strict_int(raw)
        if v is None or v < 0:
            raise _BadArg("max_downloads must be a non-negative integer")
    max_dl = _parse_max_downloads(raw, burn)
    if max_dl is None:
        raise _BadArg("max_downloads must be a non-negative integer")
    return burn, max_dl


def _share_urls(code):
    """L9: raw_url only when the CLI surface is enabled."""
    base = request.url_root.rstrip("/")
    out = {"url": f"{base}/#{code}", "pickup_url": f"{base}/#{code}"}
    if get_setting("cli_enabled") == "1":
        out["raw_url"] = f"{base}/raw/{code}"
    return out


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
    if "expires_in" in args and args["expires_in"] is not None:
        sec = strict_int(args["expires_in"])
        if sec is None or not (60 <= sec <= max(EXPIRY_OPTIONS)):
            raise _BadArg("expires_in out of range")
        return sec
    style = _arg_str(args, "expire_style", "day").strip().lower() or "day"
    units = {"minute": 60, "hour": 3600, "day": 86400}
    if style not in units:
        raise _BadArg("expire_style must be minute, hour or day")
    val = _arg_int(args, "expire_value", 1)
    if val < 1:
        raise _BadArg("expire_value must be >= 1")
    sec = max(60, val * units[style])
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
                    "max_size": {"type": "integer", "minimum": 0, "default": 0,
                                 "description": "Optional byte cap enforced on the PUT body"},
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
            "description": (
                "Retrieve a plaintext share by code (refuses E2EE shares without "
                "consuming them). Burn/download-limited binary content is only "
                "consumed when fully deliverable: pass include_binary_base64=true "
                "(<=4MiB) or the call returns needs_base64 without consuming."
            ),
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
    if limit <= 0:
        return b""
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


def _read_full(backend, key, size):
    raw = _read_bounded(backend, key, size)
    if len(raw) != size:
        raise StorageError("short read")
    return raw


def _tool_result(structured, summary_text=None, is_error=False):
    out = {
        "content": [{"type": "text", "text": summary_text or json.dumps(structured, ensure_ascii=False)}],
        "structuredContent": structured,
    }
    if is_error:
        out["isError"] = True
    return out


def _call_share_text(args, is_admin):
    text = _arg_str(args, "text")
    if not text:
        return None, (400, "text is required")
    if len(text) > setting_int("max_text_chars", 200000):
        return None, (413, "text exceeds max_text_chars")
    burn, max_dl = _burn_and_max_downloads(args)
    expires_in = _resolve_expires_in(args)
    raw = text.encode("utf-8")
    ip_hash = client_ip_hash()
    err = plain_upload_limits_error("text", len(raw), ip_hash, is_admin=is_admin)
    if err:
        return None, (err[1], "limit_exceeded")
    tmp = os.path.join(paths.tmp_dir, "mcp-" + secrets.token_hex(8) + ".part")
    try:
        with open(tmp, "wb") as fh:
            fh.write(raw)
        code = new_code()
        res = _store_and_insert(
            tmp, code, "text", len(raw), expires_in, burn, 0, ip_hash,
            max_downloads=max_dl, encrypted=0,
            meta={"name": "note.txt", "mime": "text/plain; charset=utf-8", "source": "mcp"},
        )
    except StorageError as exc:
        # Structured JSON-RPC error, not an unhandled 500 (mirrors parcel).
        import logging
        logging.getLogger("filecodebox").warning("mcp share_text storage_error: %s", exc)
        return None, (502, "storage_error")
    except CodeTakenError:
        return None, (409, "code_taken")
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    out = {"code": code, "size": len(raw), "expires_at": res["expires_at"]}
    out.update(_share_urls(code))
    return _tool_result(out), None


def _call_share_file(args, is_admin):
    filename = sanitize_filename(_arg_str(args, "filename", "file.bin") or "file.bin")
    b64 = _arg_str(args, "content_base64").strip()
    if not b64:
        return None, (400, "content_base64 is required")
    try:
        raw = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        return None, (400, "invalid base64")
    if not raw:
        return None, (400, "empty file")
    burn, max_dl = _burn_and_max_downloads(args)
    expires_in = _resolve_expires_in(args)
    ip_hash = client_ip_hash()
    err = plain_upload_limits_error("file", len(raw), ip_hash, is_admin=is_admin)
    if err:
        return None, (err[1], "limit_exceeded")
    mime = _arg_str(args, "content_type").strip()[:128]
    if not re.fullmatch(r"[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+(;.*)?", mime or ""):
        mime = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    tmp = os.path.join(paths.tmp_dir, "mcp-" + secrets.token_hex(8) + ".part")
    try:
        with open(tmp, "wb") as fh:
            fh.write(raw)
        code = new_code()
        res = _store_and_insert(
            tmp, code, "file", len(raw), expires_in, burn, 0, ip_hash,
            max_downloads=max_dl, encrypted=0,
            meta={"name": filename, "mime": mime, "source": "mcp"},
        )
    except StorageError as exc:
        # Structured JSON-RPC error, not an unhandled 500 (mirrors parcel).
        import logging
        logging.getLogger("filecodebox").warning("mcp share_file storage_error: %s", exc)
        return None, (502, "storage_error")
    except CodeTakenError:
        return None, (409, "code_taken")
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    out = {"code": code, "filename": filename, "size": len(raw),
           "expires_at": res["expires_at"]}
    out.update(_share_urls(code))
    return _tool_result(out), None


def _call_share_parcel(args, is_admin):
    items = args.get("items")
    if not isinstance(items, list) or not (1 <= len(items) <= MAX_PARCEL_ITEMS):
        return None, (400, "items must be a list of 1-20 entries")
    title = _arg_str(args, "title").strip()[:120]
    note = _arg_str(args, "note").strip()[:8192]
    burn, max_dl = _burn_and_max_downloads(args)
    expires_in = _resolve_expires_in(args)
    decoded = []
    total_size = 0
    for it in items:
        if not isinstance(it, dict):
            return None, (400, "invalid item")
        fname = sanitize_filename(_arg_str(it, "filename", "file") or "file")
        if it.get("text") is not None:
            raw = _arg_str(it, "text").encode("utf-8")
            mime = "text/plain; charset=utf-8"
        elif it.get("content_base64"):
            try:
                raw = base64.b64decode(_arg_str(it, "content_base64"), validate=True)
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
                (code, "file", total_size, now, now + expires_in, 1 if burn else 0,
                 backend, manifest[0]["key"], ip_hash, 0,
                 json.dumps(manifest, ensure_ascii=False), 0, max_dl, 0,
                 json.dumps(meta, ensure_ascii=False)),
            )
    except (StorageError, sqlite3.IntegrityError) as exc:
        for m in manifest:
            storage_delete(backend, m["key"])
        import logging
        logging.getLogger("filecodebox").warning("mcp parcel storage_error: %s", exc)
        return None, (502, "storage_error")

    emit_webhook_event(
        "share.created",
        {"code": code, "kind": "parcel", "size": total_size,
         "file_count": len(manifest), "expires_at": now + expires_in,
         "encrypted": False},
    )
    out = {"code": code, "title": title, "file_count": len(manifest),
           "size": total_size, "expires_at": now + expires_in}
    out.update(_share_urls(code))
    return _tool_result(out), None


def _deliverable_entry(backend, key, size, limited, include_b64):
    """Build one file's pickup payload without consuming anything.

    Returns (entry_dict, deliverable, reason). ``deliverable`` means the
    full content is in entry_dict (text_preview holding the complete text,
    or content_base64); for unlimited items a preview also counts because
    the item remains available afterwards."""
    entry = {"size": size}
    if size > MAX_PICKUP_B64_BYTES:
        if limited:
            return entry, False, "too_large_for_mcp"
        raw = _read_bounded(backend, key, MAX_PICKUP_PREVIEW_BYTES)
        try:
            entry["text_preview"] = raw.decode("utf-8")
            entry["truncated"] = True
        except UnicodeDecodeError:
            pass
        return entry, True, None
    raw = _read_full(backend, key, size)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is not None:
        if limited or size <= MAX_PICKUP_PREVIEW_BYTES:
            entry["text_preview"] = text
            entry["truncated"] = False
            if include_b64:
                entry["content_base64"] = base64.b64encode(raw).decode("ascii")
            return entry, True, None
        entry["text_preview"] = raw[:MAX_PICKUP_PREVIEW_BYTES].decode("utf-8", "replace")
        entry["truncated"] = True
        if include_b64:
            entry["content_base64"] = base64.b64encode(raw).decode("ascii")
            entry["truncated"] = False
        return entry, True, None
    # Binary.
    if include_b64:
        entry["content_base64"] = base64.b64encode(raw).decode("ascii")
        return entry, True, None
    if limited:
        return entry, False, "needs_base64"
    return entry, True, None


def _call_pickup_code(args):
    if get_setting("mcp_allow_pickup") != "1":
        return None, (403, "mcp_pickup_disabled")
    code = _arg_str(args, "code").strip().upper()
    if not code:
        return None, (400, "code is required")
    include_b64 = _arg_bool(args, "include_binary_base64", False)
    if _pickup_blocked(code):
        return None, (429, "too_many_attempts")
    row = get_item(code)
    if row is None:
        _pickup_failed(code)
        return None, (404, "not_found")
    if row == "expired":
        return None, (410, "expired")
    _pickup_succeeded(code)

    # Refuse E2EE without returning ciphertext OR consuming usage!
    if row["encrypted"]:
        out = {"code": code, "is_encrypted": True, "consumed": False,
               "message": "End-to-end encrypted item cannot be decrypted via MCP; open URL in browser."}
        out.update(_share_urls(code))
        return _tool_result(out), None

    max_dl = int(row["max_downloads"] or 0)
    eff_cap = 1 if row["burn"] else max_dl
    limited = eff_cap > 0
    try:
        meta = json.loads(row["meta"]) if row["meta"] else {}
        if not isinstance(meta, dict):
            meta = {}
    except (ValueError, TypeError):
        meta = {}

    # H2: assemble the full deliverable payload BEFORE consuming.
    try:
        if row["files"]:
            try:
                manifest = json.loads(row["files"])
            except (ValueError, TypeError):
                return None, (502, "storage_error")
            if not isinstance(manifest, list) or not manifest:
                return None, (502, "storage_error")
            items_out = []
            blockers = []
            for entry in manifest:
                if not isinstance(entry, dict) or not isinstance(entry.get("key"), str) \
                        or strict_int(entry.get("size")) is None:
                    return None, (502, "storage_error")
                info, deliverable, reason = _deliverable_entry(
                    row["backend"], entry["key"], int(entry["size"]), limited, include_b64
                )
                info = {"filename": entry.get("name", "file"), **info}
                items_out.append(info)
                if not deliverable:
                    blockers.append({"filename": info["filename"], "size": info["size"],
                                     "reason": reason})
            if blockers:
                reason = blockers[0]["reason"]
                out = {
                    "ok": False, "error": reason, "consumed": False, "code": code,
                    "type": "parcel", "is_encrypted": False,
                    "title": meta.get("title", ""), "file_count": len(manifest),
                    "size": row["size"], "undeliverable": blockers,
                    "message": (
                        "Not consumed: binary content would be lost. Retry with "
                        "include_binary_base64=true (<=4MiB per file) or pick up via pickup_url."
                        if reason == "needs_base64" else
                        "Not consumed: content exceeds the 4MiB MCP delivery cap. "
                        "Pick up via pickup_url."
                    ),
                }
                out.update(_share_urls(code))
                return _tool_result(out, is_error=True), None
            res = {
                "code": code, "type": "parcel", "is_encrypted": False,
                "title": meta.get("title", ""), "note": meta.get("note", ""),
                "file_count": len(manifest), "size": row["size"], "items": items_out,
            }
        elif row["kind"] == "text":
            if row["size"] > MAX_PICKUP_B64_BYTES and limited:
                out = {"ok": False, "error": "too_large_for_mcp", "consumed": False,
                       "code": code, "type": "text", "size": row["size"],
                       "message": "Not consumed: text exceeds the 4MiB MCP delivery "
                                  "cap. Pick up via pickup_url."}
                out.update(_share_urls(code))
                return _tool_result(out, is_error=True), None
            if row["size"] <= MAX_PICKUP_B64_BYTES:
                raw = _read_full(row["backend"], row["storage_key"], int(row["size"]))
                content = raw.decode("utf-8", "replace")
                truncated = False
            else:
                raw = _read_bounded(row["backend"], row["storage_key"], MAX_PICKUP_PREVIEW_BYTES)
                content = raw.decode("utf-8", "replace")
                truncated = True
            res = {"code": code, "type": "text", "is_encrypted": False,
                   "content": content, "size": row["size"], "truncated": truncated}
        else:
            info, deliverable, reason = _deliverable_entry(
                row["backend"], row["storage_key"], int(row["size"]), limited, include_b64
            )
            filename = meta.get("name", f"{code}.bin")
            if not deliverable:
                out = {
                    "ok": False, "error": reason, "consumed": False, "code": code,
                    "type": "file", "is_encrypted": False, "filename": filename,
                    "size": row["size"],
                    "message": (
                        "Not consumed: binary content would be lost. Retry with "
                        "include_binary_base64=true or pick up via pickup_url."
                        if reason == "needs_base64" else
                        "Not consumed: content exceeds the 4MiB MCP delivery cap. "
                        "Pick up via pickup_url."
                    ),
                }
                out.update(_share_urls(code))
                return _tool_result(out, is_error=True), None
            res = {"code": code, "type": "file", "is_encrypted": False,
                   "filename": filename, **info}
    except (StorageError, FileNotFoundError):
        return None, (502, "storage_error")

    # Content is in hand; only now consume one download.
    ok, downloads = _atomic_consume_download(code, row, ttl=1800)
    if not ok:
        return None, (404, "not_found")
    should_destroy = eff_cap > 0 and downloads >= eff_cap
    emit_webhook_event("share.picked", {"code": code, "kind": row["kind"], "downloads": downloads})
    res["consumed"] = True
    res["downloads"] = downloads
    if not should_destroy:
        res.update(_share_urls(code))
    else:
        res["pickup_url"] = _share_urls(code)["pickup_url"]
        if not delete_item(code):
            res["destroy_failed"] = True
    return _tool_result(res), None


def _call_create_drop_slot(args, is_admin=False):
    if get_setting("collect_enabled") != "1":
        return None, (403, "collect_disabled")
    if get_setting("uploads_enabled") != "1" and not is_admin:
        return None, (403, "uploads_disabled")
    title = _arg_str(args, "title").strip()[:120]
    if not title:
        return None, (400, "title is required")
    description = _arg_str(args, "description").strip()[:2000]
    max_files = _arg_int(args, "max_files", 10)
    expire_minutes = _arg_int(args, "expire_minutes", 60)
    if not (1 <= max_files <= 100) or not (1 <= expire_minutes <= 43200):
        return None, (400, "invalid params")
    raw_exts = args.get("allowed_exts")
    if raw_exts is not None and not isinstance(raw_exts, (str, list)):
        return None, (400, "invalid params")
    if isinstance(raw_exts, list) and any(not isinstance(x, str) for x in raw_exts):
        return None, (400, "invalid params")
    allowed_exts = _normalize_exts(raw_exts)
    manage_token = secrets.token_urlsafe(32)
    now = int(time.time())
    expires = now + expire_minutes * 60
    ip_hash = client_ip_hash()
    drop_code = None
    # M8: hourly count + insert in one BEGIN IMMEDIATE transaction.
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        recent = conn.execute(
            "SELECT COUNT(*) AS c FROM collect_boxes WHERE ip_hash = ? AND created >= ?",
            (ip_hash, now - 3600),
        ).fetchone()["c"]
        if recent >= 30:
            return None, (429, "rate_limited")
        for _ in range(200):
            cand = "".join(secrets.choice(CODE_ALPHABET) for _ in range(pickup_code_length()))
            if not code_in_use(conn, cand):
                drop_code = cand
                break
        if drop_code is None:
            return None, (429, "rate_limited")
        conn.execute(
            "INSERT INTO collect_boxes "
            "(drop_code, manage_token_hash, title, description, max_files, max_file_size, "
            "allowed_exts, created, expires, is_closed, ip_hash) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (drop_code, hash_token(manage_token), title, description, max_files, 0,
             json.dumps(allowed_exts), now, expires, 0, ip_hash),
        )
    base = request.url_root.rstrip("/")
    return _tool_result(
        {"drop_code": drop_code, "manage_token": manage_token,
         "drop_url": f"{base}/#collect/{drop_code}", "expires_at": expires}
    ), None


def _call_check_drop_slot(args):
    wait = _arg_int(args, "wait_seconds", 0)
    if wait and wait > 0:
        if not _drop_slot_sem.acquire(blocking=False):
            return None, (429, "too_many_long_polls")
        try:
            return _check_drop_slot_inner(args)
        finally:
            _drop_slot_sem.release()
    return _check_drop_slot_inner(args)


def _check_drop_slot_inner(args):
    if get_setting("collect_enabled") != "1":
        return None, (403, "collect_disabled")  # M13
    manage_token = _arg_str(args, "manage_token").strip()
    if not manage_token:
        return None, (400, "manage_token is required")
    wait_seconds = _arg_int(args, "wait_seconds", 0)
    if not (0 <= wait_seconds <= 25):
        return None, (400, "wait_seconds out of range")
    th = hash_token(manage_token)
    deadline = time.monotonic() + wait_seconds

    while True:
        if get_setting("collect_enabled") != "1":
            return None, (403, "collect_disabled")
        with db() as conn:
            box = conn.execute(
                "SELECT * FROM collect_boxes WHERE manage_token_hash = ?", (th,)
            ).fetchone()
            if not box:
                return None, (404, "drop_slot_not_found")
            if box["expires"] <= int(time.time()):
                return None, (410, "drop_slot_expired")  # M13: no content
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
            "id": s["id"], "kind": s["kind"], "filename": s["filename"],
            "size": s["size"], "sender_note": s["sender_note"], "created": s["created"],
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
        {"drop_code": box["drop_code"], "title": box["title"],
         "is_closed": bool(box["is_closed"]), "submitted_count": len(out_subs),
         "submissions": out_subs}
    ), None


def _call_create_upload_ticket(args):
    filename = sanitize_filename(_arg_str(args, "filename", "upload.bin") or "upload.bin")
    expires_in = _resolve_expires_in(args)
    burn, max_dl = _burn_and_max_downloads(args)
    max_size = _arg_int(args, "max_size", 0)
    if max_size is None or max_size < 0:
        return None, (400, "max_size out of range")
    ticket = secrets.token_urlsafe(24)
    ip_hash = client_ip_hash()
    now = int(time.time())
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        active = conn.execute(
            "SELECT COUNT(*) AS c FROM mcp_tickets WHERE used = 0 AND expires > ?", (now,)
        ).fetchone()["c"]
        if active >= 200:
            return None, (429, "rate_limited")
        mine = conn.execute(
            "SELECT COUNT(*) AS c FROM mcp_tickets "
            "WHERE used = 0 AND expires > ? AND ip_hash = ?", (now, ip_hash),
        ).fetchone()["c"]
        if mine >= MAX_TICKETS_PER_IP:
            return None, (429, "rate_limited")
        conn.execute("DELETE FROM mcp_tickets WHERE expires <= ? OR used = 1", (now,))
        conn.execute(
            "INSERT INTO mcp_tickets (ticket, filename, expires_in, max_downloads, burn, created, expires, used, max_size, ip_hash) "
            "VALUES (?,?,?,?,?,?,?,0,?,?)",
            (hash_token(ticket), filename, expires_in, max_dl, 1 if burn else 0,
             now, now + TICKET_TTL_SECONDS, max_size, ip_hash),
        )
    base = request.url_root.rstrip("/")
    return _tool_result(
        {"ticket": ticket, "upload_url": f"{base}/mcp/upload/{ticket}",
         "method": "PUT", "expires_at": now + TICKET_TTL_SECONDS}
    ), None


@mcp_bp.route("/mcp", methods=["POST"])
def mcp_endpoint():
    if get_setting("mcp_enabled") != "1":
        return jsonify({"error": "mcp_disabled"}), 403
    if not _validate_origin():
        return jsonify({"error": "cross_site_forbidden"}), 403

    is_admin = is_admin_authenticated()
    require_token = (get_setting("mcp_require_token") == "1") or (get_setting("uploads_enabled") != "1")
    if require_token and not has_scope("mcp"):  # scoped mcp token ok; admin exemptions stay admin-only
        return jsonify({"error": "unauthorized"}), 401

    if (request.content_length or 0) > MAX_MCP_BODY_BYTES:
        return jsonify({"error": "payload_too_large"}), 413
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        return jsonify(_jsonrpc_error(None, -32600, "Invalid JSON-RPC request")), 400

    req_id = payload.get("id")
    if req_id is not None and (isinstance(req_id, bool) or not isinstance(req_id, (str, int))):
        return jsonify(_jsonrpc_error(None, -32600, "Invalid JSON-RPC id")), 400
    has_id = "id" in payload and req_id is not None
    method = payload.get("method", "")
    if not isinstance(method, str):
        return jsonify(_jsonrpc_error(req_id, -32600, "method must be a string")), 400
    params = payload.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return jsonify(_jsonrpc_error(req_id, -32602, "params must be an object")), 400

    # MCP 2.0 Streamable HTTP (2025-03-26): JSON-RPC notifications return 202 Accepted with empty body
    if not has_id and method.startswith("notifications/"):
        return ("", 202)
    if method == "notifications/initialized":
        return ("", 202) if not has_id else jsonify(_jsonrpc_result(req_id, {}))
    if method == "initialize":
        return jsonify(
            _jsonrpc_result(
                req_id,
                {"protocolVersion": MCP_PROTOCOL_VERSION,
                 "capabilities": {"tools": {}},
                 "serverInfo": {"name": "filecodebox", "version": APP_VERSION}},
            )
        )
    if method == "ping":
        return jsonify(_jsonrpc_result(req_id, {}))
    if method == "tools/list":
        return jsonify(_jsonrpc_result(req_id, {"tools": _tool_definitions()}))
    if method != "tools/call":
        return jsonify(_jsonrpc_error(req_id, -32601, f"Unknown method: {method}")), 400

    tool_name = params.get("name", "")
    if not isinstance(tool_name, str):
        return jsonify(_jsonrpc_error(req_id, -32602, "tool name must be a string")), 400
    tool_args = params.get("arguments")
    if tool_args is None:
        tool_args = {}
    if not isinstance(tool_args, dict):
        return jsonify(_jsonrpc_error(req_id, -32602, "arguments must be an object")), 400

    try:
        if tool_name == "share_text":
            res, err = _call_share_text(tool_args, is_admin)
        elif tool_name == "share_file":
            res, err = _call_share_file(tool_args, is_admin)
        elif tool_name == "share_parcel":
            res, err = _call_share_parcel(tool_args, is_admin)
        elif tool_name == "pickup_code":
            res, err = _call_pickup_code(tool_args)
        elif tool_name == "create_drop_slot":
            res, err = _call_create_drop_slot(tool_args, is_admin)
        elif tool_name == "check_drop_slot":
            res, err = _call_check_drop_slot(tool_args)
        elif tool_name == "create_upload_ticket":
            res, err = _call_create_upload_ticket(tool_args)
        else:
            return jsonify(_jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")), 400
    except _BadArg as exc:
        return jsonify(_jsonrpc_error(req_id, -32602, str(exc))), 400

    if err:
        http_status, msg = err
        return jsonify(_jsonrpc_error(req_id, -32000, msg)), http_status
    return jsonify(_jsonrpc_result(req_id, res))


@mcp_bp.route("/mcp/upload/<ticket>", methods=["PUT"])
def mcp_ticket_upload(ticket):
    """Single-use streaming PUT upload authorized solely by the issued ticket.

    L15: the ticket is claimed only after the body spooled and passed
    validation; empty/oversize/over-limit PUTs leave it usable. Two
    concurrent PUTs may both spool, but only one wins the atomic claim."""
    if get_setting("mcp_enabled") != "1":
        return jsonify({"error": "mcp_disabled"}), 403
    now = int(time.time())
    ticket_hash = hash_token(ticket)
    with db() as conn:
        row = conn.execute(
            "SELECT * FROM mcp_tickets WHERE ticket = ? AND used = 0 AND expires > ?",
            (ticket_hash, now),
        ).fetchone()
    if not row:
        return jsonify({"error": "invalid_or_expired_ticket"}), 404

    max_bytes = min(effective_max_bytes(), effective_single_bytes())
    if row["max_size"]:
        max_bytes = min(max_bytes, int(row["max_size"]))
    if (request.content_length or 0) > max_bytes:
        return jsonify({"error": "too_large"}), 413
    if request.content_length:
        # Pre-spool disk/quota check so a doomed PUT never churns tmp.
        pre_err = plain_upload_limits_error(
            "file", request.content_length, client_ip_hash(),
            is_admin=is_admin_authenticated(), bypass_upload_toggle=True,
        )
        if pre_err:
            return pre_err
    tmp = os.path.join(paths.tmp_dir, "mcpt-" + secrets.token_hex(8) + ".part")
    size = 0
    claimed = False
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
        # Validation passed: atomically claim the ticket now.
        with db() as conn:
            cur = conn.execute(
                "UPDATE mcp_tickets SET used = 1 WHERE ticket = ? AND used = 0 AND expires > ?",
                (ticket_hash, int(time.time())),
            )
            claimed = cur.rowcount == 1
        if not claimed:
            return jsonify({"error": "invalid_or_expired_ticket"}), 404
        filename = row["filename"]
        mime = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        code = new_code()
        res = _store_and_insert(
            tmp, code, "file", size, int(row["expires_in"]), bool(row["burn"]), 0,
            client_ip_hash(), max_downloads=int(row["max_downloads"] or 0),
            encrypted=0, meta={"name": filename, "mime": mime, "source": "mcp-ticket"},
        )
        out = {"code": code, "filename": filename, "size": size,
               "expires_at": res["expires_at"]}
        out.update(_share_urls(code))
        return jsonify(out)
    except (StorageError, sqlite3.IntegrityError) as exc:
        if claimed:
            # Store failed after claim: hand the ticket back for a retry.
            with db() as conn:
                conn.execute(
                    "UPDATE mcp_tickets SET used = 0 WHERE ticket = ? AND used = 1",
                    (ticket_hash,),
                )
        if isinstance(exc, StorageError):
            return storage_error_response(exc)
        return jsonify({"error": "storage_error"}), 502
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
