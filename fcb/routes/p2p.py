# -*- coding: utf-8 -*-
"""Multi-worker safe WebRTC P2P signaling blueprint (SSE + authenticated POST via SQLite WAL).

Security notes (bug-audit 2026-12-28):
- H1: the fallback_code (which embeds the E2EE secret) is only ever sent to
  the already-paired receiver: via its SSE stream, or on join when the
  caller proves possession of the receiver_token. A third party who merely
  knows the 6-char room code learns only that the room fell back.
- M10: TURN credentials live in the admin-only ``p2p_ice_servers`` setting
  and are issued only in create/join responses (never via /api/config).
  Plain ``stun:``/``turn:`` URL strings stay supported; a URL carrying
  userinfo (``turn:user:pass@host``) is converted to the structured
  RTCIceServer shape instead of leaking the raw credentialed URL.
- L24: concurrent SSE streams are capped per room and per IP with an
  in-process registry. Tickets stay reusable within their 120s TTL, but
  the number of live streams they can hold open is bounded. The registry
  is per-process: with N workers the effective cap is N x the values here.
- SSE thread-pool protection (second audit, item 2): each stream pins a
  gunicorn thread, so besides the per-room/per-IP caps there is a global
  per-process cap (FCB_SSE_MAX_GLOBAL, default 12) sized to leave
  headroom in the Dockerfile's 40 threads/worker for normal requests and
  the healthcheck, and a single stream is ended cleanly after
  FCB_SSE_MAX_STREAM_SECONDS (default 240s, below gunicorn --timeout)
  with an ``event: reconnect`` frame. The frontend then reconnects with
  a FRESH ticket (the 120s ticket would be expired by then, so plain
  EventSource auto-reconnect could never succeed) resuming from the
  last event id via ``after=``. If you change --threads, keep
  FCB_SSE_MAX_GLOBAL comfortably below it.
"""
import hmac
import inspect
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.parse

from flask import Blueprint, Response, jsonify, request, stream_with_context

from fcb.config import ABS_MAX_BYTES, CODE_ALPHABET
from fcb.db import code_in_use, db, get_setting, pickup_code_length
from fcb.security import (
    client_ip_hash,
    hash_token,
    is_admin_authenticated,
    issue_scoped_token,
    pickup_blocked,
    pickup_failed,
    pickup_succeeded,
    sanitize_filename,
    turnstile_error,
    verify_scoped_token,
)

try:  # core contract (fcb.security.json_dict); fallback keeps merge order free
    from fcb.security import json_dict
except ImportError:  # pragma: no cover
    def json_dict():
        data = request.get_json(silent=True)
        if data is None:
            return {}
        return data if isinstance(data, dict) else None


# M1: pickup failure buckets are namespaced so p2p probing cannot lock
# collect/inbox/item codes (and vice versa). Adapt to the core signature.
_PICKUP_NS = "namespace" in inspect.signature(pickup_blocked).parameters


def _pickup_blocked(code):
    return pickup_blocked(code, namespace="p2p") if _PICKUP_NS else pickup_blocked(code)


def _pickup_failed(code):
    if _PICKUP_NS:
        pickup_failed(code, namespace="p2p")
    else:
        pickup_failed(code)


def _pickup_succeeded(code):
    if _PICKUP_NS:
        pickup_succeeded(code, namespace="p2p")
    else:
        pickup_succeeded(code)

p2p_bp = Blueprint("p2p", __name__)

MAX_ACTIVE_ROOMS = 300
MAX_ROOMS_PER_IP = 20
ROOM_TTL_SECONDS = 600
MAX_FILES_PER_ROOM = 50
MAX_SIGNAL_BYTES = 32 * 1024
MAX_SIGNALS_PER_ROOM = 200
VALID_SIGNAL_TYPES = {"offer", "answer", "ice", "done", "reject"}
MAX_ICE_SERVERS = 10
MAX_SSE_PER_ROOM = 4
MAX_SSE_PER_IP = 8


def _env_int(name, default, lo, hi):
    try:
        return max(lo, min(hi, int(os.environ.get(name, "") or default)))
    except (TypeError, ValueError):
        return default


# Global per-process SSE cap: must stay below the gunicorn --threads
# count (Dockerfile: 16) so signaling can never starve uploads/pickup/
# healthcheck. Per-process: N workers => N x this many streams total,
# but each worker still keeps (threads - cap) threads free.
MAX_SSE_GLOBAL = _env_int("FCB_SSE_MAX_GLOBAL", 12, 1, 10000)
# Single-stream lifetime cap, below gunicorn --timeout: the
# server ends the stream with an `event: reconnect` frame and the
# client reconnects with a fresh ticket + after=<last id>.
SSE_MAX_STREAM_SECONDS = _env_int("FCB_SSE_MAX_STREAM_SECONDS", 240, 5, 1700)

_ICE_URL_RE = re.compile(
    r"^(stun|stuns|turn|turns):"
    r"(?:([^@\s/:]+)(?::([^@\s/]*))?@)?"  # optional userinfo (converted, never echoed raw)
    r"([A-Za-z0-9.\-_]+|\[[0-9A-Fa-f:]+\])"  # host
    r"(?::(\d{1,5}))?"  # optional port
    r"(\?transport=(?:udp|tcp))?$",
    re.IGNORECASE,
)


def _parse_ice_url(url):
    """Parse one stun:/turn: URL into an RTCIceServer dict, or None.

    Userinfo credentials are lifted into username/credential fields; the
    returned ``urls`` value never contains them (M10)."""
    if not isinstance(url, str):
        return None
    m = _ICE_URL_RE.match(url.strip())
    if not m:
        return None
    scheme, user, password, host, port, query = m.groups()
    if port and not (1 <= int(port) <= 65535):
        return None
    clean = scheme.lower() + ":" + host
    if port:
        clean += ":" + port
    if query:
        clean += query.lower()
    entry = {"urls": clean}
    if user:
        entry["username"] = urllib.parse.unquote(user)
        if password:
            entry["credential"] = urllib.parse.unquote(password)
    return entry


def _ice_entry(item):
    """Normalize one stored ICE entry (URL string or structured dict)."""
    if isinstance(item, str):
        return _parse_ice_url(item)
    if isinstance(item, dict):
        urls = item.get("urls")
        if isinstance(urls, str):
            urls = [urls]
        if not isinstance(urls, list) or not urls or len(urls) > MAX_ICE_SERVERS:
            return None
        parsed = [_parse_ice_url(u) for u in urls]
        if any(p is None for p in parsed):
            return None
        username = item.get("username")
        credential = item.get("credential")
        for v in (username, credential):
            if v is not None and (not isinstance(v, str) or not v or len(v) > 256
                                  or any(ord(c) < 32 for c in v)):
                return None
        # Credentials embedded in a URL win over (absent) structured fields.
        username = username or next((p["username"] for p in parsed if "username" in p), None)
        credential = credential or next((p["credential"] for p in parsed if "credential" in p), None)
        clean_urls = [p["urls"] for p in parsed]
        entry = {"urls": clean_urls[0] if len(clean_urls) == 1 else clean_urls}
        if username:
            entry["username"] = username
        if credential:
            entry["credential"] = credential
        return entry
    return None


def _ice_servers():
    """ICE servers for create/join responses only (M10).

    The ``p2p_ice_servers`` setting is either the legacy comma/newline
    separated URL list or a JSON list of strings / {urls, username,
    credential} objects (written by admin settings validation)."""
    raw = (get_setting("p2p_ice_servers") or "").strip()
    if not raw:
        return []
    items = None
    if raw.startswith("["):
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = None
        if isinstance(parsed, list):
            items = parsed
    if items is None:
        items = re.split(r"[,\n]", raw)
    out = []
    for item in items:
        entry = _ice_entry(item.strip() if isinstance(item, str) else item)
        if entry and entry not in out:
            out.append(entry)
        if len(out) >= MAX_ICE_SERVERS:
            break
    return out


def _ice_policy():
    """Force-relay policy; fail closed if relay is on but no TURN exists
    (admin save validation prevents this, belt-and-braces at issuance)."""
    if get_setting("p2p_force_relay") != "1":
        return "all"
    servers = _ice_servers()
    urls = []
    for e in servers:
        u = e.get("urls")
        urls.extend(u if isinstance(u, list) else [u])
    if not any(isinstance(u, str) and u.startswith(("turn:", "turns:")) for u in urls):
        return None
    return "relay"


def _get_token():
    # Header only: ?token= leaks into logs/history. SSE uses a short-lived
    # scoped ticket from /events-ticket instead of the room token.
    return (request.headers.get("X-P2P-Token") or "").strip()


def _verify_role(room, raw_token):
    if not raw_token:
        return None
    th = hash_token(raw_token)
    if hmac.compare_digest(th, room["sender_token_hash"]):
        return "sender"
    if room["receiver_token_hash"] and hmac.compare_digest(th, room["receiver_token_hash"]):
        return "receiver"
    return None


def _push_signal(conn, code, target_role, payload):
    conn.execute(
        "INSERT INTO p2p_signals (room_code, target_role, payload_json, created) VALUES (?,?,?,?)",
        (code, target_role, json.dumps(payload, ensure_ascii=False), int(time.time())),
    )


@p2p_bp.route("/api/p2p/room", methods=["POST"])
def create_p2p_room():
    if get_setting("p2p_enabled") != "1":
        return jsonify({"error": "p2p_disabled"}), 403
    admin = is_admin_authenticated()
    if get_setting("uploads_enabled") != "1" and not admin:
        return jsonify({"error": "uploads_disabled"}), 403
    data = json_dict()
    if data is None:
        return jsonify({"error": "bad_json"}), 400
    for field in ("cf_turnstile_response", "upload_ticket"):
        if field in data and not isinstance(data[field], str):
            return jsonify({"error": "bad_params"}), 400
    if not admin:
        err = turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
        if err:
            return err
    raw_files = data.get("files")
    if not isinstance(raw_files, list) or not (1 <= len(raw_files) <= MAX_FILES_PER_ROOM):
        return jsonify({"error": "bad_files"}), 400

    from fcb.config import strict_int

    clean_files = []
    total_size = 0
    for f in raw_files:
        if not isinstance(f, dict):
            return jsonify({"error": "bad_files"}), 400
        if "name" in f and not isinstance(f["name"], str):
            return jsonify({"error": "bad_files"}), 400
        if "type" in f and not isinstance(f["type"], str):
            return jsonify({"error": "bad_files"}), 400
        sz = strict_int(f.get("size", 0))
        if sz is None or sz < 0 or sz > ABS_MAX_BYTES:
            return jsonify({"error": "bad_files"}), 400
        clean_files.append(
            {
                "name": sanitize_filename(f.get("name") or "file"),
                "size": sz,
                "type": (f.get("type") or "application/octet-stream")[:128],
            }
        )
        total_size += sz

    ice_policy = _ice_policy()
    if ice_policy is None:
        return jsonify({"error": "force_relay_requires_turn"}), 503
    now = int(time.time())
    ip_hash = client_ip_hash()
    sender_token = secrets.token_urlsafe(32)
    expires = now + ROOM_TTL_SECONDS
    code = None
    # M8: quota count + room insert in one BEGIN IMMEDIATE transaction so
    # concurrent creates cannot all pass the check before any insert lands.
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM p2p_rooms WHERE expires <= ? OR state = 'closed'", (now,))
        active = conn.execute("SELECT COUNT(*) AS c FROM p2p_rooms").fetchone()["c"]
        if active >= MAX_ACTIVE_ROOMS:
            return jsonify({"error": "p2p_busy"}), 503
        if not admin:
            ip_active = conn.execute(
                "SELECT COUNT(*) AS c FROM p2p_rooms WHERE ip_hash = ?", (ip_hash,)
            ).fetchone()["c"]
            if ip_active >= MAX_ROOMS_PER_IP:
                return jsonify({"error": "rate_limited"}), 429
        for _ in range(200):
            cand = "".join(secrets.choice(CODE_ALPHABET) for _ in range(pickup_code_length()))
            if not code_in_use(conn, cand):
                code = cand
                break
        if code is None:
            return jsonify({"error": "p2p_busy"}), 503
        conn.execute(
            "INSERT INTO p2p_rooms "
            "(code, sender_token_hash, files_json, total_size, state, created, expires, ip_hash, ice_policy) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (
                code,
                hash_token(sender_token),
                json.dumps(clean_files, ensure_ascii=False),
                total_size,
                "waiting",
                now,
                expires,
                ip_hash,
                ice_policy,
            ),
        )
    return jsonify(
        {
            "code": code,
            "sender_token": sender_token,
            "files": clean_files,
            "total_size": total_size,
            "ice_servers": _ice_servers(),
            "ice_transport_policy": ice_policy,
            "expires": expires,
        }
    )


def _join_fail(code, outcome):
    _pickup_failed(code)
    if outcome == "not_found":
        return jsonify({"error": "not_found"}), 404
    return jsonify({"error": "room_already_paired"}), 409


@p2p_bp.route("/api/p2p/room/<code>/join", methods=["POST"])
def join_p2p_room(code):
    if get_setting("p2p_enabled") != "1":
        return jsonify({"error": "p2p_disabled"}), 403
    if json_dict() is None:
        return jsonify({"error": "bad_json"}), 400
    code = code.strip().upper()
    if _pickup_blocked(code):
        return jsonify({"error": "too_many_attempts"}), 429
    now = int(time.time())
    receiver_token = secrets.token_urlsafe(32)
    outcome = None
    fallback = None
    ice_policy = "all"
    files = []
    total_size = 0
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        room = conn.execute("SELECT * FROM p2p_rooms WHERE code = ?", (code,)).fetchone()
        if not room or room["expires"] <= now or room["state"] == "closed":
            outcome = "not_found"
        elif room["state"] == "fallback":
            # H1: fallback_code embeds the E2EE secret. Only the paired
            # receiver (proving its receiver_token) may retrieve it here;
            # everyone else learns only that the room fell back. The paired
            # receiver normally gets it via SSE and never needs this path.
            if _verify_role(room, _get_token()) == "receiver":
                fallback = {
                    "code": code,
                    "state": "fallback",
                    "fallback_code": room["fallback_code"],
                    "files": json.loads(room["files_json"] or "[]"),
                    "total_size": room["total_size"],
                }
            else:
                outcome = "fallback"
        else:
            # Atomic pairing guard so two receivers cannot hijack the same room
            cur = conn.execute(
                "UPDATE p2p_rooms SET receiver_token_hash = ?, state = 'paired', expires = ? "
                "WHERE code = ? AND state = 'waiting' AND receiver_token_hash IS NULL",
                (hash_token(receiver_token), now + ROOM_TTL_SECONDS, code),
            )
            if cur.rowcount == 0:
                outcome = "paired"
            else:
                _push_signal(conn, code, "sender", {"type": "peer_joined"})
                files = json.loads(room["files_json"] or "[]")
                total_size = room["total_size"]
                try:
                    ice_policy = room["ice_policy"] or "all"
                except (IndexError, KeyError):
                    ice_policy = "all"
    if outcome == "fallback":
        # Not a pickup failure: the code exists, and counting it would let
        # a third party lock out the legitimate receiver (M1).
        return jsonify({"error": "room_fallback", "code": code, "state": "fallback"}), 409
    if outcome:
        return _join_fail(code, outcome)
    if fallback:
        return jsonify(fallback)
    _pickup_succeeded(code)
    return jsonify(
        {
            "code": code,
            "state": "paired",
            "receiver_token": receiver_token,
            "files": files,
            "total_size": total_size,
            "ice_servers": _ice_servers(),
            "ice_transport_policy": ice_policy if ice_policy in ("all", "relay") else "all",
        }
    )


def _p2p_disabled():
    """M20: disabling P2P blocks existing rooms too, not just create/join."""
    if get_setting("p2p_enabled") != "1":
        return jsonify({"error": "p2p_disabled"}), 403
    return None


@p2p_bp.route("/api/p2p/room/<code>/signal", methods=["POST"])
def post_p2p_signal(code):
    err = _p2p_disabled()
    if err:
        return err
    code = code.strip().upper()
    raw = request.get_data(cache=True)
    if len(raw) > MAX_SIGNAL_BYTES:
        return jsonify({"error": "signal_too_large"}), 413
    data = json_dict()
    if data is None or not isinstance(data.get("type"), str):
        return jsonify({"error": "bad_signal_type"}), 400
    sig_type = data["type"].strip().lower()
    if sig_type not in VALID_SIGNAL_TYPES:
        return jsonify({"error": "bad_signal_type"}), 400
    token = _get_token()
    now = int(time.time())
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        room = conn.execute("SELECT * FROM p2p_rooms WHERE code = ?", (code,)).fetchone()
        if not room or room["expires"] <= now or room["state"] == "closed":
            return jsonify({"error": "not_found"}), 404
        role = _verify_role(room, token)
        if not role:
            return jsonify({"error": "forbidden"}), 403
        target = "receiver" if role == "sender" else "sender"
        payload = {"type": sig_type, "data": data.get("data")}
        cur = conn.execute(
            "UPDATE p2p_rooms SET signal_count = signal_count + 1, "
            "expires = MIN(?, created + 3600) WHERE code = ? AND signal_count < ?",
            (now + ROOM_TTL_SECONDS, code, MAX_SIGNALS_PER_ROOM),
        )
        if cur.rowcount == 0:
            return jsonify({"error": "signal_limit"}), 429
        _push_signal(conn, code, target, payload)
    return jsonify({"ok": True})


@p2p_bp.route("/api/p2p/room/<code>/fallback", methods=["POST"])
def p2p_fallback(code):
    err = _p2p_disabled()
    if err:
        return err
    code = code.strip().upper()
    data = json_dict()
    if data is None or not isinstance(data.get("fallback_code"), str):
        return jsonify({"error": "bad_fallback_code"}), 400
    raw_fb = data["fallback_code"].strip()
    m_fb = re.fullmatch(r"([A-Za-z0-9]{6})(\.[A-Za-z0-9_-]{1,64})?", raw_fb)
    # Code part is case-insensitive; the secret part is not.
    fallback_code = (m_fb.group(1).upper() + (m_fb.group(2) or "")) if m_fb else ""
    if not m_fb:
        return jsonify({"error": "bad_fallback_code"}), 400
    token = _get_token()
    now = int(time.time())
    with db() as conn:
        room = conn.execute("SELECT * FROM p2p_rooms WHERE code = ?", (code,)).fetchone()
        if not room or room["expires"] <= now or room["state"] == "closed":
            return jsonify({"error": "not_found"}), 404
        if _verify_role(room, token) != "sender":
            return jsonify({"error": "forbidden"}), 403
        cur = conn.execute(
            "UPDATE p2p_rooms SET state = 'fallback', fallback_code = ?, "
            "expires = MIN(expires, ?) "
            "WHERE code = ? AND state IN ('waiting', 'paired')",
            (fallback_code, now + 600, code),
        )
        if cur.rowcount == 0:
            return jsonify({"error": "room_closed"}), 409
        _push_signal(conn, code, "receiver", {"type": "fallback", "fallback_code": fallback_code})
    return jsonify({"ok": True, "fallback_code": fallback_code})


@p2p_bp.route("/api/p2p/room/<code>", methods=["DELETE"])
def close_p2p_room(code):
    # Deliberately not gated on p2p_enabled (M20): closing a room is
    # cleanup, and must stay possible after the feature is switched off.
    code = code.strip().upper()
    token = _get_token()
    with db() as conn:
        room = conn.execute("SELECT * FROM p2p_rooms WHERE code = ?", (code,)).fetchone()
        if not room:
            return jsonify({"ok": True})
        if not _verify_role(room, token):
            return jsonify({"error": "forbidden"}), 403
        cur = conn.execute(
            "UPDATE p2p_rooms SET state = 'closed' WHERE code = ? AND state != 'closed'",
            (code,),
        )
        if cur.rowcount:
            _push_signal(conn, code, "sender", {"type": "closed"})
            _push_signal(conn, code, "receiver", {"type": "closed"})
    return jsonify({"ok": True})


@p2p_bp.route("/api/p2p/room/<code>/events-ticket", methods=["POST"])
def p2p_events_ticket(code):
    """Exchange the room token (header) for a 120s SSE ticket so the
    long-lived room token never appears in a URL."""
    err = _p2p_disabled()
    if err:
        return err
    if json_dict() is None:
        return jsonify({"error": "bad_json"}), 400
    code = code.strip().upper()
    token = _get_token()
    now = int(time.time())
    with db() as conn:
        room = conn.execute("SELECT * FROM p2p_rooms WHERE code = ?", (code,)).fetchone()
    if not room or room["expires"] <= now or room["state"] == "closed":
        return jsonify({"error": "not_found"}), 404
    role = _verify_role(room, token)
    if not role:
        return jsonify({"error": "forbidden"}), 403
    return jsonify({"ticket": issue_scoped_token("p2p-events", code + ":" + role, ttl=120)})


# L24: in-process SSE connection registry (per-worker; see module docstring).
_sse_lock = threading.Lock()
_sse_by_room = {}
_sse_by_ip = {}
_sse_total = 0


def _sse_acquire(code, ip_hash):
    global _sse_total
    with _sse_lock:
        if _sse_total >= MAX_SSE_GLOBAL:
            return False
        if _sse_by_room.get(code, 0) >= MAX_SSE_PER_ROOM:
            return False
        if _sse_by_ip.get(ip_hash, 0) >= MAX_SSE_PER_IP:
            return False
        _sse_total += 1
        _sse_by_room[code] = _sse_by_room.get(code, 0) + 1
        _sse_by_ip[ip_hash] = _sse_by_ip.get(ip_hash, 0) + 1
        return True


def _sse_release(code, ip_hash):
    global _sse_total
    with _sse_lock:
        if _sse_total > 0:
            _sse_total -= 1
        for table, key in ((_sse_by_room, code), (_sse_by_ip, ip_hash)):
            left = table.get(key, 0) - 1
            if left > 0:
                table[key] = left
            else:
                table.pop(key, None)


@p2p_bp.route("/api/p2p/room/<code>/events")
def p2p_events(code):
    err = _p2p_disabled()
    if err:
        return err
    code = code.strip().upper()
    token = _get_token()
    once = request.args.get("once") == "1"
    try:
        last_id = int(request.headers.get("Last-Event-ID") or request.args.get("after") or 0)
    except ValueError:
        last_id = 0

    now = int(time.time())
    with db() as conn:
        room = conn.execute("SELECT * FROM p2p_rooms WHERE code = ?", (code,)).fetchone()
        if not room or room["expires"] <= now or room["state"] == "closed":
            return jsonify({"error": "not_found"}), 404
        role = _verify_role(room, token)
        if not role:
            ticket = (request.args.get("ticket") or "").strip()
            for cand in ("sender", "receiver"):
                if verify_scoped_token("p2p-events", code + ":" + cand, ticket):
                    role = cand
                    break
        if not role:
            return jsonify({"error": "forbidden"}), 403

    ip_hash = client_ip_hash()
    if not _sse_acquire(code, ip_hash):
        return jsonify({"error": "too_many_streams"}), 429
    released = []

    def _release_once():
        if not released:
            released.append(True)
            _sse_release(code, ip_hash)

    def stream():
        nonlocal last_id
        started = time.monotonic()
        last_ping = started
        try:
            yield f"event: ready\ndata: {json.dumps({'role': role})}\n\n"
            while True:
                try:
                    with db() as conn:
                        rows = conn.execute(
                            "SELECT id, payload_json FROM p2p_signals "
                            "WHERE room_code = ? AND target_role = ? AND id > ? ORDER BY id ASC LIMIT 50",
                            (code, role, last_id),
                        ).fetchall()
                        room_row = conn.execute(
                            "SELECT state, expires FROM p2p_rooms WHERE code = ?", (code,)
                        ).fetchone()
                        enabled = conn.execute(
                            "SELECT value FROM settings WHERE key = 'p2p_enabled'"
                        ).fetchone()
                except sqlite3.OperationalError:
                    return

                for r in rows:
                    last_id = r["id"]
                    yield f"id: {last_id}\ndata: {r['payload_json']}\n\n"
                    try:
                        ev = json.loads(r["payload_json"])
                        if ev.get("type") in ("closed", "fallback"):
                            return
                    except Exception:
                        pass

                if once:
                    return
                # Thread-pool protection: end the stream cleanly before
                # gunicorn's worker timeout; the client reconnects with
                # a fresh ticket resuming from last_id (after=). A plain
                # close would make EventSource retry the same URL whose
                # 120s ticket has expired, so signal it explicitly.
                if time.monotonic() - started >= SSE_MAX_STREAM_SECONDS:
                    yield ("event: reconnect\n"
                           f"data: {json.dumps({'type': 'reconnect', 'after': last_id})}\n\n")
                    return
                # M20: an admin disabling P2P also terminates live streams.
                if enabled is not None and enabled[0] != "1":
                    yield f"data: {json.dumps({'type': 'closed'})}\n\n"
                    return
                if not room_row or room_row["state"] == "closed" or room_row["expires"] <= int(time.time()):
                    yield f"data: {json.dumps({'type': 'closed'})}\n\n"
                    return

                if time.monotonic() - last_ping >= 15.0:
                    last_ping = time.monotonic()
                    yield ": keepalive\n\n"
                time.sleep(0.15)
        finally:
            _release_once()

    resp = Response(
        stream_with_context(stream()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-store",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )
    # Also release if the client disconnects before the generator starts
    # (its finally would never run); _release_once prevents double-count.
    resp.call_on_close(_release_once)
    return resp
