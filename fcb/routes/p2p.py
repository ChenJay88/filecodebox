# -*- coding: utf-8 -*-
"""Multi-worker safe WebRTC P2P signaling blueprint (SSE + authenticated POST via SQLite WAL)."""
import hmac
import json
import re
import secrets
import sqlite3
import time

from flask import Blueprint, Response, jsonify, request, stream_with_context

from fcb.db import db, get_setting, new_code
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

p2p_bp = Blueprint("p2p", __name__)

MAX_ACTIVE_ROOMS = 300
MAX_ROOMS_PER_IP = 20
ROOM_TTL_SECONDS = 600
MAX_FILES_PER_ROOM = 50
MAX_SIGNAL_BYTES = 32 * 1024
MAX_SIGNALS_PER_ROOM = 200
VALID_SIGNAL_TYPES = {"offer", "answer", "ice", "done", "reject"}


def _ice_servers():
    raw = get_setting("p2p_ice_servers") or ""
    out = []
    for item in raw.split(","):
        u = item.strip()
        if u.lower().startswith(("stun:", "stuns:", "turn:", "turns:")):
            out.append({"urls": u})
    return out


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
    if get_setting("uploads_enabled") != "1" and not is_admin_authenticated():
        return jsonify({"error": "uploads_disabled"}), 403
    data = request.get_json(silent=True) or {}
    if not is_admin_authenticated():
        err = turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
        if err:
            return err
    raw_files = data.get("files") or []
    if not isinstance(raw_files, list) or not (1 <= len(raw_files) <= MAX_FILES_PER_ROOM):
        return jsonify({"error": "bad_files"}), 400

    clean_files = []
    total_size = 0
    for f in raw_files:
        if not isinstance(f, dict):
            return jsonify({"error": "bad_files"}), 400
        from fcb.config import strict_int
        sz = strict_int(f.get("size", 0))
        if sz is None:
            return jsonify({"error": "bad_files"}), 400
        if sz < 0:
            return jsonify({"error": "bad_files"}), 400
        clean_files.append(
            {
                "name": sanitize_filename(f.get("name") or "file"),
                "size": sz,
                "type": str(f.get("type") or "application/octet-stream")[:128],
            }
        )
        total_size += sz

    now = int(time.time())
    ip_hash = client_ip_hash()
    with db() as conn:
        conn.execute("DELETE FROM p2p_rooms WHERE expires <= ? OR state = 'closed'", (now,))
        active = conn.execute("SELECT COUNT(*) AS c FROM p2p_rooms").fetchone()["c"]
        if active >= MAX_ACTIVE_ROOMS:
            return jsonify({"error": "p2p_busy"}), 503
        if not is_admin_authenticated():
            ip_active = conn.execute(
                "SELECT COUNT(*) AS c FROM p2p_rooms WHERE ip_hash = ?", (ip_hash,)
            ).fetchone()["c"]
            if ip_active >= MAX_ROOMS_PER_IP:
                return jsonify({"error": "rate_limited"}), 429

    code = new_code()
    sender_token = secrets.token_urlsafe(32)
    expires = now + ROOM_TTL_SECONDS
    with db() as conn:
        conn.execute(
            "INSERT INTO p2p_rooms "
            "(code, sender_token_hash, files_json, total_size, state, created, expires, ip_hash) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (
                code,
                hash_token(sender_token),
                json.dumps(clean_files, ensure_ascii=False),
                total_size,
                "waiting",
                now,
                expires,
                ip_hash,
            ),
        )
    return jsonify(
        {
            "code": code,
            "sender_token": sender_token,
            "files": clean_files,
            "total_size": total_size,
            "ice_servers": _ice_servers(),
            "expires": expires,
        }
    )


def _join_fail(code, outcome):
    pickup_failed(code)
    if outcome == "not_found":
        return jsonify({"error": "not_found"}), 404
    return jsonify({"error": "room_already_paired"}), 409


@p2p_bp.route("/api/p2p/room/<code>/join", methods=["POST"])
def join_p2p_room(code):
    if get_setting("p2p_enabled") != "1":
        return jsonify({"error": "p2p_disabled"}), 403
    code = code.strip().upper()
    if pickup_blocked(code):
        return jsonify({"error": "too_many_attempts"}), 429
    now = int(time.time())
    receiver_token = secrets.token_urlsafe(32)
    outcome = None
    fallback = None
    files = []
    total_size = 0
    with db() as conn:
        room = conn.execute("SELECT * FROM p2p_rooms WHERE code = ?", (code,)).fetchone()
        if not room or room["expires"] <= now or room["state"] == "closed":
            outcome = "not_found"
        elif room["state"] == "fallback":
            fallback = {
                "code": code,
                "state": "fallback",
                "fallback_code": room["fallback_code"],
                "files": json.loads(room["files_json"] or "[]"),
                "total_size": room["total_size"],
            }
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
    if outcome:
        return _join_fail(code, outcome)
    if fallback:
        return jsonify(fallback)
    pickup_succeeded(code)
    return jsonify(
        {
            "code": code,
            "state": "paired",
            "receiver_token": receiver_token,
            "files": files,
            "total_size": total_size,
            "ice_servers": _ice_servers(),
        }
    )


@p2p_bp.route("/api/p2p/room/<code>/signal", methods=["POST"])
def post_p2p_signal(code):
    code = code.strip().upper()
    raw = request.get_data(cache=True)
    if len(raw) > MAX_SIGNAL_BYTES:
        return jsonify({"error": "signal_too_large"}), 413
    data = request.get_json(silent=True) or {}
    sig_type = str(data.get("type") or "").strip().lower()
    if sig_type not in VALID_SIGNAL_TYPES:
        return jsonify({"error": "bad_signal_type"}), 400
    token = _get_token()
    now = int(time.time())
    with db() as conn:
        room = conn.execute("SELECT * FROM p2p_rooms WHERE code = ?", (code,)).fetchone()
        if not room or room["expires"] <= now or room["state"] == "closed":
            return jsonify({"error": "not_found"}), 404
        role = _verify_role(room, token)
        if not role:
            return jsonify({"error": "forbidden"}), 403
        if room["signal_count"] >= MAX_SIGNALS_PER_ROOM:
            return jsonify({"error": "signal_limit"}), 429
        target = "receiver" if role == "sender" else "sender"
        payload = {"type": sig_type, "data": data.get("data")}
        conn.execute(
            "UPDATE p2p_rooms SET signal_count = signal_count + 1, "
            "expires = MIN(?, created + 3600) WHERE code = ?",
            (now + ROOM_TTL_SECONDS, code),
        )
        _push_signal(conn, code, target, payload)
    return jsonify({"ok": True})


@p2p_bp.route("/api/p2p/room/<code>/fallback", methods=["POST"])
def p2p_fallback(code):
    code = code.strip().upper()
    data = request.get_json(silent=True) or {}
    raw_fb = str(data.get("fallback_code") or "").strip()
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
        conn.execute(
            "UPDATE p2p_rooms SET state = 'fallback', fallback_code = ? WHERE code = ?",
            (fallback_code, code),
        )
        _push_signal(conn, code, "receiver", {"type": "fallback", "fallback_code": fallback_code})
    return jsonify({"ok": True, "fallback_code": fallback_code})


@p2p_bp.route("/api/p2p/room/<code>", methods=["DELETE"])
def close_p2p_room(code):
    code = code.strip().upper()
    token = _get_token()
    with db() as conn:
        room = conn.execute("SELECT * FROM p2p_rooms WHERE code = ?", (code,)).fetchone()
        if not room:
            return jsonify({"ok": True})
        if not _verify_role(room, token):
            return jsonify({"error": "forbidden"}), 403
        conn.execute("UPDATE p2p_rooms SET state = 'closed' WHERE code = ?", (code,))
        _push_signal(conn, code, "sender", {"type": "closed"})
        _push_signal(conn, code, "receiver", {"type": "closed"})
    return jsonify({"ok": True})


@p2p_bp.route("/api/p2p/room/<code>/events-ticket", methods=["POST"])
def p2p_events_ticket(code):
    """Exchange the room token (header) for a 120s SSE ticket so the
    long-lived room token never appears in a URL."""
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


@p2p_bp.route("/api/p2p/room/<code>/events")
def p2p_events(code):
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

    def stream():
        nonlocal last_id
        last_ping = time.monotonic()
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
            if not room_row or room_row["state"] == "closed" or room_row["expires"] <= int(time.time()):
                yield f"data: {json.dumps({'type': 'closed'})}\n\n"
                return

            if time.monotonic() - last_ping >= 15.0:
                last_ping = time.monotonic()
                yield ": keepalive\n\n"
            time.sleep(0.15)

    return Response(
        stream_with_context(stream()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-store",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )
