# -*- coding: utf-8 -*-
"""Event webhooks with SSRF/DNS protection, no-redirect delivery, and HMAC-SHA256 signatures."""
import hashlib
import hmac
import http.client
import json
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from fcb.config import WEBHOOK_EVENTS, WEBHOOK_FORMATS
from fcb.db import get_setting
from fcb.security import validate_outbound_url

_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="fcb-webhook")


def detect_webhook_format(url, configured="auto"):
    fmt = (configured or "auto").strip().lower()
    if fmt in WEBHOOK_FORMATS and fmt != "auto":
        return fmt
    lower = (url or "").lower()
    if "open.feishu.cn" in lower or "open.larksuite.com" in lower:
        return "feishu"
    if "oapi.dingtalk.com" in lower:
        return "dingtalk"
    if "api.day.app" in lower or "/bark" in lower:
        return "bark"
    return "json"


def _event_summary(event, data):
    code = data.get("code") or data.get("drop_code") or ""
    kind = data.get("kind") or "item"
    size = data.get("size")
    size_str = f" ({size} B)" if isinstance(size, int) and size > 0 else ""
    if event == "share.created":
        return "FileCodeBox: New Share", f"Code: {code} | Type: {kind}{size_str}"
    if event == "share.picked":
        dl = data.get("downloads", "")
        return "FileCodeBox: Item Picked Up", f"Code: {code} | Type: {kind} | Pickups: {dl}"
    if event == "collect.submitted":
        title = data.get("title") or ""
        return "FileCodeBox: Collect Submission", f"Box: {code} ({title}) | Size: {size or 0} B"
    return "FileCodeBox: Webhook Test", f"Event: {event} | Code: {code or 'TEST'}"


def format_webhook_payload(event, data, fmt="json"):
    """Build webhook body (strictly metadata only — never plaintext content or visitor IPs)."""
    ts = int(time.time())
    title, text = _event_summary(event, data)
    if fmt == "feishu":
        return {
            "msg_type": "text",
            "content": {"text": f"{title}\n{text}"},
        }
    if fmt == "dingtalk":
        return {
            "msgtype": "text",
            "text": {"content": f"{title}\n{text}"},
        }
    if fmt == "bark":
        return {
            "title": title,
            "body": text,
            "group": "FileCodeBox",
        }
    return {
        "event": event,
        "timestamp": ts,
        "data": data,
    }


def sign_payload(secret, body_bytes):
    digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def send_webhook_once(url, event, data, *, fmt="auto", secret="", allow_private=False, timeout=8):
    """Synchronously deliver a single webhook without following HTTP redirects.

    Returns (ok: bool, status_code: int, message: str).
    """
    try:
        validated = validate_outbound_url(url, allow_private=allow_private, strict_dns=not allow_private)
    except ValueError as exc:
        return False, 0, str(exc)
    if not validated:
        return False, 0, "empty_url"

    resolved_fmt = detect_webhook_format(validated, fmt)
    body_obj = format_webhook_payload(event, data, resolved_fmt)
    body_bytes = json.dumps(body_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "FileCodeBox-Webhook/2.0",
        "X-FCB-Event": event,
    }
    if secret:
        headers["X-FCB-Signature"] = sign_payload(secret, body_bytes)

    parts = urllib.parse.urlsplit(validated)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    conn = None
    try:
        if parts.scheme.lower() == "https":
            conn = http.client.HTTPSConnection(parts.netloc, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(parts.netloc, timeout=timeout)
        conn.request("POST", path, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        resp_body = resp.read(512).decode("utf-8", "replace")
        # Never follow 3xx redirects (prevents redirect-to-internal SSRF)
        if 300 <= resp.status < 400:
            return False, resp.status, "redirect_blocked"
        ok = 200 <= resp.status < 300
        return ok, resp.status, ("ok" if ok else f"HTTP {resp.status}: {resp_body[:160]}")
    except Exception as exc:
        return False, 0, str(exc)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def emit_webhook_event(event, data):
    """Fire-and-forget webhook emission in background threadpool."""
    if event not in WEBHOOK_EVENTS:
        return
    if get_setting("webhook_enabled") != "1":
        return
    url = (get_setting("webhook_url") or "").strip()
    if not url:
        return
    enabled_events = {
        e.strip() for e in (get_setting("webhook_events") or "").split(",") if e.strip()
    }
    if enabled_events and event not in enabled_events:
        return
    fmt = get_setting("webhook_format") or "auto"
    secret = get_setting("webhook_secret") or ""
    allow_private = get_setting("webhook_allow_private") == "1"

    def _run():
        try:
            send_webhook_once(
                url, event, data, fmt=fmt, secret=secret, allow_private=allow_private
            )
        except Exception:
            pass

    _executor.submit(_run)
