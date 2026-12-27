# -*- coding: utf-8 -*-
"""Event webhooks with SSRF/DNS protection, no-redirect delivery, and HMAC-SHA256 signatures."""
import hashlib
import hmac
import http.client
import json
import logging
import socket
import ssl
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from fcb.config import APP_VERSION, WEBHOOK_EVENTS, WEBHOOK_FORMATS
from fcb.db import get_setting
from fcb.security import resolve_and_validate_outbound_url

_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="fcb-webhook")
_log = logging.getLogger("filecodebox")
# Bounded queue: at most 64 pending deliveries; excess events are dropped
# (logged) instead of growing memory unboundedly under event floods.
_pending = threading.BoundedSemaphore(64)
MAX_DELIVERY_ATTEMPTS = 3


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


def _sanitize_event_data(data):
    """Never push pickup/drop codes (normal-mode code = decryption key)
    or user titles to webhook endpoints."""
    return {
        k: v for k, v in (data or {}).items()
        if k not in ("code", "drop_code", "title", "manage_token", "token")
    }


def _event_summary(event, data):
    kind = data.get("kind") or "item"
    size = data.get("size")
    size_str = f" ({size} B)" if isinstance(size, int) and size > 0 else ""
    if event == "share.created":
        return "FileCodeBox: New Share", f"Type: {kind}{size_str}"
    if event == "share.picked":
        dl = data.get("downloads", "")
        return "FileCodeBox: Item Picked Up", f"Type: {kind} | Pickups: {dl}"
    if event == "collect.submitted":
        return "FileCodeBox: Collect Submission", f"Size: {size or 0} B"
    return "FileCodeBox: Webhook Test", f"Event: {event}"


def format_webhook_payload(event, data, fmt="json"):
    """Build webhook body (strictly metadata only — never plaintext content or visitor IPs)."""
    data = _sanitize_event_data(data)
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


def sign_payload(secret, body_bytes, timestamp=None):
    """HMAC over "<timestamp>.<body>" so receivers can reject replays
    outside a freshness window. Timestamp travels in X-FCB-Timestamp."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    msg = str(ts).encode("utf-8") + b"." + body_bytes
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a pre-validated IP while preserving TLS SNI & cert verification."""

    def __init__(self, pinned_ip, port, server_hostname, timeout=8):
        super().__init__(
            pinned_ip,
            port=port,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
        self._sni_hostname = server_hostname

    def connect(self):
        sock = socket.create_connection((self.host, self.port), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_hostname)


def send_webhook_once(url, event, data, *, fmt="auto", secret="", allow_private=False, timeout=8):
    """Synchronously deliver a single webhook without following HTTP redirects.

    Pins TCP connections to the DNS-validated IP (with original Host header & TLS SNI)
    so DNS rebinding cannot redirect delivery to private addresses.
    Returns (ok: bool, status_code: int, message: str).
    """
    try:
        validated, pinned_ip = resolve_and_validate_outbound_url(
            url, allow_private=allow_private, strict_dns=not allow_private
        )
    except ValueError as exc:
        return False, 0, str(exc)
    if not validated:
        return False, 0, "empty_url"

    resolved_fmt = detect_webhook_format(validated, fmt)
    body_obj = format_webhook_payload(event, data, resolved_fmt)
    body_bytes = json.dumps(body_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    parts = urllib.parse.urlsplit(validated)
    headers = {
        "Host": parts.netloc,
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": f"FileCodeBox-Webhook/{APP_VERSION}",
        "X-FCB-Event": event,
    }
    if secret:
        ts = int(time.time())
        headers["X-FCB-Timestamp"] = str(ts)
        headers["X-FCB-Signature"] = sign_payload(secret, body_bytes, timestamp=ts)

    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    scheme = parts.scheme.lower()
    port = parts.port or (443 if scheme == "https" else 80)
    conn = None
    try:
        if scheme == "https":
            if pinned_ip:
                conn = _PinnedHTTPSConnection(pinned_ip, port, parts.hostname, timeout=timeout)
            else:
                conn = http.client.HTTPSConnection(parts.netloc, timeout=timeout)
        else:
            if pinned_ip:
                conn = http.client.HTTPConnection(pinned_ip, port=port, timeout=timeout)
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
    # L13: an empty event list means "send none", not "send all". This is
    # safe for untouched installs: the default setting value is the full
    # explicit list (config.DEFAULT_SETTINGS), and get_setting falls back
    # to that default when no row exists -- only an admin who deliberately
    # cleared the field has an empty stored value.
    if event not in enabled_events:
        return
    fmt = get_setting("webhook_format") or "auto"
    secret = get_setting("webhook_secret") or ""
    allow_private = get_setting("webhook_allow_private") == "1"

    if not _pending.acquire(blocking=False):
        _log.warning("webhook queue full, dropping %s event", event)
        return

    def _run():
        try:
            for attempt in range(MAX_DELIVERY_ATTEMPTS):
                try:
                    ok, _status, _msg = send_webhook_once(
                        url, event, data, fmt=fmt, secret=secret,
                        allow_private=allow_private,
                    )
                except Exception:
                    ok = False
                if ok:
                    return
                if attempt + 1 < MAX_DELIVERY_ATTEMPTS:
                    time.sleep(2 * (attempt + 1))
            _log.warning("webhook delivery failed after %d attempts: %s",
                         MAX_DELIVERY_ATTEMPTS, event)
        finally:
            _pending.release()

    try:
        _executor.submit(_run)
    except Exception:
        _pending.release()
