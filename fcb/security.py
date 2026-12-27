# -*- coding: utf-8 -*-
"""Security helpers: trusted-proxy IP resolution, SSRF/DNS validation, Turnstile, auth, quotas."""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import time
import urllib.parse
import urllib.request

from flask import current_app, jsonify, request, session

from fcb.config import CODE_ALPHABET, local_day_start, paths
from fcb.db import code_in_use, db, effective_max_bytes, get_setting, needs_setup, setting_int

_DENIED_HOST_SUFFIXES = (
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
    ".corp",
    ".localhost",
)


def load_or_create_secret_key():
    path = os.path.join(paths.data_dir, "secret_key")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            key = fh.read().strip()
            if key:
                return key
    key = secrets.token_hex(32)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(key)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


# ---- Trusted proxy IP resolution ------------------------------------------ #
def _trusted_proxy_networks():
    raw = (get_setting("trusted_proxies") or "").strip()
    if not raw:
        raw = (os.environ.get("TRUSTED_PROXIES") or "").strip()
    if not raw:
        return []
    nets = []
    for item in raw.split(","):
        token = item.strip()
        if not token:
            continue
        if token == "*":
            return ["*"]
        try:
            nets.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            continue
    return nets


def _is_trusted_proxy(host):
    nets = _trusted_proxy_networks()
    if not nets:
        return False
    if nets == ["*"]:
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(addr in net for net in nets)


def get_client_ip():
    """Return real client IP without blindly trusting spoofable proxy headers.

    X-Forwarded-For / X-Real-IP are only honored when request.remote_addr is
    in `trusted_proxies` (DB setting or TRUSTED_PROXIES env).
    """
    remote = (request.remote_addr or "unknown").strip()
    if not _is_trusted_proxy(remote):
        return remote

    xff = (request.headers.get("X-Forwarded-For") or "").strip()
    if xff:
        chain = [p.strip() for p in xff.split(",") if p.strip()]
        for candidate in reversed(chain):
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                return remote
            if not _is_trusted_proxy(candidate):
                return candidate
        if chain:
            return chain[0]

    xri = (request.headers.get("X-Real-IP") or "").strip()
    if xri:
        try:
            ipaddress.ip_address(xri)
            return xri
        except ValueError:
            return remote
    return remote


def client_ip_hash():
    return hashlib.sha256(get_client_ip().encode("utf-8")).hexdigest()


# ---- Outbound SSRF / DNS protection --------------------------------------- #
def _ip_is_private_or_reserved(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def allow_private_storage_endpoints():
    if os.environ.get("ALLOW_PRIVATE_ENDPOINTS", "").strip() == "1":
        return True
    return get_setting("allow_private_endpoints") == "1"


def validate_outbound_host(host, *, allow_private=False, resolve_dns=True):
    """Validate hostname/IP against private, loopback, link-local and reserved ranges."""
    normalized = (host or "").strip().strip("[]").lower()
    if not normalized:
        raise ValueError("missing_host")
    if allow_private:
        return normalized
    if normalized == "localhost" or normalized.endswith(_DENIED_HOST_SUFFIXES):
        raise ValueError("private_host_denied")
    if _ip_is_private_or_reserved(normalized):
        raise ValueError("private_ip_denied")
    if not resolve_dns:
        return normalized
    try:
        infos = socket.getaddrinfo(normalized, None)
    except (socket.gaierror, UnicodeError, OSError):
        # For storage config edits before DNS is reachable, allow unresolved public hostnames
        # unless caller strictly requires DNS resolution (webhooks do!).
        return normalized
    for info in infos:
        ip_str = str(info[4][0])
        if _ip_is_private_or_reserved(ip_str):
            raise ValueError("private_ip_denied")
    return normalized


def resolve_and_validate_outbound_url(url, *, allow_private=False, strict_dns=False):
    """Validate an http(s) URL against SSRF and return (validated_url, pinned_ip_or_None).

    When strict_dns=True (used by webhooks), resolves DNS once, rejects any private/reserved
    result, and returns the verified IP so callers can pin the TCP socket and eliminate
    DNS rebinding TOCTOU windows.
    """
    raw = (url or "").strip()
    if not raw:
        return "", None
    if any(ch.isspace() for ch in raw):
        raise ValueError("invalid_url")
    parts = urllib.parse.urlsplit(raw)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("bad_scheme")
    if not parts.hostname:
        raise ValueError("missing_host")
    if parts.username is not None or parts.password is not None:
        raise ValueError("credentials_not_allowed")
    try:
        _ = parts.port
    except ValueError:
        raise ValueError("bad_port")

    host = parts.hostname.strip("[]").lower()
    if strict_dns and not allow_private:
        if host == "localhost" or host.endswith(_DENIED_HOST_SUFFIXES):
            raise ValueError("private_host_denied")
        try:
            ip = ipaddress.ip_address(host)
            if _ip_is_private_or_reserved(str(ip)):
                raise ValueError("private_ip_denied")
            return raw, str(ip)
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(host, parts.port or (443 if parts.scheme.lower() == "https" else 80), type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError, OSError):
            raise ValueError("dns_resolution_failed")
        if not infos:
            raise ValueError("dns_resolution_failed")
        pinned = None
        for info in infos:
            ip_str = str(info[4][0])
            if _ip_is_private_or_reserved(ip_str):
                raise ValueError("private_ip_denied")
            if pinned is None:
                pinned = ip_str
        return raw, pinned

    validate_outbound_host(parts.hostname, allow_private=allow_private, resolve_dns=True)
    return raw, None


def validate_outbound_url(url, *, allow_private=False, strict_dns=False):
    """Validate an http(s) URL against SSRF."""
    validated, _pinned = resolve_and_validate_outbound_url(
        url, allow_private=allow_private, strict_dns=strict_dns
    )
    return validated


def validate_safe_ui_url(url):
    """Validate optional UI image/link URL (empty, relative /path, or http(s)://)."""
    raw = (url or "").strip()
    if not raw:
        return ""
    if any(ord(c) < 32 or c.isspace() or c in "\"'<>" for c in raw):
        raise ValueError("invalid_url")
    if raw.startswith("/"):
        if raw.startswith("//"):
            raise ValueError("invalid_url")
        return raw
    parts = urllib.parse.urlsplit(raw)
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        raise ValueError("bad_scheme")
    return raw


def validate_public_domain(domain):
    """Validate optional S3 custom download domain (hostname or http(s)://host[:port][/path])."""
    raw = (domain or "").strip().rstrip("/")
    if not raw:
        return ""
    if any(ord(c) < 32 or c.isspace() or c in "\"'<>" for c in raw):
        raise ValueError("invalid_domain")
    candidate = raw if "://" in raw else ("https://" + raw)
    parts = urllib.parse.urlsplit(candidate)
    if (
        parts.scheme.lower() not in ("http", "https")
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
    ):
        raise ValueError("invalid_domain")
    try:
        _ = parts.port
    except ValueError:
        raise ValueError("invalid_domain")
    return raw


# ---- Signed tickets & download tokens ------------------------------------- #
def _secret_bytes():
    sk = current_app.secret_key
    return sk if isinstance(sk, bytes) else str(sk).encode("utf-8")


def issue_upload_ticket():
    exp = int(time.time()) + 600
    msg = f"up.{client_ip_hash()}.{exp}".encode("utf-8")
    sig = hmac.new(_secret_bytes(), msg, hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def verify_upload_ticket(ticket):
    try:
        exp_s, sig = str(ticket).split(".", 1)
        exp = int(exp_s)
    except Exception:
        return False
    if exp < int(time.time()):
        return False
    msg = f"up.{client_ip_hash()}.{exp}".encode("utf-8")
    want = hmac.new(_secret_bytes(), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, want)


def issue_download_token(code, ttl=3600):
    exp = int(time.time()) + int(ttl)
    msg = f"dl.{code.upper()}.{exp}".encode("utf-8")
    sig = hmac.new(_secret_bytes(), msg, hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def verify_download_token(code, token):
    try:
        exp_s, sig = str(token).split(".", 1)
        exp = int(exp_s)
    except Exception:
        return False
    if exp < int(time.time()):
        return False
    msg = f"dl.{code.upper()}.{exp}".encode("utf-8")
    want = hmac.new(_secret_bytes(), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, want)


# ---- Turnstile human check ------------------------------------------------ #
def turnstile_error(token, ticket=""):
    if ticket and verify_upload_ticket(ticket):
        return None
    site = get_setting("turnstile_site_key")
    secret = get_setting("turnstile_secret_key")
    if not site or not secret:
        return None
    if not token:
        return jsonify({"error": "captcha_required"}), 403
    try:
        body = urllib.parse.urlencode({"secret": secret, "response": token}).encode("utf-8")
        req = urllib.request.Request(
            "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            data=body,
            headers={"User-Agent": "filecodebox"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            ok = json.loads(resp.read().decode("utf-8")).get("success") is True
    except Exception:
        ok = False
    if not ok:
        return jsonify({"error": "captcha_failed"}), 403
    return None


# ---- Upload quotas & code validation -------------------------------------- #
def validate_requested_code(requested_code):
    if len(requested_code) != 6 or any(c not in CODE_ALPHABET for c in requested_code):
        return jsonify({"error": "bad_code"}), 400
    with db() as conn:
        if code_in_use(conn, requested_code):
            return jsonify({"error": "code_taken"}), 409
    return None


def disk_guard_error(total_size, already_on_disk=0):
    if not total_size or get_setting("default_backend") != "local":
        return None
    reserve_gb = setting_int("min_free_disk_gb", 15)
    if reserve_gb <= 0:
        return None
    try:
        free = shutil.disk_usage(paths.data_dir).free
    except OSError:
        return None
    if free + already_on_disk - total_size < reserve_gb * 1024 ** 3:
        return jsonify({"error": "disk_full"}), 429
    return None


def limits_error(kind, total_size, ip_hash, already_on_disk=0, bypass_upload_toggle=False):
    if not bypass_upload_toggle and get_setting("uploads_enabled") != "1":
        return jsonify({"error": "uploads_disabled"}), 403
    max_bytes = effective_max_bytes()
    if kind == "text":
        max_bytes = min(max_bytes, setting_int("max_text_chars", 200000) * 3 + 4096)
    if total_size is not None and total_size > max_bytes:
        return jsonify({"error": "too_large"}), 413
    with db() as conn:
        max_total = setting_int("max_items_total", 0)
        if max_total > 0:
            total = conn.execute("SELECT COUNT(*) AS c FROM items").fetchone()["c"]
            if total >= max_total:
                return jsonify({"error": "storage_full"}), 429
        per_day = setting_int("max_uploads_per_ip_day", 0)
        if per_day > 0:
            day_start = local_day_start()
            cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM items WHERE ip_hash = ? AND created >= ?",
                (ip_hash, day_start),
            ).fetchone()["c"]
            if cnt >= per_day:
                return jsonify({"error": "rate_limited"}), 429
        cap_mb = setting_int("max_bytes_per_ip_day_mb", 0)
        if cap_mb > 0 and total_size:
            used = conn.execute(
                "SELECT COALESCE(SUM(size),0) AS s FROM items WHERE ip_hash = ? AND created >= ?",
                (ip_hash, local_day_start()),
            ).fetchone()["s"]
            if used + total_size > cap_mb * 1024 * 1024:
                return jsonify({"error": "ip_bytes_limited"}), 429
    return disk_guard_error(total_size, already_on_disk)


# ---- Pickup brute-force protection ---------------------------------------- #
def pickup_blocked():
    cutoff = int(time.time()) - 60
    with db() as conn:
        c = conn.execute(
            "SELECT COUNT(*) AS c FROM pickup_fails WHERE ip_hash = ? AND ts >= ?",
            (client_ip_hash(), cutoff),
        ).fetchone()["c"]
    return c >= 10


def pickup_failed():
    with db() as conn:
        conn.execute(
            "INSERT INTO pickup_fails (ip_hash, ts) VALUES (?, ?)",
            (client_ip_hash(), int(time.time())),
        )


# ---- Admin session & Bearer token auth ------------------------------------ #
def hash_token(raw_token):
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def verify_admin_bearer():
    auth = (request.headers.get("Authorization") or "").strip()
    if not auth.lower().startswith("bearer "):
        return False
    token = auth[7:].strip()
    stored_hash = get_setting("admin_api_token_hash")
    if not token or not stored_hash:
        return False
    return hmac.compare_digest(hash_token(token), stored_hash)


def is_admin_authenticated():
    if session.get("admin"):
        return True
    return verify_admin_bearer()


def admin_required(fn):
    def wrapper(*args, **kwargs):
        if needs_setup():
            return jsonify({"error": "setup_required"}), 428
        if not is_admin_authenticated():
            return jsonify({"error": "unauthorized"}), 401
        if (
            fn.__name__ != "admin_password"
            and session.get("admin")
            and get_setting("admin_must_change_password") == "1"
        ):
            return jsonify({"error": "password_change_required"}), 403
        return fn(*args, **kwargs)

    wrapper.__name__ = fn.__name__
    return wrapper


def sanitize_filename(name):
    leaf = str(name or "file").rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    clean = re.sub(r'[\x00-\x1f<>:"/\\|?*]+', "_", leaf).strip(" .")
    return clean[:200] or "file"


def build_content_disposition(filename):
    safe = sanitize_filename(filename)
    ascii_name = re.sub(r"[^\x20-\x7E]", "_", safe).replace('"', "_").replace("\\", "_") or "download"
    encoded = urllib.parse.quote(safe, safe="")
    return f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{encoded}'
