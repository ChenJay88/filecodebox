# -*- coding: utf-8 -*-
"""Security helpers: trusted-proxy IP resolution, SSRF/DNS validation, Turnstile, auth, quotas."""
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import socket
import time
import urllib.parse
import urllib.request

from flask import current_app, g, jsonify, request, session

from fcb.config import CODE_ALPHABET, local_day_start, paths
from fcb.db import (
    code_in_use,
    db,
    release_code_reservation,
    reserve_code,
    effective_max_bytes,
    get_setting,
    needs_setup,
    pickup_code_length,
    set_settings,
    setting_int,
)

_log = logging.getLogger("filecodebox")

_DENIED_HOST_SUFFIXES = (
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
    ".corp",
    ".localhost",
)


def load_or_create_secret_key():
    """Read the persisted secret key, creating it atomically on first boot.

    L5: the old exists-check + plain write raced across workers starting
    together -- each could generate a different key and overwrite the
    others, invalidating sessions/tickets minted by the losers. Creation
    now happens under an exclusive file lock (and O_EXCL-style 0600
    creation), and readers take the same lock, so every worker observes
    exactly one key. An empty/torn file left by a crashed first boot is
    repaired under the lock instead of being trusted."""
    path = os.path.join(paths.data_dir, "secret_key")
    os.makedirs(paths.data_dir, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
        except (ImportError, OSError):
            fcntl = None
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        os.lseek(fd, 0, os.SEEK_SET)
        existing = os.read(fd, 4096).decode("utf-8", "replace").strip()
        if existing:
            return existing
        key = secrets.token_hex(32)
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        os.write(fd, key.encode("utf-8"))
        os.fsync(fd)
        return key
    finally:
        os.close(fd)  # closing releases the flock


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


def _is_trusted_proxy(host, nets=None):
    if nets is None:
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


# L3: an attacker behind a trusted proxy could send an 8KB X-Forwarded-For
# and force a trusted-proxy DB lookup per candidate. The networks are now
# loaded once per resolution and only the rightmost entries are examined
# (real chains are a handful of hops; entries left of the first untrusted
# hop are client-spoofable anyway and never consulted).
_XFF_MAX_CHAIN = 32


def get_client_ip():
    """Return real client IP without blindly trusting spoofable proxy headers.

    X-Forwarded-For / X-Real-IP are only honored when request.remote_addr is
    in `trusted_proxies` (DB setting or TRUSTED_PROXIES env).
    """
    remote = (request.remote_addr or "unknown").strip()
    nets = _trusted_proxy_networks()
    if not _is_trusted_proxy(remote, nets):
        return remote

    xff = (request.headers.get("X-Forwarded-For") or "").strip()
    if xff:
        chain = [p.strip() for p in xff.split(",") if p.strip()][-_XFF_MAX_CHAIN:]
        if nets == ["*"]:
            # "*" trusts the adjacent proxy only: the rightmost entry is
            # the one it appended; anything left of it is client-spoofable.
            try:
                ipaddress.ip_address(chain[-1])
                return chain[-1]
            except (ValueError, IndexError):
                return remote
        for candidate in reversed(chain):
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                return remote
            if not _is_trusted_proxy(candidate, nets):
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


def json_dict():
    """Parse the request body as a JSON object (L1).

    Returns {} for an empty/absent/non-JSON body (form posts, no body),
    the dict for a JSON object, and None when a JSON body is present but
    is not an object (list/string/number/malformed) so routes can answer
    400 instead of crashing on data.get(...). Never raises."""
    try:
        raw = request.get_data(cache=True) or b""
    except Exception:
        return {}
    text = raw.decode("utf-8", "replace").strip()
    if not text:
        return {}
    looks_json = text[0] in '{["' or text[0].isdigit() or text[0] == "-" or \
        text.startswith(("true", "false", "null"))
    is_json_ct = "json" in (request.mimetype or "")
    if not looks_json and not is_json_ct:
        return {}
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


# ---- Outbound SSRF / DNS protection --------------------------------------- #
# Ranges ipaddress still calls "global" but which must never be dialed as
# an outbound endpoint: 6to4 relay anycast (deprecated, report M11).
_DENIED_IP_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in ("192.88.99.0/24", "fec0::/10", "2001:20::/28")
)


def _ip_is_private_or_reserved(ip_str):
    """True unless `ip_str` is a plain globally-routable unicast address.

    M11: the old flag list missed CGNAT 100.64.0.0/10 (is_private is False
    there, and it contains cloud metadata addresses such as
    100.100.100.200). Requiring is_global covers CGNAT, documentation,
    benchmarking and other special-purpose ranges in one check.
    IPv4-mapped IPv6 addresses are unwrapped first so ::ffff:8.8.8.8 is
    judged as 8.8.8.8 (and ::ffff:127.0.0.1 as loopback)."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    if any(ip in net for net in _DENIED_IP_NETWORKS if ip.version == net.version):
        return True
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or getattr(ip, "is_site_local", False)
    )


def allow_private_storage_endpoints():
    if os.environ.get("ALLOW_PRIVATE_ENDPOINTS", "").strip() == "1":
        return True
    return get_setting("allow_private_endpoints") == "1"


def validate_outbound_host(host, *, allow_private=False, resolve_dns=True, strict_dns=False):
    """Validate hostname/IP against private, loopback, link-local and reserved ranges.

    With strict_dns=True (connection time, M11) a DNS failure is
    fail-closed; the default keeps config-time validation fail-open so an
    admin can save an endpoint whose DNS is not reachable yet."""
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
        if strict_dns:
            raise ValueError("dns_resolution_failed")
        # For storage config edits before DNS is reachable, allow unresolved public hostnames
        # unless caller strictly requires DNS resolution (webhooks do!).
        return normalized
    if strict_dns and not infos:
        raise ValueError("dns_resolution_failed")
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
        except ValueError:
            ip = None
        if ip is not None:
            if _ip_is_private_or_reserved(str(ip)):
                raise ValueError("private_ip_denied")
            mapped = getattr(ip, "ipv4_mapped", None)
            return raw, str(mapped if mapped is not None else ip)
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


def resolve_pinned_ip(host, port=None, *, allow_private=False):
    """Connection-time SSRF guard (M11): resolve `host` ONCE, fail closed
    on DNS errors, reject if ANY answer is non-global, and return one
    validated IP for the caller to pin its TCP connection to (eliminating
    the DNS-rebinding TOCTOU between validation and connect). Returns
    None when allow_private is set (operator explicitly opted into
    LAN/private endpoints; caller connects by hostname as before)."""
    normalized = (host or "").strip().strip("[]").lower()
    if not normalized:
        raise ValueError("missing_host")
    if allow_private:
        return None
    if normalized == "localhost" or normalized.endswith(_DENIED_HOST_SUFFIXES):
        raise ValueError("private_host_denied")
    try:
        ip = ipaddress.ip_address(normalized)
    except ValueError:
        ip = None
    if ip is not None:
        if _ip_is_private_or_reserved(str(ip)):
            raise ValueError("private_ip_denied")
        mapped = getattr(ip, "ipv4_mapped", None)
        return str(mapped if mapped is not None else ip)
    try:
        infos = socket.getaddrinfo(normalized, port, type=socket.SOCK_STREAM)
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
    return pinned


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
    # L27: browsers treat backslashes as slashes in URLs, so "/\evil.example"
    # is protocol-relative despite not starting with "//". Reject any
    # backslash outright (legitimate UI image URLs never need one).
    if any(ord(c) < 32 or c.isspace() or c in "\"'<>\\" for c in raw):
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
    if any(ord(c) < 32 or c.isspace() or c in "\"'<>\\" for c in raw):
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


TICKET_MAX_CHAIN = 50  # renewals per Turnstile solve; each ticket single-use


def issue_upload_ticket(chain=None):
    """Mint the next single-use ticket in a chain, or None past the cap.
    Default chain comes from g (set when a ticket/Turnstile was consumed)."""
    if chain is None:
        chain = getattr(g, "ticket_chain", 0) or 0
    if chain > TICKET_MAX_CHAIN:
        return None
    exp = int(time.time()) + 600
    nonce = secrets.token_hex(8)
    msg = f"{client_ip_hash()}.{exp}.{chain}.{nonce}".encode("utf-8")
    sig = hmac.new(_secret_bytes(), msg, hashlib.sha256).hexdigest()
    return f"{exp}.{chain}.{nonce}.{sig}"


def _ticket_consume(ticket):
    """Validate + burn a ticket. Returns its chain depth or None."""
    try:
        exp_s, chain_s, nonce, sig = str(ticket).split(".", 3)
        exp, chain = int(exp_s), int(chain_s)
    except Exception:
        return None
    if exp < int(time.time()) or chain > TICKET_MAX_CHAIN:
        return None
    msg = f"{client_ip_hash()}.{exp}.{chain}.{nonce}".encode("utf-8")
    want = hmac.new(_secret_bytes(), msg, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, want):
        return None
    digest = hashlib.sha256(str(ticket).encode("utf-8")).hexdigest()
    try:
        with db() as conn:
            conn.execute("DELETE FROM used_tickets WHERE exp < ?", (int(time.time()),))
            conn.execute(
                "INSERT INTO used_tickets (ticket_hash, exp) VALUES (?, ?)", (digest, exp)
            )
    except Exception:
        return None  # already used (PK conflict) or DB error: fail closed
    return chain


def verify_upload_ticket(ticket):
    """Legacy helper: consumes the ticket (single-use). Prefer turnstile_error."""
    return _ticket_consume(ticket) is not None


def storage_error_response(exc):
    """Unauthenticated callers get only the error code; detail goes to logs."""
    _log.warning("storage_error: %s", exc)
    return jsonify({"error": "storage_error"}), 502


def issue_scoped_token(scope, subject, ttl=300):
    """Short-lived HMAC ticket for header-less transports (SSE/download)."""
    exp = int(time.time()) + int(ttl)
    msg = f"{scope}.{subject}.{exp}".encode("utf-8")
    sig = hmac.new(_secret_bytes(), msg, hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def verify_scoped_token(scope, subject, token):
    try:
        exp_s, sig = str(token).split(".", 1)
        exp = int(exp_s)
    except Exception:
        return False
    if exp < int(time.time()):
        return False
    msg = f"{scope}.{subject}.{exp}".encode("utf-8")
    want = hmac.new(_secret_bytes(), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, want)


def item_instance_key(row):
    """Stable identity of one item instance (M3), from a sqlite Row or dict.

    Prefers the immutable instance_id column (trigger-filled at insert,
    see db.init_db); falls back to a hash of immutable-ish fields for rows
    selected without it / pre-migration rows. A later item reusing the
    same pickup code gets a different key, so an old download token
    cannot open it."""
    def _get(name):
        try:
            if isinstance(row, dict):
                return row.get(name)
            return row[name]
        except Exception:
            return None

    instance_id = _get("instance_id")
    if instance_id:
        return f"iid:{instance_id}"
    manifest = _get("files")
    try:
        entries = json.loads(manifest) if isinstance(manifest, str) else manifest
    except (ValueError, TypeError):
        entries = None
    if isinstance(entries, list):
        # Manifest identity without storage keys (keys rotate; names/sizes
        # are the item's content identity).
        manifest_sig = [
            [e.get("name"), e.get("size"), e.get("mime")]
            for e in entries if isinstance(e, dict)
        ]
    else:
        manifest_sig = manifest
    payload = json.dumps(
        [
            _get("code"), _get("created"), _get("expires"), _get("kind"),
            _get("size"), _get("storage_key"), _get("kdf"),
            _get("crypto_ver"), manifest_sig,
        ],
        ensure_ascii=False, sort_keys=True, default=str,
    )
    return "h:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def download_token_ttl(expires_at, ttl=1800):
    """Cap a download-token TTL at the item's remaining lifetime (L18).

    The burn/limited-download grace update uses MIN(expires, now+ttl+60),
    which does nothing when the item already expires sooner -- the token
    then outlives the object and the transfer dies mid-stream when
    cleanup deletes it. Issuers should pass ttl=download_token_ttl(row
    expires) so token validity never exceeds the object's lifetime."""
    try:
        remaining = int(expires_at) - int(time.time())
    except (TypeError, ValueError):
        return max(0, int(ttl))
    return max(0, min(int(ttl), remaining))


def _download_token_msg(code, exp, item_key):
    if item_key:
        digest = hashlib.sha256(str(item_key).encode("utf-8")).hexdigest()[:32]
        return f"dl2.{code.upper()}.{exp}.{digest}".encode("utf-8")
    return f"dl.{code.upper()}.{exp}".encode("utf-8")


def issue_download_token(code, ttl=3600, item_key=""):
    """Mint a download token. With item_key (see item_instance_key) the
    token is bound to that item instance (M3), not just the code."""
    exp = int(time.time()) + int(ttl)
    sig = hmac.new(
        _secret_bytes(), _download_token_msg(code, exp, item_key), hashlib.sha256
    ).hexdigest()
    return f"{exp}.{sig}"


def verify_download_token(code, token, item_key=None):
    """Verify a download token. When item_key is given, only tokens issued
    for exactly that instance verify -- legacy code-only tokens and tokens
    for a previous item with the same code are rejected (M3). Without
    item_key, only legacy code-only tokens verify (callers should pass
    item_key; instance-bound tokens deliberately do not verify without
    the instance they were bound to)."""
    try:
        exp_s, sig = str(token).split(".", 1)
        exp = int(exp_s)
    except Exception:
        return False
    if exp < int(time.time()):
        return False
    candidates = []
    if item_key:
        candidates.append(_download_token_msg(code, exp, item_key))
    else:
        candidates.append(_download_token_msg(code, exp, ""))
    return any(
        hmac.compare_digest(
            sig, hmac.new(_secret_bytes(), msg, hashlib.sha256).hexdigest()
        )
        for msg in candidates
    )


# ---- Turnstile human check ------------------------------------------------ #
def turnstile_error(token, ticket=""):
    """Cloudflare Turnstile human check. Disabled unless both keys are set.
    A valid single-use ticket substitutes for a fresh solve; either way
    g.ticket_chain is set so the response carries the next ticket."""
    if ticket:
        chain = _ticket_consume(ticket)
        if chain is not None:
            g.ticket_chain = chain + 1
            return None
    site = get_setting("turnstile_site_key")
    secret = get_setting("turnstile_secret_key")
    if not site or not secret:
        g.ticket_chain = getattr(g, "ticket_chain", 0) or 0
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
    g.ticket_chain = 0
    return None


# ---- Upload quotas & code validation -------------------------------------- #
def code_hash(code, namespace="item"):
    """Failure-bucket key for a code, namespaced by feature (M1): failures
    against a collect/p2p/inbox code must not lock out item pickup of the
    same string, and vice versa."""
    if not code:
        return None
    return hashlib.sha256(
        f"{namespace}\x00{(code or '').upper()}".encode("utf-8")
    ).hexdigest()


def validate_requested_code(requested_code, owner=None, reserve_ttl=None):
    """Occupancy check for a user-requested custom code. Callers must run
    Turnstile/ticket first (oracle).

    M1: a taken code is NOT recorded as a pickup failure -- otherwise
    anyone could lock a victim's code for all IPs by repeatedly asking to
    upload with it. Probing is still bounded by the caller's Turnstile /
    ticket requirement and upload quotas.

    M5: with owner + reserve_ttl, the code is atomically reserved for
    that owner (upload session) so it cannot be sniped during a long
    upload; the same owner re-validating (complete time) succeeds, a
    different owner gets code_taken. Returns None on success or a
    (response, status) error tuple, as before."""
    if not (pickup_code_length() <= len(requested_code) <= 10) or any(
        c not in CODE_ALPHABET for c in requested_code
    ):
        return jsonify({"error": "bad_code"}), 400
    if reserve_ttl and owner:
        if not reserve_code(requested_code, owner, reserve_ttl):
            return jsonify({"error": "code_taken"}), 409
        return None
    with db() as conn:
        taken = code_in_use(conn, requested_code, owner=owner)
    if taken:
        return jsonify({"error": "code_taken"}), 409
    return None


_tmp_usage_cache = {"ts": 0, "bytes": 0}


def tmp_usage_bytes():
    now = time.time()
    if now - _tmp_usage_cache["ts"] < 5:
        return _tmp_usage_cache["bytes"]
    total = 0
    try:
        for root, _dirs, files in os.walk(paths.tmp_dir):
            for name in files:
                try:
                    total += os.path.getsize(os.path.join(root, name))
                except OSError:
                    pass
    except OSError:
        pass
    _tmp_usage_cache.update(ts=now, bytes=total)
    return total


def session_type(meta):
    """Session kind, inferred for sessions created before the type field
    existed (in-flight across a deploy) so they still complete."""
    t = meta.get("type")
    if t in ("chunked", "chunked3", "direct", "direct3", "inbox"):
        return t
    if meta.get("inbox"):
        return "inbox"
    if meta.get("v3") or isinstance(meta.get("files"), list):
        return "direct3"
    if "sizes" in meta and "parts" in meta:
        return "chunked3"
    if "chunks" in meta:
        return "chunked"
    return "direct"


def inflight_sessions():
    """In-flight upload sessions (chunked dirs + direct/direct3/inbox meta
    files) with declared sizes, so quotas count work that has not landed
    in the items table yet."""
    out = []
    try:
        names = os.listdir(paths.tmp_dir)
    except OSError:
        return out
    for name in names:
        meta = None
        try:
            if (name.startswith("up-") or name.startswith("up3-")) and os.path.isdir(
                os.path.join(paths.tmp_dir, name)
            ):
                with open(os.path.join(paths.tmp_dir, name, "meta.json"), encoding="utf-8") as fh:
                    meta = json.load(fh)
            elif name.startswith("dup-") and name.endswith(".json"):
                with open(os.path.join(paths.tmp_dir, name), encoding="utf-8") as fh:
                    meta = json.load(fh)
        except (OSError, ValueError):
            continue
        if not isinstance(meta, dict):
            continue
        size = meta.get("total_size") or meta.get("size") or 0
        if not size and isinstance(meta.get("files"), list):
            size = sum(f.get("size", 0) for f in meta["files"] if isinstance(f, dict))
        try:
            size = int(size or 0)
        except (TypeError, ValueError):
            size = 0
        session_id = meta.get("session_id") or ""
        if not session_id:
            # Derive from the on-disk name: up-<id>/up3-<id>/dup-<id>.json
            stem = name[:-5] if name.endswith(".json") else name
            session_id = stem.split("-", 1)[1] if "-" in stem else stem
        out.append(
            {
                "ip_hash": meta.get("ip_hash", ""),
                "size": size,
                "inbox": meta.get("inbox", ""),
                "type": session_type(meta),
                "session_id": session_id,
                "name": name,
            }
        )
    return out


def disk_guard_error(total_size, already_on_disk=0, spool=True):
    """Disk/spool guard for every backend (not just local): chunked and
    spool uploads park ciphertext in tmp even when the final backend is
    S3, and anonymous uploads must not fill the shared host disk.
    spool=False (direct-to-S3) does not charge total_size against local
    disk, but still refuses when free space is already under the reserve."""
    reserve_gb = setting_int("min_free_disk_gb", 15)
    tmp_cap_gb = setting_int("max_tmp_gb", 50)
    if tmp_cap_gb > 0 and spool:
        if tmp_usage_bytes() + max(0, (total_size or 0) - already_on_disk) > tmp_cap_gb * 1024**3:
            return jsonify({"error": "disk_full"}), 429
    if reserve_gb <= 0:
        return None
    try:
        free = shutil.disk_usage(paths.data_dir).free
    except OSError:
        return None
    charge = (total_size or 0) if spool else 0
    if free + already_on_disk - charge < reserve_gb * 1024**3:
        return jsonify({"error": "disk_full"}), 429
    return None


def limits_error(
    kind,
    total_size,
    ip_hash,
    already_on_disk=0,
    bypass_upload_toggle=False,
    spool=True,
    exclude_inflight=0,
    exclude_session_id=None,
):
    """Shared quota checks for every upload path. In-flight sessions count
    toward item/IP/session caps; exclude_inflight=1 when re-checking at
    complete time for the session being completed."""
    if not bypass_upload_toggle and get_setting("uploads_enabled") != "1":
        return jsonify({"error": "uploads_disabled"}), 403
    max_bytes = effective_max_bytes()
    if kind == "text":
        max_bytes = min(max_bytes, setting_int("max_text_chars", 200000) * 3 + 4096)
    if total_size is not None and total_size > max_bytes:
        return jsonify({"error": "too_large"}), 413
    inflight = inflight_sessions()
    if exclude_session_id:
        # L4: exclude exactly the session being completed, not whichever
        # same-IP session happens to be first in the list.
        for i, sess in enumerate(inflight):
            if sess.get("session_id") == exclude_session_id:
                inflight = inflight[:i] + inflight[i + 1 :]
                break
    elif exclude_inflight and inflight:
        for i, sess in enumerate(inflight):
            if sess["ip_hash"] == ip_hash:
                inflight = inflight[:i] + inflight[i + 1 :]
                break
    max_sessions = setting_int("max_inflight_sessions", 200)
    if max_sessions > 0 and len(inflight) >= max_sessions:
        return jsonify({"error": "too_many_inflight"}), 429
    max_per_ip = setting_int("max_inflight_per_ip", 20)
    ip_inflight = [x for x in inflight if x["ip_hash"] == ip_hash]
    if max_per_ip > 0 and len(ip_inflight) >= max_per_ip:
        return jsonify({"error": "too_many_inflight"}), 429
    with db() as conn:
        max_total = setting_int("max_items_total", 0)
        if max_total > 0:
            total = conn.execute("SELECT COUNT(*) AS c FROM items").fetchone()["c"]
            if total + len(inflight) >= max_total:
                return jsonify({"error": "storage_full"}), 429
        per_day = setting_int("max_uploads_per_ip_day", 0)
        if per_day > 0:
            cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM items WHERE ip_hash = ? AND created >= ?",
                (ip_hash, local_day_start()),
            ).fetchone()["c"]
            if cnt + len(ip_inflight) >= per_day:
                return jsonify({"error": "rate_limited"}), 429
        cap_mb = setting_int("max_bytes_per_ip_day_mb", 0)
        if cap_mb > 0 and total_size:
            used = conn.execute(
                "SELECT COALESCE(SUM(size),0) AS s FROM items WHERE ip_hash = ? AND created >= ?",
                (ip_hash, local_day_start()),
            ).fetchone()["s"]
            declared = sum(x["size"] for x in ip_inflight)
            if used + declared + total_size > cap_mb * 1024 * 1024:
                return jsonify({"error": "ip_bytes_limited"}), 429
    return disk_guard_error(total_size, already_on_disk, spool=spool)


def plain_upload_limits_error(kind, total_size, ip_hash, is_admin=False, already_on_disk=0, bypass_upload_toggle=False, exclude_session_id=None):
    """CLI/MCP plaintext uploads bypass Turnstile, so they get their own
    non-zero per-IP daily caps on top of the shared limits (admin exempt
    from the plain caps, still bound by size/disk guards)."""
    err = limits_error(
        kind, total_size, ip_hash, already_on_disk=already_on_disk,
        bypass_upload_toggle=is_admin or bypass_upload_toggle,
        exclude_session_id=exclude_session_id,
    )
    if err or is_admin:
        return err
    per_day = setting_int("plain_max_uploads_per_ip_day", 100)
    cap_mb = setting_int("plain_max_bytes_per_ip_day_mb", 5120)
    if per_day <= 0 and cap_mb <= 0:
        return None
    with db() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS c, COALESCE(SUM(size),0) AS s FROM items "
            "WHERE ip_hash = ? AND created >= ? AND encrypted = 0",
            (ip_hash, local_day_start()),
        ).fetchone()
    if per_day > 0 and row["c"] >= per_day:
        return jsonify({"error": "rate_limited"}), 429
    if cap_mb > 0 and total_size and row["s"] + total_size > cap_mb * 1024 * 1024:
        return jsonify({"error": "ip_bytes_limited"}), 429
    return None


# ---- Pickup brute-force protection ---------------------------------------- #
def pickup_blocked(code=None, namespace="item"):
    """Brute-force guard tuned for shared relay IPs: primary lock per
    (namespace, code)+IP, per-(namespace, code) storm lock, high per-IP
    ceiling (the per-IP ceiling intentionally spans namespaces).
      same code+IP >=10/10min, same code >=20/10min,
      same IP >=60/1min or >=300/10min."""
    now = int(time.time())
    ip_hash = client_ip_hash()
    ch = code_hash(code, namespace) if code else None
    with db() as conn:
        if ch:
            pair = conn.execute(
                "SELECT COUNT(*) AS c FROM pickup_fails "
                "WHERE ip_hash = ? AND code_hash = ? AND ts >= ?",
                (ip_hash, ch, now - 600),
            ).fetchone()["c"]
            if pair >= 10:
                return True
            per_code = conn.execute(
                "SELECT COUNT(*) AS c FROM pickup_fails WHERE code_hash = ? AND ts >= ?",
                (ch, now - 600),
            ).fetchone()["c"]
            if per_code >= 20:
                return True
        per_ip_min = conn.execute(
            "SELECT COUNT(*) AS c FROM pickup_fails WHERE ip_hash = ? AND ts >= ?",
            (ip_hash, now - 60),
        ).fetchone()["c"]
        if per_ip_min >= 60:
            return True
        per_ip_10 = conn.execute(
            "SELECT COUNT(*) AS c FROM pickup_fails WHERE ip_hash = ? AND ts >= ?",
            (ip_hash, now - 600),
        ).fetchone()["c"]
        return per_ip_10 >= 300


def pickup_failed(code=None, namespace="item"):
    """Record a failed pickup attempt in the (namespace, code) bucket."""
    with db() as conn:
        try:
            conn.execute(
                "INSERT INTO pickup_fails (ip_hash, ts, code_hash, namespace) "
                "VALUES (?, ?, ?, ?)",
                (
                    client_ip_hash(),
                    int(time.time()),
                    code_hash(code, namespace) if code else None,
                    namespace,
                ),
            )
        except Exception:
            # Pre-namespace schema (init_db not run yet in this process).
            conn.execute(
                "INSERT INTO pickup_fails (ip_hash, ts, code_hash) VALUES (?, ?, ?)",
                (client_ip_hash(), int(time.time()), code_hash(code, namespace) if code else None),
            )


def pickup_succeeded(code, namespace="item"):
    if not code:
        return
    with db() as conn:
        conn.execute(
            "DELETE FROM pickup_fails WHERE ip_hash = ? AND code_hash = ?",
            (client_ip_hash(), code_hash(code, namespace)),
        )


# ---- Admin session & Bearer token auth ------------------------------------ #
def hash_token(raw_token):
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


TOKEN_SCOPES = ("admin", "mcp", "cli")


def _bearer_token():
    auth = (request.headers.get("Authorization") or "").strip()
    if not auth.lower().startswith("bearer "):
        return ""
    return auth[7:].strip()


def auth_principal():
    """Resolve the caller to {kind, token_id, scopes} (cached on g).

    Session cookie = full admin. Legacy single token (settings hash) =
    admin scope, kept for rollback compatibility. Scoped api_tokens rows
    carry only their granted scopes; expired/revoked rows never match.
    """
    cached = getattr(g, "_auth_principal", None)
    if cached is not None:
        return cached
    principal = {"kind": "anon", "token_id": None, "scopes": frozenset()}
    if admin_session_ok():
        principal = {"kind": "session", "token_id": None, "scopes": frozenset({"admin"})}
    else:
        raw = _bearer_token()
        if raw:
            digest = hash_token(raw)
            stored_hash = get_setting("admin_api_token_hash")
            if stored_hash and hmac.compare_digest(digest, stored_hash):
                principal = {"kind": "token", "token_id": "legacy",
                             "scopes": frozenset({"admin"})}
            else:
                try:
                    with db() as conn:
                        row = conn.execute(
                            "SELECT id, scopes, expires_at, revoked_at, last_used_at "
                            "FROM api_tokens WHERE token_hash = ?",
                            (digest,),
                        ).fetchone()
                        now = int(time.time())
                        if row and not row["revoked_at"] and (
                            not row["expires_at"] or row["expires_at"] > now
                        ):
                            scopes = frozenset(
                                s for s in (row["scopes"] or "").split(",")
                                if s in TOKEN_SCOPES
                            )
                            if scopes:
                                principal = {"kind": "token", "token_id": row["id"],
                                             "scopes": scopes}
                                # Throttled last-used (avoid a write per call).
                                if not row["last_used_at"] or now - row["last_used_at"] > 60:
                                    conn.execute(
                                        "UPDATE api_tokens SET last_used_at = ? WHERE id = ?",
                                        (now, row["id"]),
                                    )
                except Exception:
                    # Pre-scoped-token schema: legacy path above still works.
                    pass
            if principal["kind"] == "anon":
                _log.warning("auth.token_rejected path=%s", request.path)
    g._auth_principal = principal
    return principal


def has_scope(scope):
    scopes = auth_principal()["scopes"]
    return "admin" in scopes or scope in scopes


def verify_admin_bearer():
    return has_scope("admin") and auth_principal()["kind"] == "token"


def revoke_all_api_tokens():
    """Revoke legacy + scoped tokens (password change / rescue reset)."""
    set_settings({"admin_api_token_hash": ""})
    try:
        with db() as conn:
            conn.execute(
                "UPDATE api_tokens SET revoked_at = ? WHERE revoked_at IS NULL",
                (int(time.time()),),
            )
    except Exception:
        pass



def admin_epoch():
    return setting_int("admin_session_epoch", 0)


def bump_admin_epoch():
    epoch = admin_epoch() + 1
    set_settings({"admin_session_epoch": str(epoch)})
    return epoch


def admin_session_ok():
    return bool(session.get("admin")) and session.get("epoch") == admin_epoch()


def start_admin_session():
    session.clear()
    session["admin"] = True
    session["epoch"] = admin_epoch()
    session["csrf"] = secrets.token_hex(16)
    session.permanent = True
    return session["csrf"]


def is_admin_authenticated():
    return has_scope("admin")


def admin_required(fn):
    """Session must carry the current server-side epoch (logout/password
    change bump it, revoking every other session), and state-changing
    session requests must present the per-session CSRF token header.
    Bearer-token API calls are exempt from CSRF (no ambient cookie)."""

    def wrapper(*args, **kwargs):
        if needs_setup():
            return jsonify({"error": "setup_required"}), 428
        if not is_admin_authenticated():
            return jsonify({"error": "unauthorized"}), 401
        if admin_session_ok() and request.method in ("POST", "DELETE", "PUT", "PATCH"):
            token = request.headers.get("X-CSRF-Token", "")
            if not token or not hmac.compare_digest(token, session.get("csrf", "")):
                return jsonify({"error": "csrf_failed"}), 403
        if (
            fn.__name__ != "admin_password"
            and admin_session_ok()
            and get_setting("admin_must_change_password") == "1"
        ):
            return jsonify({"error": "password_change_required"}), 403
        return fn(*args, **kwargs)

    wrapper.__name__ = fn.__name__
    return wrapper


def sanitize_filename(name):
    leaf = str(name or "file").rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    clean = re.sub(r'[\x00-\x1f<>:"/\\|?*]+', "_", leaf).strip(" .")
    # Cap by UTF-8 bytes (not chars) so a 200-char CJK name stays within
    # common 255-byte filesystem component limits, preserving extension.
    if len(clean.encode("utf-8")) > 200:
        stem, dot, ext = clean.rpartition(".")
        if dot and stem and len(ext.encode("utf-8")) <= 32:
            budget = 200 - len(ext.encode("utf-8")) - 1
            clean = stem.encode("utf-8")[:budget].decode("utf-8", "ignore").rstrip(" .") + "." + ext
        else:
            clean = clean.encode("utf-8")[:200].decode("utf-8", "ignore").rstrip(" .")
    return clean or "file"


def build_content_disposition(filename):
    safe = sanitize_filename(filename)
    ascii_name = re.sub(r"[^\x20-\x7E]", "_", safe).replace('"', "_").replace("\\", "_") or "download"
    encoded = urllib.parse.quote(safe, safe="")
    return f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{encoded}'
