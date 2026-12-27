# -*- coding: utf-8 -*-
"""Pluggable streaming storage backends (local, S3 SigV4, WebDAV, FTP/FTPS, SFTP)."""
import base64
from contextvars import ContextVar
import ftplib
import hashlib
import hmac
import http.client
import io
import logging
import os
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.parse

from fcb.config import paths
from fcb.db import db, get_settings, setting_int, settings_override

_log = logging.getLogger("filecodebox")
from fcb.security import (
    allow_private_storage_endpoints,
    resolve_and_validate_outbound_url,
    resolve_pinned_ip,
    validate_outbound_host,
    validate_outbound_url,
)


class StorageError(Exception):
    pass


STREAM_CHUNK = 512 * 1024
S3_MULTIPART_THRESHOLD = 64 * 1024 * 1024   # above this, use multipart upload
S3_PART_SIZE = 16 * 1024 * 1024             # 10 GB max item -> <= 640 parts
_storage_io_timeout = ContextVar("storage_io_timeout", default=None)


def _local_path(key):
    return os.path.join(paths.blob_dir, os.path.basename(key))


def _hash_file(path, start=0, length=None):
    h = hashlib.sha256()
    remaining = length
    with open(path, "rb") as fh:
        fh.seek(start)
        while remaining is None or remaining > 0:
            want = STREAM_CHUNK if remaining is None else min(STREAM_CHUNK, remaining)
            data = fh.read(want)
            if not data:
                break
            h.update(data)
            if remaining is not None:
                remaining -= len(data)
    return h.hexdigest()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS pinned to a pre-validated IP, preserving TLS SNI/cert checks
    against the original hostname (M11, same approach as webhooks)."""

    def __init__(self, pinned_ip, port, server_hostname, timeout=300):
        super().__init__(
            pinned_ip, port=port, timeout=timeout,
            context=ssl.create_default_context(),
        )
        self._sni_hostname = server_hostname

    def connect(self):
        sock = socket.create_connection(
            (self.host, self.port), self.timeout, self.source_address
        )
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_hostname)


def _http_open(url, method, headers, body_file=None, body_len=None, timeout=300):
    """Open an HTTP(S) request, streaming body_file if given.

    M11: unless private endpoints are explicitly allowed, DNS is resolved
    once, fail-closed, every answer must be globally routable, and the TCP
    connection is pinned to a validated IP (Host header / TLS SNI keep the
    original hostname) so DNS rebinding cannot redirect storage traffic
    to internal addresses between validation and connect."""
    allow_private = allow_private_storage_endpoints()
    try:
        _validated, pinned_ip = resolve_and_validate_outbound_url(
            url, allow_private=allow_private, strict_dns=not allow_private
        )
    except ValueError as exc:
        raise StorageError(f"Outbound endpoint blocked ({exc})")
    parts = urllib.parse.urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    eff_timeout = _storage_io_timeout.get() or timeout
    if parts.scheme == "https":
        if pinned_ip:
            conn = _PinnedHTTPSConnection(pinned_ip, port, parts.hostname, timeout=eff_timeout)
        else:
            conn = http.client.HTTPSConnection(parts.netloc, timeout=eff_timeout)
    elif parts.scheme == "http":
        if pinned_ip:
            conn = http.client.HTTPConnection(pinned_ip, port=port, timeout=eff_timeout)
        else:
            conn = http.client.HTTPConnection(parts.netloc, timeout=eff_timeout)
    else:
        raise StorageError("Unsupported URL scheme: " + (parts.scheme or "(empty)"))
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", parts.netloc)
        for k, v in headers.items():
            conn.putheader(k, v)
        if body_len is not None:
            conn.putheader("Content-Length", str(body_len))
        conn.endheaders()
        if body_file is not None:
            while True:
                data = body_file.read(STREAM_CHUNK)
                if not data:
                    break
                conn.send(data)
        resp = conn.getresponse()
    except Exception:
        try:
            conn.close()
        except Exception:
            pass
        raise
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    return resp.status, resp_headers, resp


def _read_error_body(resp):
    try:
        return resp.read(4096).decode("utf-8", "replace")[:300]
    except Exception:
        return ""
    finally:
        resp.close()


def make_object_name(code, suffix=""):
    """Generate a non-enumerable object filename (CODE-<32hex>[suffix].bin)."""
    rand = secrets.token_hex(16)  # 128-bit random segment
    tag = f"-{suffix}" if suffix else ""
    return f"{code}-{rand}{tag}.bin"


def prefixed_key(prefix, filename):
    """Join an object-storage prefix and filename. An empty prefix must
    NOT yield a leading slash ("/inbox-..."): the presigned URL then has
    a double slash, which some S3-compatible stores reject at SigV4
    verification. All manual prefix joins must go through here."""
    return (prefix + "/" if prefix else "") + filename


_prefixed_key = prefixed_key


# ---- S3-compatible -------------------------------------------------------- #
def s3_cfg():
    s = get_settings()
    return {
        "endpoint": s["s3_endpoint"].strip().rstrip("/"),
        "bucket": s["s3_bucket"].strip(),
        "region": s["s3_region"].strip() or "us-east-1",
        "access": s["s3_access_key"].strip(),
        "secret": s["s3_secret_key"],
        "prefix": s["s3_prefix"].strip().strip("/"),
        "path_style": s["s3_path_style"] == "1",
        "public_domain": (s.get("s3_public_domain") or "").strip().rstrip("/"),
    }


def s3_object_key(cfg, code, suffix=""):
    return _prefixed_key(cfg["prefix"], make_object_name(code, suffix=suffix))


def s3_url(cfg, object_key, query=None):
    endpoint = cfg["endpoint"] or ("https://s3." + cfg["region"] + ".amazonaws.com")
    quoted = urllib.parse.quote(object_key, safe="/")
    if cfg["path_style"]:
        url = endpoint + "/" + cfg["bucket"] + "/" + quoted
    else:
        parts = urllib.parse.urlsplit(endpoint)
        host = cfg["bucket"] + "." + parts.netloc
        # L8: keep any path prefix the endpoint carries (e.g. a reverse
        # proxy mount) instead of silently dropping it.
        prefix = parts.path.rstrip("/")
        url = urllib.parse.urlunsplit(
            (parts.scheme, host, prefix + "/" + quoted, "", "")
        )
    if query:
        url += "?" + urllib.parse.urlencode(query)
    return url


def s3_signed_headers(cfg, method, url, payload_hash, extra=None):
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        raise StorageError("S3 configuration incomplete (bucket / access key / secret key)")
    now = time.gmtime()
    amz_date = time.strftime("%Y%m%dT%H%M%SZ", now)
    date_stamp = time.strftime("%Y%m%d", now)
    parts = urllib.parse.urlsplit(url)
    headers = {
        "host": parts.netloc,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if extra:
        for k, v in extra.items():
            headers[k.lower()] = v
    signed_headers = ";".join(sorted(headers))
    canonical_headers = "".join(f"{k}:{headers[k].strip()}\n" for k in sorted(headers))
    query_pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    canonical_query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in sorted(query_pairs)
    )
    canonical_request = "\n".join(
        [method, parts.path, canonical_query, canonical_headers, signed_headers, payload_hash]
    )
    scope = f"{date_stamp}/{cfg['region']}/s3/aws4_request"
    string_to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical_request.encode()).hexdigest()]
    )

    def _sign(key, msg):
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()

    k_signing = _sign(
        _sign(_sign(_sign(("AWS4" + cfg["secret"]).encode(), date_stamp), cfg["region"]), "s3"),
        "aws4_request",
    )
    signature = hmac.new(k_signing, string_to_sign.encode(), hashlib.sha256).hexdigest()
    out = {
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={cfg['access']}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        ),
    }
    if extra:
        out.update(extra)
    return out


def s3_presign_url(
    cfg,
    method,
    object_key,
    expires=900,
    query=None,
    content_length=None,
    cache_control=None,
    public_ok=False,
    object_cache_control=None,
):
    """SigV4 query-authenticated presigned URL (UNSIGNED-PAYLOAD).

    - PUTs bind Content-Length into the signature when content_length is
      given, so a leaked URL cannot park a different-sized object.
    - GETs are signed against the S3 endpoint. The optional public/CDN
      domain is only used when public_ok=True (caller decides: non-burn,
      non-text items whose key already carries a random segment); burn and
      text items and legacy predictable keys always get a short-lived
      signed URL, so destroying the item really kills the link.
    - cache_control, when given, is signed as response-cache-control.
    - object_cache_control (PUT only) is signed as the Cache-Control
      request header so it becomes object metadata: burn/inbox objects get
      "no-store" and the CDN bypasses them entirely. The browser MUST send
      the identical Cache-Control header or S3 answers 403."""
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        raise StorageError("S3 configuration incomplete")
    if method == "GET" and public_ok and cfg.get("public_domain"):
        dom = cfg["public_domain"]
        if not dom.startswith(("http://", "https://")):
            dom = "https://" + dom
        return dom + "/" + urllib.parse.quote(object_key, safe="/-_.~")
    base_url = s3_url(cfg, object_key, None)
    parts = urllib.parse.urlsplit(base_url)
    now = time.gmtime()
    amz_date = time.strftime("%Y%m%dT%H%M%SZ", now)
    date_stamp = time.strftime("%Y%m%d", now)
    scope = f"{date_stamp}/{cfg['region']}/s3/aws4_request"
    signed = {"host": parts.netloc}
    if content_length is not None:
        signed["content-length"] = str(int(content_length))
    if object_cache_control:
        signed["cache-control"] = object_cache_control
    signed_headers = ";".join(sorted(signed))
    q = dict(query or {})
    if cache_control:
        q["response-cache-control"] = cache_control
    q["X-Amz-Algorithm"] = "AWS4-HMAC-SHA256"
    q["X-Amz-Credential"] = cfg["access"] + "/" + scope
    q["X-Amz-Date"] = amz_date
    q["X-Amz-Expires"] = str(int(expires))
    q["X-Amz-SignedHeaders"] = signed_headers
    canonical_query = "&".join(
        f"{urllib.parse.quote(str(k), safe='-_.~')}={urllib.parse.quote(str(v), safe='-_.~')}"
        for k, v in sorted(q.items())
    )
    canonical_headers = "".join(f"{k}:{signed[k]}\n" for k in sorted(signed))
    canonical_request = "\n".join(
        [method, parts.path, canonical_query, canonical_headers, signed_headers, "UNSIGNED-PAYLOAD"]
    )
    string_to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical_request.encode()).hexdigest()]
    )

    def _sign(key, msg):
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()

    k_signing = _sign(
        _sign(_sign(_sign(("AWS4" + cfg["secret"]).encode(), date_stamp), cfg["region"]), "s3"),
        "aws4_request",
    )
    signature = hmac.new(k_signing, string_to_sign.encode(), hashlib.sha256).hexdigest()
    return base_url + "?" + canonical_query + "&X-Amz-Signature=" + signature


def is_legacy_predictable_key(key):
    """Old items: wjkdg/<CODE>.bin (or <CODE>.bin) — guessable from the code.
    New keys carry a random segment. Legacy keys must never be served via
    an unsigned public URL."""
    base = (key or "").rsplit("/", 1)[-1]
    return bool(re.fullmatch(r"[A-Z0-9]{6,10}\.bin", base))


def s3_head(cfg, object_key):
    status, headers, resp = s3_open(cfg, "HEAD", object_key)
    resp.close()
    if status == 404:
        raise FileNotFoundError("s3 object not found")
    if status >= 400:
        raise StorageError(f"S3 HEAD failed HTTP {status}")
    return int(headers.get("content-length", "0")), headers.get("etag", "").strip('"')


# Objects at/below this size rotate synchronously inside complete (copy is
# fast); larger objects rotate in a background thread so complete can
# issue the pickup code immediately instead of waiting on a server-side
# copy of hundreds of MB (686 MB item: complete waited on the copy
# while the UI sat at 100% with no status text).
SYNC_ROTATE_MAX_BYTES = 64 * 1024 * 1024
ROTATE_OLD_KEY_GRACE_SECONDS = 3600


def s3_copy_rotate(cfg, key, size, no_store=False):
    """Copy a just-completed object to a fresh random key so a still-valid
    presigned PUT URL can only overwrite an orphan. Best-effort: on any
    failure keep the original key (content-length binding + short PUT TTL
    bound the residual window). Single CopyObject is capped at 5 GB by
    S3/R2; larger objects keep their key. Returns the key the item should
    record.

    L21: the intent + new key are persisted and the old key is scheduled
    for deletion after a grace window rather than deleted immediately,
    so a crash before the caller repoints the DB can be resumed by
    cleanup instead of leaving the DB pointing at a deleted object."""
    if size > 5 * 1024 * 1024 * 1024:
        return key
    _record_pending_rotate(key, size, no_store)
    new_key = _copy_to_fresh_key(cfg, key, size, no_store)
    if new_key == key:
        _clear_pending_rotate(key)
        return key
    _record_rotated_key(key, new_key)
    _schedule_pending_delete("s3", key)
    return new_key


def _schedule_pending_delete(backend, key, delay=ROTATE_OLD_KEY_GRACE_SECONDS):
    try:
        with db() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO pending_deletes (backend, storage_key, delete_after) "
                "VALUES (?, ?, ?)",
                (backend, key, int(time.time()) + delay),
            )
    except Exception:
        _log.exception("schedule pending delete failed for %s", key)


# ---- Persisted rotate intent (L21) --------------------------------------- #
def _record_pending_rotate(old_key, size, no_store):
    try:
        with db() as conn:
            conn.execute(
                "INSERT INTO pending_rotates "
                "(old_key, size, no_store, created, last_attempt) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(old_key) DO UPDATE SET size = excluded.size, "
                "no_store = excluded.no_store",
                (old_key, int(size or 0), 1 if no_store else 0,
                 int(time.time()), int(time.time())),
            )
    except Exception:
        _log.exception("record pending rotate failed for %s", old_key)


def _record_rotated_key(old_key, new_key):
    try:
        with db() as conn:
            conn.execute(
                "UPDATE pending_rotates SET new_key = ?, last_attempt = ? "
                "WHERE old_key = ?",
                (new_key, int(time.time()), old_key),
            )
    except Exception:
        _log.exception("record rotated key failed for %s", old_key)


def _clear_pending_rotate(old_key):
    try:
        with db() as conn:
            conn.execute("DELETE FROM pending_rotates WHERE old_key = ?", (old_key,))
    except Exception:
        _log.exception("clear pending rotate failed for %s", old_key)


def _db_references_key(key):
    """True if any DB row/manifest still points at this S3 key."""
    import json as _json

    with db() as conn:
        if conn.execute(
            "SELECT 1 FROM items WHERE storage_key = ?", (key,)
        ).fetchone():
            return True
        if conn.execute(
            "SELECT 1 FROM inbox_files WHERE storage_key = ?", (key,)
        ).fetchone():
            return True
        if conn.execute(
            "SELECT 1 FROM collect_submissions WHERE storage_key = ?", (key,)
        ).fetchone():
            return True
        for row in conn.execute(
            "SELECT files FROM items WHERE files IS NOT NULL AND files LIKE ?",
            ("%" + key + "%",),
        ):
            try:
                entries = _json.loads(row[0])
            except (ValueError, TypeError):
                continue
            if isinstance(entries, list) and any(
                isinstance(e, dict) and e.get("key") == key for e in entries
            ):
                return True
    return False


def _repoint_db_key(old_key, new_key):
    """Repoint every DB reference from old_key to new_key. Returns rows changed."""
    import json as _json

    changed = 0
    with db() as conn:
        for table in ("items", "inbox_files", "collect_submissions"):
            cur = conn.execute(
                f"UPDATE {table} SET storage_key = ? WHERE storage_key = ?",
                (new_key, old_key),
            )
            changed += cur.rowcount or 0
        for row in conn.execute(
            "SELECT code, files FROM items WHERE files IS NOT NULL AND files LIKE ?",
            ("%" + old_key + "%",),
        ).fetchall():
            try:
                entries = _json.loads(row[1])
            except (ValueError, TypeError):
                continue
            if not isinstance(entries, list):
                continue
            dirty = False
            for e in entries:
                if isinstance(e, dict) and e.get("key") == old_key:
                    e["key"] = new_key
                    dirty = True
            if dirty:
                conn.execute(
                    "UPDATE items SET files = ? WHERE code = ?",
                    (_json.dumps(entries, ensure_ascii=False), row[0]),
                )
                changed += 1
    return changed


def resume_pending_rotates(now=None):
    """Finish persisted rotate intents (L21), called from cleanup.

    Handles every crash window: intent recorded but copy never ran (copy
    now), copy done but DB never repointed (repoint now), DB repointed
    but old key not yet scheduled for deletion (schedule it), and item
    deleted meanwhile (delete the unreferenced copies). A rotated key
    that the DB references is never deleted here. Rows younger than
    10 minutes with no new_key are left alone -- an async rotate thread
    may still be copying."""
    ts = int(time.time()) if now is None else int(now)
    try:
        with db() as conn:
            rows = conn.execute(
                "SELECT old_key, new_key, size, no_store, created, attempts, "
                "last_attempt FROM pending_rotates ORDER BY created LIMIT 20"
            ).fetchall()
    except Exception:
        return 0
    if not rows:
        return 0
    cfg = s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return 0
    done = 0
    for row in rows:
        old_key, new_key = row["old_key"], row["new_key"]
        size, no_store = row["size"], bool(row["no_store"])
        if not new_key and ts - row["created"] < 600:
            continue
        if row["attempts"] and ts - row["last_attempt"] < 300:
            continue
        try:
            refs_old = _db_references_key(old_key)
            refs_new = _db_references_key(new_key) if new_key else False
            if refs_new and not refs_old:
                _schedule_pending_delete("s3", old_key)
                _clear_pending_rotate(old_key)
                done += 1
                continue
            # Verify the rotated copy before pointing the DB at it.
            new_ok = False
            if new_key:
                try:
                    new_size, _etag = s3_head(cfg, new_key)
                    new_ok = (new_size == size)
                except Exception:
                    new_ok = False
            if not refs_old and not refs_new:
                # Item deleted while rotating: both keys are orphans.
                if new_key:
                    storage_delete("s3", new_key)
                _schedule_pending_delete("s3", old_key, delay=0)
                _clear_pending_rotate(old_key)
                done += 1
                continue
            if not new_ok:
                if size > 5 * 1024 * 1024 * 1024:
                    _log.warning("pending rotate >5GB cannot copy key=%s; dropping intent", old_key)
                    _clear_pending_rotate(old_key)
                    continue
                new_key = _copy_to_fresh_key(cfg, old_key, size, no_store)
                if new_key == old_key:
                    raise StorageError("rotate copy failed")
                _record_rotated_key(old_key, new_key)
            _repoint_db_key(old_key, new_key)
            _schedule_pending_delete("s3", old_key)
            _clear_pending_rotate(old_key)
            done += 1
        except Exception:
            _log.exception("resume pending rotate failed for %s", old_key)
            try:
                with db() as conn:
                    conn.execute(
                        "UPDATE pending_rotates SET attempts = attempts + 1, "
                        "last_attempt = ? WHERE old_key = ?",
                        (ts, old_key),
                    )
            except Exception:
                pass
    return done


def rotate_key_async(cfg, key, size, no_store, on_rotated, multipart=False):
    """Rotate off the presigned-PUT key.

    Multipart objects skip rotation entirely: once CompleteMultipartUpload
    succeeds the uploadId is dead, so no presigned part URL can overwrite
    the finished object, and the original key is already 128-bit random --
    a server-side copy of hundreds of MB buys ~nothing and blocks issuing
    the pickup code. Single-PUT objects keep rotation (their PUT URL
    stays valid until expiry): small ones synchronously, large ones in a
    background thread so complete returns first.

    L21: the rotate intent is persisted (pending_rotates) before any copy
    starts, for both paths, so a process restart mid-rotate is resumed by
    cleanup (resume_pending_rotates) instead of silently leaving the
    still-valid PUT URL able to overwrite the finished object. The old
    key is only scheduled for deletion after the DB references the new
    key; an on_rotated failure never deletes a DB-referenced new key.
    Residual risk until the copy lands: the PUT URL (short TTL,
    content-length bound, held only by the uploader) could overwrite the
    object -- the same trust assumption as the uploader choosing the
    content in the first place."""
    if multipart:
        return key
    if size > 5 * 1024 * 1024 * 1024:
        return key
    if size <= SYNC_ROTATE_MAX_BYTES:
        # s3_copy_rotate persists the intent/new key and schedules the
        # old key's deletion; caller records/repoints the DB to new_key.
        return s3_copy_rotate(cfg, key, size, no_store=no_store)
    _record_pending_rotate(key, size, no_store)

    def _run():
        started = time.time()
        new_key = _copy_to_fresh_key(cfg, key, size, no_store)
        if new_key == key:
            return  # intent stays persisted; cleanup retries the copy
        _record_rotated_key(key, new_key)
        try:
            on_rotated(new_key)
        except Exception:
            # Do NOT delete new_key: the DB may already reference it, and
            # if it does not, resume_pending_rotates will repoint or
            # clean up. Deleting here was the L21 data-loss path.
            _log.exception("async rotate: DB repoint failed for %s (intent kept)", key)
            return
        _schedule_pending_delete("s3", key)
        _log.info(
            "async rotate done key=%s size=%d elapsed=%.1fs", key, size, time.time() - started
        )

    threading.Thread(target=_run, daemon=True, name="fcb-rotate").start()
    return key


def _copy_to_fresh_key(cfg, key, size, no_store=False):
    """Like s3_copy_rotate but keeps the source object (async path)."""
    if size > 5 * 1024 * 1024 * 1024:
        _log.warning("async rotate skipped >5GB key=%s (PUT TTL bound only)", key)
        return key
    prefix = cfg["prefix"]
    base = key.rsplit("/", 1)[-1]
    stem = base[:-4] if base.endswith(".bin") else base
    stem = re.sub(r"-[0-9a-f]{16,32}(-\d+)?$", r"\1", stem)
    new_key = (prefix + "/" if prefix else "") + stem + "-" + secrets.token_hex(16) + ".bin"
    try:
        copy_source = "/" + cfg["bucket"] + "/" + urllib.parse.quote(key, safe="/")
        extra = {"x-amz-copy-source": copy_source}
        if no_store:
            extra.update(
                {
                    "x-amz-metadata-directive": "REPLACE",
                    "Cache-Control": "no-store",
                    "Content-Type": "application/octet-stream",
                }
            )
        status, _h, resp = s3_open(
            cfg, "PUT", new_key, payload_hash=hashlib.sha256(b"").hexdigest(), extra=extra
        )
        body = resp.read()
        resp.close()
        if status >= 400 or b"<Error>" in body:
            raise StorageError(f"copy HTTP {status}")
        new_size, _etag = s3_head(cfg, new_key)
        if new_size != size:
            raise StorageError("copy size mismatch")
    except Exception as e:
        _log.warning("async copy-rotate failed for %s: %s (keeping original key)", key, e)
        try:
            s3_small(cfg, "DELETE", new_key)
        except Exception:
            pass
        return key
    return new_key


def s3_open(cfg, method, object_key, query=None, payload_hash=None, body_file=None, body_len=None, extra=None):
    url = s3_url(cfg, object_key, query)
    if payload_hash is None:
        payload_hash = hashlib.sha256(b"").hexdigest()
    headers = s3_signed_headers(cfg, method, url, payload_hash, extra)
    if body_len is not None:
        headers["Content-Type"] = "application/octet-stream"
    try:
        return _http_open(url, method, headers, body_file, body_len)
    except StorageError:
        raise
    except (OSError, http.client.HTTPException) as e:
        raise StorageError(f"S3 connection failed: {e}")


def s3_check(status, resp, method):
    if status == 404:
        resp.close()
        raise FileNotFoundError("s3 object not found")
    if status >= 300:
        raise StorageError(f"S3 {method} failed HTTP {status}: {_read_error_body(resp)}")


def s3_head_size(cfg, object_key):
    return s3_head(cfg, object_key)[0]


def s3_small(cfg, method, object_key, query=None, data=None, extra=None):
    payload_hash = hashlib.sha256(data or b"").hexdigest()
    status, headers, resp = s3_open(
        cfg,
        method,
        object_key,
        query=query,
        payload_hash=payload_hash,
        body_file=io.BytesIO(data) if data is not None else None,
        body_len=len(data) if data is not None else None,
        extra=extra,
    )
    s3_check(status, resp, method)
    body = resp.read()
    resp.close()
    return headers, body


def _s3_put_file(cfg, key, path, size, cache_control=None):
    if size <= S3_MULTIPART_THRESHOLD:
        with open(path, "rb") as fh:
            status, _h, resp = s3_open(
                cfg,
                "PUT",
                key,
                payload_hash=_hash_file(path),
                body_file=fh,
                body_len=size,
                extra={"Cache-Control": cache_control} if cache_control else None,
            )
        s3_check(status, resp, "PUT")
        resp.read()
        resp.close()
        return
    _h, body = s3_small(
        cfg, "POST", key, query={"uploads": ""},
        extra={"Cache-Control": cache_control} if cache_control else None,
    )
    m = re.search(rb"<UploadId>([^<]+)</UploadId>", body)
    if not m:
        raise StorageError("S3 multipart init failed: " + body[:300].decode("utf-8", "replace"))
    upload_id = m.group(1).decode()
    etags = []
    # L19: register + heartbeat this server-side multipart upload so the
    # sweep can tell a live slow upload from an abandoned one instead of
    # aborting everything older than 4h.
    _multipart_heartbeat(key, upload_id, create=True)
    try:
        offset = 0
        part_no = 1
        while offset < size:
            part_len = min(S3_PART_SIZE, size - offset)
            with open(path, "rb") as fh:
                fh.seek(offset)
                part = fh.read(part_len)
            status, headers, resp = s3_open(
                cfg,
                "PUT",
                key,
                query={"partNumber": str(part_no), "uploadId": upload_id},
                payload_hash=hashlib.sha256(part).hexdigest(),
                body_file=io.BytesIO(part),
                body_len=part_len,
            )
            s3_check(status, resp, "PUT part")
            resp.read()
            resp.close()
            etag = headers.get("etag", "").strip('"')
            if not etag:
                raise StorageError(f"S3 part {part_no} missing ETag")
            etags.append((part_no, etag))
            offset += part_len
            part_no += 1
            _multipart_heartbeat(key, upload_id)
        xml = ["<CompleteMultipartUpload>"]
        for n, etag in etags:
            xml.append(f'<Part><PartNumber>{n}</PartNumber><ETag>"{etag}"</ETag></Part>')
        xml.append("</CompleteMultipartUpload>")
        _h, body = s3_small(
            cfg, "POST", key, query={"uploadId": upload_id}, data="".join(xml).encode()
        )
        if b"<Error>" in body:
            raise StorageError("S3 multipart complete failed: " + body[:300].decode("utf-8", "replace"))
    except Exception:
        try:
            s3_small(cfg, "DELETE", key, query={"uploadId": upload_id})
        except Exception:
            pass
        raise
    finally:
        _multipart_heartbeat(key, upload_id, done=True)



def _multipart_heartbeat(key, upload_id, create=False, done=False):
    """Track server-side multipart uploads in DB (L19). Best-effort: a
    tracking failure must never fail the upload itself."""
    try:
        with db() as conn:
            if done:
                conn.execute(
                    "DELETE FROM multipart_uploads WHERE storage_key = ? AND upload_id = ?",
                    (key, upload_id),
                )
            elif create:
                conn.execute(
                    "INSERT OR REPLACE INTO multipart_uploads "
                    "(storage_key, upload_id, created, heartbeat) VALUES (?, ?, ?, ?)",
                    (key, upload_id, int(time.time()), int(time.time())),
                )
            else:
                conn.execute(
                    "UPDATE multipart_uploads SET heartbeat = ? "
                    "WHERE storage_key = ? AND upload_id = ?",
                    (int(time.time()), key, upload_id),
                )
    except Exception:
        pass

# ---- WebDAV --------------------------------------------------------------- #
def _dav_cfg():
    s = get_settings()
    return {
        "url": s["webdav_url"].strip().rstrip("/"),
        "username": s["webdav_username"].strip(),
        "password": s["webdav_password"],
        "prefix": s["webdav_prefix"].strip().strip("/"),
    }


def _dav_digest_header(cfg, method, uri, challenge):
    params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
    realm = params.get("realm", "")
    nonce = params.get("nonce", "")
    qop = params.get("qop", "")
    algorithm = params.get("algorithm", "MD5")
    if algorithm.upper() not in ("MD5", ""):
        raise StorageError("Unsupported WebDAV Digest algorithm: " + algorithm)
    ha1 = hashlib.md5(f"{cfg['username']}:{realm}:{cfg['password']}".encode()).hexdigest()
    ha2 = hashlib.md5(f"{method}:{uri}".encode()).hexdigest()
    parts = [
        f'username="{cfg["username"]}"',
        f'realm="{realm}"',
        f'nonce="{nonce}"',
        f'uri="{uri}"',
    ]
    if "auth" in qop.split(","):
        cnonce = secrets.token_hex(8)
        response = hashlib.md5(f"{ha1}:{nonce}:00000001:{cnonce}:auth:{ha2}".encode()).hexdigest()
        parts += ["qop=auth", "nc=00000001", f'cnonce="{cnonce}"']
    else:
        response = hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode()).hexdigest()
    parts.append(f'response="{response}"')
    if params.get("opaque"):
        parts.append(f'opaque="{params["opaque"]}"')
    return "Digest " + ", ".join(parts)


def _dav_open(cfg, method, path, body_file=None, body_len=None, extra=None):
    if not cfg["url"]:
        raise StorageError("WebDAV URL not configured")
    url = cfg["url"] + "/" + urllib.parse.quote(path, safe="/")
    auth = None
    if cfg["username"]:
        token = base64.b64encode(f"{cfg['username']}:{cfg['password']}".encode()).decode()
        auth = "Basic " + token
    for _attempt in range(8):
        headers = dict(extra or {})
        if auth:
            headers["Authorization"] = auth
        if body_len is not None:
            headers["Content-Type"] = "application/octet-stream"
        if body_file is not None:
            body_file.seek(0)
        try:
            status, resp_headers, resp = _http_open(url, method, headers, body_file, body_len)
        except StorageError:
            raise
        except (OSError, http.client.HTTPException) as e:
            raise StorageError(f"WebDAV connection failed: {e}")
        if status == 401 and cfg["username"]:
            challenge = resp_headers.get("www-authenticate", "")
            resp.read()
            resp.close()
            if challenge.lower().startswith("digest") and not (auth or "").startswith("Digest"):
                uri = urllib.parse.urlsplit(url).path
                auth = _dav_digest_header(cfg, method, uri, challenge)
                continue
            raise StorageError("WebDAV authentication failed")
        if status in (301, 302, 307, 308) and resp_headers.get("location"):
            location = urllib.parse.urljoin(url, resp_headers["location"])
            resp.read()
            resp.close()
            old_p = urllib.parse.urlsplit(url)
            new_p = urllib.parse.urlsplit(location)
            if old_p.scheme.lower() == "https" and new_p.scheme.lower() != "https":
                raise StorageError("WebDAV redirect downgrades https to http; refusing")
            if (new_p.scheme.lower(), new_p.netloc.lower()) != (old_p.scheme.lower(), old_p.netloc.lower()):
                auth = None
            elif (auth or "").startswith("Digest"):
                # L8: a Digest response is bound to the old URI; reusing it
                # after a redirect fails auth. Drop it so the server
                # re-challenges and we answer for the new URI.
                auth = None
            url = location
            continue
        return status, resp_headers, resp
    raise StorageError("Too many WebDAV redirects/auth challenges")


def _dav_check(status, resp, method):
    if status == 404:
        resp.close()
        raise FileNotFoundError("webdav object not found")
    if status >= 300:
        raise StorageError(f"WebDAV {method} failed HTTP {status}: {_read_error_body(resp)}")


def _dav_mkdirs(cfg, object_key):
    parts = object_key.split("/")[:-1]
    cur = ""
    for part in parts:
        cur = f"{cur}/{part}" if cur else part
        try:
            status, _h, resp = _dav_open(cfg, "MKCOL", cur)
            resp.read()
            resp.close()
        except (StorageError, FileNotFoundError):
            pass


# ---- FTP / FTPS ----------------------------------------------------------- #
def _ftp_cfg():
    s = get_settings()
    return {
        "host": s["ftp_host"].strip(),
        "port": setting_int("ftp_port", 21) or 21,
        "username": s["ftp_username"].strip(),
        "password": s["ftp_password"],
        "prefix": s["ftp_prefix"].strip().strip("/"),
        "tls": s["ftp_tls"] == "1",
    }


def _ftp_connect(cfg):
    if not cfg["host"]:
        raise StorageError("FTP host not configured")
    # M11: resolve once, fail closed, pin the control connection to a
    # validated IP. Passive data connections go to the control peer's IP
    # (trust_server_pasv_ipv4_address off), never to a server-supplied
    # address, so the data channel cannot be bounced internally either.
    try:
        pinned = resolve_pinned_ip(
            cfg["host"], cfg["port"],
            allow_private=allow_private_storage_endpoints(),
        )
    except ValueError as exc:
        raise StorageError(f"FTP host blocked ({exc})")
    try:
        ftp = ftplib.FTP_TLS(timeout=60) if cfg["tls"] else ftplib.FTP(timeout=60)
        if hasattr(ftp, "trust_server_pasv_ipv4_address"):
            ftp.trust_server_pasv_ipv4_address = False
        ftp.connect(pinned or cfg["host"], cfg["port"], timeout=60)
        # TLS SNI/cert verification and EPSV peer checks use the hostname.
        ftp.host = cfg["host"]
        ftp.login(cfg["username"] or "anonymous", cfg["password"] or "anonymous@")
        if cfg["tls"]:
            ftp.prot_p()
    except (OSError, ftplib.Error) as e:
        raise StorageError(f"FTP connect/login failed: {e}")
    return ftp


def _ftp_mkdirs(ftp, prefix):
    if not prefix:
        return
    cur = ""
    for part in prefix.split("/"):
        cur = f"{cur}/{part}" if cur else part
        try:
            ftp.mkd(cur)
        except ftplib.Error:
            pass


# ---- SFTP ----------------------------------------------------------------- #
def _sftp_cfg():
    s = get_settings()
    return {
        "host": s["sftp_host"].strip(),
        "port": setting_int("sftp_port", 22) or 22,
        "username": s["sftp_username"].strip(),
        "password": s["sftp_password"],
        "prefix": s["sftp_prefix"].strip().strip("/"),
        "host_key": (s.get("sftp_host_key") or "").strip(),
    }


def _sftp_connect(cfg):
    if not cfg["host"] or not cfg["username"]:
        raise StorageError("SFTP configuration incomplete (host / username)")
    # M11: resolve once, fail closed, pin to a validated IP (paramiko
    # has no hostname-based verification to preserve here).
    try:
        pinned = resolve_pinned_ip(
            cfg["host"], cfg["port"],
            allow_private=allow_private_storage_endpoints(),
        )
    except ValueError as exc:
        raise StorageError(f"SFTP host blocked ({exc})")
    try:
        import paramiko
    except ImportError:
        raise StorageError("paramiko is not installed on server")
    transport = None
    try:
        transport = paramiko.Transport((pinned or cfg["host"], cfg["port"]))
        transport.banner_timeout = 30
        transport.auth_timeout = 30
        if cfg.get("host_key"):
            # Verify SHA256 fingerprint (OpenSSH format, with/without
            # "SHA256:" prefix) BEFORE sending the password.
            transport.start_client(timeout=30)
            key = transport.get_remote_server_key()
            fp = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
            want = cfg["host_key"].removeprefix("SHA256:").rstrip("=")
            if not hmac.compare_digest(fp, want):
                raise StorageError("SFTP host key fingerprint mismatch")
            transport.auth_password(cfg["username"], cfg["password"])
        else:
            transport.connect(username=cfg["username"], password=cfg["password"])
        return transport, paramiko.SFTPClient.from_transport(transport)
    except Exception as e:
        if transport is not None:
            transport.close()
        raise StorageError(f"SFTP connect/login failed: {e}")


def _sftp_mkdirs(sftp, prefix):
    if not prefix:
        return
    cur = ""
    for part in prefix.split("/"):
        cur = f"{cur}/{part}" if cur else part
        try:
            sftp.stat(cur)
        except OSError:
            sftp.mkdir(cur)


# ---- Dispatch ------------------------------------------------------------- #
def _cleanup_partial(backend, key):
    """Best-effort removal of a half-written remote object; if the delete
    itself fails, queue it in pending_deletes for cleanup to retry."""
    try:
        if storage_delete(backend, key):
            return
    except Exception:
        pass
    _schedule_pending_delete(backend, key, delay=0)


def storage_save(backend, code, tmp_path, suffix="", no_store=False):
    """Move/stream spooled tmp_path into the storage backend. Returns storage_key.
    On failure, any partially-written remote object is removed (or queued
    in pending_deletes) so failed uploads never orphan half-files."""
    size = os.path.getsize(tmp_path)
    obj_name = make_object_name(code, suffix=suffix)
    if backend == "local":
        os.replace(tmp_path, _local_path(obj_name))
        return obj_name
    if backend == "s3":
        cfg = s3_cfg()
        key = _prefixed_key(cfg["prefix"], obj_name)
        _s3_put_file(cfg, key, tmp_path, size, cache_control="no-store" if no_store else None)
        return key
    if backend == "webdav":
        cfg = _dav_cfg()
        key = _prefixed_key(cfg["prefix"], obj_name)
        try:
            _dav_mkdirs(cfg, key)
            with open(tmp_path, "rb") as fh:
                status, _h, resp = _dav_open(
                    cfg, "PUT", key, body_file=fh, body_len=size,
                    extra={"Cache-Control": "no-store"} if no_store else None,
                )
            _dav_check(status, resp, "PUT")
            resp.read()
            resp.close()
        except Exception:
            _cleanup_partial("webdav", key)
            raise
        return key
    if backend == "ftp":
        cfg = _ftp_cfg()
        key = _prefixed_key(cfg["prefix"], obj_name)
        ftp = _ftp_connect(cfg)
        try:
            _ftp_mkdirs(ftp, cfg["prefix"])
            with open(tmp_path, "rb") as fh:
                ftp.storbinary("STOR " + key, fh, blocksize=STREAM_CHUNK)
        except (OSError, ftplib.Error) as e:
            _cleanup_partial("ftp", key)
            raise StorageError(f"FTP upload failed: {e}")
        finally:
            try:
                ftp.quit()
            except Exception:
                ftp.close()
        return key
    if backend == "sftp":
        cfg = _sftp_cfg()
        key = _prefixed_key(cfg["prefix"], obj_name)
        transport, sftp = _sftp_connect(cfg)
        try:
            _sftp_mkdirs(sftp, cfg["prefix"])
            with open(tmp_path, "rb") as fh:
                sftp.putfo(fh, key, file_size=size)
        except OSError as e:
            _cleanup_partial("sftp", key)
            raise StorageError(f"SFTP upload failed: {e}")
        finally:
            sftp.close()
            transport.close()
        return key
    raise StorageError("Unknown storage backend: " + backend)


def _stream_from(resp, limit):
    remaining = limit
    try:
        while remaining is None or remaining > 0:
            want = STREAM_CHUNK if remaining is None else min(STREAM_CHUNK, remaining)
            data = resp.read(want)
            if not data:
                break
            if remaining is not None:
                remaining -= len(data)
            yield data
    finally:
        resp.close()


class _ClosableStream:
    """Iterable byte stream whose close() releases the underlying
    connection even if iteration never started (L7: a generator's finally
    does not run when close() is called before the first next(), which
    leaked S3 responses / FTP sockets on HEAD-style paths)."""

    def __init__(self, gen, close_fn):
        self._gen = gen
        self._close_fn = close_fn
        self._closed = False

    def __iter__(self):
        return self

    def __next__(self):
        try:
            return next(self._gen)
        except StopIteration:
            self.close()
            raise

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            self._gen.close()
        except Exception:
            pass
        try:
            self._close_fn()
        except Exception:
            pass


def _skip_bytes(resp, count):
    """Discard `count` bytes (endpoint ignored our Range header, M15)."""
    remaining = count
    while remaining > 0:
        skipped = resp.read(min(STREAM_CHUNK, remaining))
        if not skipped:
            break
        remaining -= len(skipped)


def _range_skip_needed(status, headers, start):
    """How many leading bytes to discard so the stream begins at `start`
    even when the endpoint ignored Range (200 full body) or answered a
    Content-Range beginning before the requested offset."""
    if not start:
        return 0
    if status == 200:
        return start
    content_range = (headers or {}).get("content-range", "")
    m = re.match(r"bytes\s+(\d+)-", content_range or "")
    if m:
        actual = int(m.group(1))
        if actual < start:
            return start - actual
        if actual > start:
            raise StorageError("range response starts past requested offset")
    return 0


def storage_stream(backend, key, start=0, end=None):
    """Stream bytes [start, end] (inclusive; end=None -> EOF) from backend.
    The returned stream is closable; close() releases the underlying
    connection whether or not iteration started (L7)."""
    limit = None if end is None else end - start + 1
    if backend == "local":
        path = _local_path(key)
        if not os.path.exists(path):
            raise FileNotFoundError("local blob missing")
        fh = open(path, "rb")
        fh.seek(start)
        return _ClosableStream(_stream_from(fh, limit), fh.close)
    if backend == "s3":
        cfg = s3_cfg()
        extra = {}
        if start or end is not None:
            extra["Range"] = f"bytes={start}-{'' if end is None else end}"
        status, headers, resp = s3_open(cfg, "GET", key, extra=extra or None)
        try:
            s3_check(status, resp, "GET")
            # M15: S3-compatible endpoints that ignore Range return 200
            # with the full object; skip to the requested offset instead
            # of serving misaligned bytes under a 206.
            _skip_bytes(resp, _range_skip_needed(status, headers, start))
        except Exception:
            resp.close()
            raise
        return _ClosableStream(_stream_from(resp, limit), resp.close)
    if backend == "webdav":
        cfg = _dav_cfg()
        extra = {}
        if start or end is not None:
            extra["Range"] = f"bytes={start}-{'' if end is None else end}"
        status, headers, resp = _dav_open(cfg, "GET", key, extra=extra or None)
        try:
            _dav_check(status, resp, "GET")
            _skip_bytes(resp, _range_skip_needed(status, headers, start))
        except Exception:
            resp.close()
            raise
        return _ClosableStream(_stream_from(resp, limit), resp.close)
    if backend == "ftp":
        cfg = _ftp_cfg()
        ftp = _ftp_connect(cfg)
        try:
            ftp.voidcmd("TYPE I")
            sock = ftp.transfercmd("RETR " + key, rest=start or None)
        except ftplib.error_perm as e:
            ftp.close()
            if str(e).startswith("550"):
                raise FileNotFoundError("ftp object not found")
            raise StorageError(f"FTP read failed: {e}")
        except (OSError, ftplib.Error) as e:
            ftp.close()
            raise StorageError(f"FTP read failed: {e}")

        def gen():
            remaining = limit
            try:
                while remaining is None or remaining > 0:
                    want = STREAM_CHUNK if remaining is None else min(STREAM_CHUNK, remaining)
                    data = sock.recv(want)
                    if not data:
                        break
                    if remaining is not None:
                        remaining -= len(data)
                    yield data
            finally:
                _close_ftp()

        def _close_ftp():
            try:
                sock.close()
            except Exception:
                pass
            if remaining:
                # Incomplete transfer: voidresp() would block up to the
                # FTP timeout waiting for a reply that may never come.
                try:
                    ftp.close()
                except Exception:
                    pass
                return
            try:
                ftp.voidresp()
                ftp.quit()
            except Exception:
                try:
                    ftp.close()
                except Exception:
                    pass

        return _ClosableStream(gen(), _close_ftp)
    if backend == "sftp":
        cfg = _sftp_cfg()
        transport, sftp = _sftp_connect(cfg)
        try:
            fh = sftp.open(key, "rb")
        except OSError:
            sftp.close()
            transport.close()
            raise FileNotFoundError("sftp object not found")
        fh.seek(start)
        fh.set_pipelined(True)

        def gen():
            try:
                yield from _stream_from(fh, limit)
            finally:
                transport.close()

        def _close_sftp():
            try:
                fh.close()
            except Exception:
                pass
            transport.close()

        return _ClosableStream(gen(), _close_sftp)
    raise StorageError("Unknown storage backend: " + backend)


def storage_read(backend, key):
    stream = storage_stream(backend, key)
    try:
        return b"".join(stream)
    finally:
        stream.close()


def storage_delete(backend, key):
    """Delete one object. Returns True when gone (incl. already missing),
    False on failure so callers can keep the DB record and retry later."""
    try:
        if backend == "local":
            try:
                os.remove(_local_path(key))
            except FileNotFoundError:
                pass
        elif backend == "s3":
            try:
                s3_small(s3_cfg(), "DELETE", key)
            except FileNotFoundError:
                pass
        elif backend == "webdav":
            status, _h, resp = _dav_open(_dav_cfg(), "DELETE", key)
            resp.read()
            resp.close()
            if status >= 400 and status != 404:
                raise StorageError(f"WebDAV DELETE HTTP {status}")
        elif backend == "ftp":
            ftp = _ftp_connect(_ftp_cfg())
            try:
                try:
                    ftp.delete(key)
                except ftplib.error_perm as e:
                    # M16: 550 covers both "no such file" and "permission
                    # denied". Only an explicit not-found counts as gone;
                    # anything else returns False so the DB record is kept
                    # and the delete retried instead of orphaning bytes.
                    msg = str(e).lower()
                    not_found = any(
                        s in msg
                        for s in ("no such", "not found", "does not exist",
                                  "no file", "file unavailable")
                    ) and "permission" not in msg and "denied" not in msg
                    if not not_found:
                        raise
            finally:
                try:
                    ftp.quit()
                except Exception:
                    ftp.close()
        elif backend == "sftp":
            transport, sftp = _sftp_connect(_sftp_cfg())
            try:
                try:
                    sftp.remove(key)
                except OSError as e:
                    # M16: only ENOENT means already gone; permission and
                    # other errors must surface as False.
                    import errno as _errno

                    if getattr(e, "errno", None) != _errno.ENOENT and \
                            "no such file" not in str(e).lower():
                        raise
            finally:
                sftp.close()
                transport.close()
        else:
            raise StorageError("Unknown storage backend: " + str(backend))
        return True
    except Exception as e:
        _log.warning("storage_delete failed backend=%s key=%s: %s", backend, key, e)
        return False


def storage_test(backend, overrides=None):
    """Write + full read + partial Range read + delete probe object. Returns (ok, code_or_detail).
    `overrides` are applied via a context-local settings overlay, never
    written to the DB (other workers never observe unsaved config)."""
    if overrides:
        token = settings_override.set(dict(overrides))
        try:
            return storage_test(backend)
        finally:
            settings_override.reset(token)
    probe_code = "probe" + secrets.token_hex(3)
    tmp = os.path.join(paths.tmp_dir, probe_code + ".part")
    payload = ("fcb-storage-test-" + probe_code).encode()
    io_tok = _storage_io_timeout.set(5)
    try:
        with open(tmp, "wb") as fh:
            fh.write(payload)
        key = storage_save(backend, probe_code, tmp)
        back = storage_read(backend, key)
        part = b"".join(storage_stream(backend, key, start=4, end=11))
        storage_delete(backend, key)
        if back != payload:
            return False, "mismatch"
        if part != payload[4:12]:
            return False, "range_mismatch"
        return True, "ok"
    except FileNotFoundError:
        return False, "not_found_after_write"
    except StorageError as e:
        return False, str(e)
    except Exception as e:
        return False, str(e)
    finally:
        _storage_io_timeout.reset(io_tok)
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
