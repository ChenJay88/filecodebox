# -*- coding: utf-8 -*-
"""
文件快递柜 FileCodeBox (filecodebox.com / wjkdg.com) — encrypted file/text transfer.

The server only ever stores ciphertext: encryption/decryption happens in the
browser with WebCrypto (AES-256-GCM); the key lives in the share link's URL
fragment and is never sent to the server.

Storage is pluggable. Each item records which backend holds its ciphertext:
  - local   : files under DATA_DIR/blobs
  - s3      : any S3-compatible object storage (AWS S3 / Cloudflare R2 /
              MinIO / 阿里云 OSS / 腾讯云 COS ...), stdlib SigV4 client
  - webdav  : any WebDAV server (Nextcloud, 群晖, Alist ...), Basic/Digest
  - ftp     : FTP / FTPS (explicit TLS), stdlib ftplib
  - sftp    : SFTP via paramiko (bundled in the Docker image)
All backends stream: uploads spool to a local temp file first, then stream
into the backend (S3 uses multipart above 64 MB, so the 5 GB single-PUT cap
does not apply); downloads stream out with Range support, so multi-GB items
never sit in RAM. To add another backend later: add its config keys to
DEFAULT_SETTINGS and branches in the storage_* dispatchers.
"""
import base64
import ftplib
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import shutil
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from flask import Flask, abort, jsonify, request, send_from_directory, session
from werkzeug.security import check_password_hash, generate_password_hash

DATA_DIR = os.environ.get("DATA_DIR", "/data")
BLOB_DIR = os.path.join(DATA_DIR, "blobs")
TMP_DIR = os.path.join(DATA_DIR, "tmp")
DB_PATH = os.path.join(DATA_DIR, "items.db")
ABS_MAX_BYTES = 30 * 1024 * 1024 * 1024  # hard ceiling: 30 GB total per item
EXPIRY_OPTIONS = {3600, 86400, 604800, 2592000}  # 1h / 1d / 7d / 30d
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
BACKENDS = ("local", "s3", "webdav", "ftp", "sftp")

os.makedirs(BLOB_DIR, exist_ok=True)
os.makedirs(TMP_DIR, exist_ok=True)

DEFAULT_SETTINGS = {
    "uploads_enabled": "1",
    "max_file_size_mb": "30720",  # total per item
    "max_single_mb": "10240",    # single file
    "max_files": "30",           # files per item
    "max_items_total": "0",          # 0 = unlimited
    "max_uploads_per_ip_day": "0",   # 0 = unlimited
    "max_bytes_per_ip_day_mb": "0",  # 0 = unlimited, per-IP daily upload bytes cap
    "turnstile_site_key": "",        # Cloudflare Turnstile; both keys set = human check on upload
    "turnstile_secret_key": "",
    "turnstile_appearance": "interaction-only",  # always | interaction-only
    "donate_wechat_qr": "",  # optional donation QR image URL
    "donate_alipay_qr": "",
    "min_free_disk_gb": "15",        # local backend: refuse uploads that would leave less free disk (0 = off)
    "max_text_chars": "200000",
    "inbox_max_total": "500",          # max live inboxes (0 = unlimited)
    "inbox_max_files_per_box": "500",  # max submissions per inbox
    "inbox_create_per_ip_day": "20",   # inbox creations per IP per day
    "inbox_submit_per_ip_day": "100",  # submissions per IP per day
    "default_backend": "local",
    # S3-compatible
    "s3_endpoint": "",               # empty = AWS, e.g. https://<acct>.r2.cloudflarestorage.com
    "s3_bucket": "",
    "s3_region": "us-east-1",        # R2: auto
    "s3_access_key": "",
    "s3_secret_key": "",
    "s3_prefix": "wjkdg",
    "s3_path_style": "1",
    "s3_public_domain": "",  # optional CDN/custom domain for downloads, e.g. r2.example.com
    # WebDAV
    "webdav_url": "",
    "webdav_username": "",
    "webdav_password": "",
    "webdav_prefix": "wjkdg",
    # FTP / FTPS
    "ftp_host": "",
    "ftp_port": "21",
    "ftp_username": "",
    "ftp_password": "",
    "ftp_prefix": "wjkdg",
    "ftp_tls": "0",                  # 1 = explicit FTPS (AUTH TLS)
    # SFTP
    "sftp_host": "",
    "sftp_port": "22",
    "sftp_username": "",
    "sftp_password": "",
    "sftp_prefix": "wjkdg",
    # admin
    "admin_password_hash": "",
    "admin_must_change_password": "0",
}
# 首次安装的默认管理员密码，登录后强制修改，改完前后台接口全部锁定
DEFAULT_ADMIN_PASSWORD = "admin123"
SECRET_SETTING_KEYS = {"s3_secret_key", "webdav_password", "ftp_password", "turnstile_secret_key",
                       "sftp_password", "admin_password_hash"}

app = Flask(__name__, static_folder="static")


def _kdf_version(value):
    """Normalize a client-supplied KDF version: 0=legacy random key,
    1=PBKDF2, 2=Argon2id, 3=Argon2id+link secret. Anything else falls back to 0."""
    try:
        version = int(value)
    except (TypeError, ValueError):
        return 0
    return version if version in (0, 1, 2, 3) else 0
app.config["MAX_CONTENT_LENGTH"] = ABS_MAX_BYTES + 8 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = 7 * 24 * 3600


def _load_or_create_secret_key():
    path = os.path.join(DATA_DIR, "secret_key")
    if os.path.exists(path):
        with open(path) as fh:
            return fh.read().strip()
    key = secrets.token_hex(32)
    with open(path, "w") as fh:
        fh.write(key)
    os.chmod(path, 0o600)
    return key


app.secret_key = _load_or_create_secret_key()


# --------------------------------------------------------------------------- #
# database / settings
# --------------------------------------------------------------------------- #
def db():
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=15000")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def init_db():
    with db() as conn:
        if (conn.execute("PRAGMA journal_mode").fetchone()[0] or "").lower() != "wal":
            conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            """CREATE TABLE IF NOT EXISTS items (
                code TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                size INTEGER NOT NULL,
                created INTEGER NOT NULL,
                expires INTEGER NOT NULL,
                burn INTEGER NOT NULL DEFAULT 0,
                downloads INTEGER NOT NULL DEFAULT 0,
                backend TEXT NOT NULL DEFAULT 'local',
                storage_key TEXT,
                ip_hash TEXT
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS pickup_fails (
                ip_hash TEXT NOT NULL,
                ts INTEGER NOT NULL
            )"""
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_pickup_fails_ip_ts ON pickup_fails (ip_hash, ts)"
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS inboxes (
                code TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                pubkey TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                max_file_bytes INTEGER NOT NULL,
                created INTEGER NOT NULL,
                expires INTEGER NOT NULL,
                closed INTEGER NOT NULL DEFAULT 0,
                ip_hash TEXT
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS inbox_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                inbox_code TEXT NOT NULL,
                size INTEGER NOT NULL,
                backend TEXT NOT NULL DEFAULT 'local',
                storage_key TEXT NOT NULL,
                wrapped_key TEXT NOT NULL,
                eph_pub TEXT NOT NULL,
                wrap_iv TEXT NOT NULL,
                meta_ct TEXT NOT NULL,
                meta_iv TEXT NOT NULL,
                created INTEGER NOT NULL,
                ip_hash TEXT
            )"""
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_inbox_files_box ON inbox_files (inbox_code, created)"
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS login_fails (
                ip TEXT NOT NULL,
                ts INTEGER NOT NULL
            )"""
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_login_fails_ip_ts ON login_fails (ip, ts)"
        )
        # migrations for databases created by v1
        cols = {r[1] for r in conn.execute("PRAGMA table_info(items)")}
        if "backend" not in cols:
            conn.execute("ALTER TABLE items ADD COLUMN backend TEXT NOT NULL DEFAULT 'local'")
        if "storage_key" not in cols:
            conn.execute("ALTER TABLE items ADD COLUMN storage_key TEXT")
        if "ip_hash" not in cols:
            conn.execute("ALTER TABLE items ADD COLUMN ip_hash TEXT")
        if "kdf" not in cols:
            conn.execute("ALTER TABLE items ADD COLUMN kdf INTEGER NOT NULL DEFAULT 0")
        if "files" not in cols:
            conn.execute("ALTER TABLE items ADD COLUMN files TEXT")
        conn.execute("UPDATE items SET storage_key = code || '.bin' WHERE storage_key IS NULL")
        for k, v in DEFAULT_SETTINGS.items():
            conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))
        row = conn.execute("SELECT value FROM settings WHERE key = 'admin_password_hash'").fetchone()
        if not row or not row[0]:
            conn.execute(
                "UPDATE settings SET value = ? WHERE key = 'admin_password_hash'",
                (generate_password_hash(DEFAULT_ADMIN_PASSWORD),),
            )
            conn.execute(
                "UPDATE settings SET value = '1' WHERE key = 'admin_must_change_password'"
            )
        # 忘记密码救援：把新密码写进 data/reset-password.txt（或刚新建的
        # admin-password.txt）后重启，启动时自动生效并删除该文件。
        # admin-password.txt 只认最近 1 小时内修改过的，避免老版本遗留的
        # 初始密码文件在升级重启时把密码重置回去。
        for fname, max_age in (("reset-password.txt", None),
                               ("admin-password.txt", 3600)):
            pwfile = os.path.join(DATA_DIR, fname)
            try:
                if not os.path.isfile(pwfile):
                    continue
                if max_age and time.time() - os.path.getmtime(pwfile) > max_age:
                    continue
                with open(pwfile) as fh:
                    new_pw = fh.read().strip()
                if len(new_pw) >= 8 and new_pw != DEFAULT_ADMIN_PASSWORD:
                    conn.execute(
                        "UPDATE settings SET value = ? WHERE key = 'admin_password_hash'",
                        (generate_password_hash(new_pw),),
                    )
                    conn.execute(
                        "UPDATE settings SET value = '0' WHERE key = 'admin_must_change_password'"
                    )
                    print(f"[filecodebox] admin password reset via {fname}", flush=True)
                os.remove(pwfile)
            except OSError:
                pass


def get_setting(key):
    with db() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    if row is None:
        return DEFAULT_SETTINGS.get(key, "")
    return row[0]


def get_settings():
    out = dict(DEFAULT_SETTINGS)
    with db() as conn:
        for row in conn.execute("SELECT key, value FROM settings"):
            out[row[0]] = row[1]
    return out


def set_settings(pairs):
    with db() as conn:
        for k, v in pairs.items():
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (k, v),
            )


def setting_int(key, default=0):
    try:
        return int(get_setting(key))
    except (TypeError, ValueError):
        return default


def local_day_start():
    """Epoch of local midnight (honours TZ), for daily quotas/stats."""
    lt = time.localtime()
    return int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1)))


def effective_max_bytes():
    mb = setting_int("max_file_size_mb", 30720)
    mb = max(1, min(mb, ABS_MAX_BYTES // (1024 * 1024)))
    return mb * 1024 * 1024


def effective_single_bytes():
    mb = setting_int("max_single_mb", 10240)
    mb = max(1, min(mb, ABS_MAX_BYTES // (1024 * 1024)))
    return mb * 1024 * 1024


def effective_max_files():
    return max(1, min(setting_int("max_files", 30), 100))


def client_ip_hash():
    ip = (
        request.headers.get("X-Real-IP")
        or (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        or request.remote_addr
        or "unknown"
    )
    return hashlib.sha256(ip.encode()).hexdigest()


# --------------------------------------------------------------------------- #
# storage backends
# --------------------------------------------------------------------------- #
class StorageError(Exception):
    pass


STREAM_CHUNK = 256 * 1024
S3_MULTIPART_THRESHOLD = 64 * 1024 * 1024   # above this, use multipart upload
S3_PART_SIZE = 16 * 1024 * 1024             # 10 GB max item -> <= 640 parts


def _local_path(key):
    return os.path.join(BLOB_DIR, os.path.basename(key))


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


def _http_open(url, method, headers, body_file=None, body_len=None, timeout=300):
    """Open an HTTP(S) request, streaming body_file if given.

    Returns (status, headers_dict_lowercase, response). The caller owns the
    response and must read/close it. Redirects and auth challenges are the
    caller's job (they need to rewind the body)."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(parts.netloc, timeout=timeout)
    elif parts.scheme == "http":
        conn = http.client.HTTPConnection(parts.netloc, timeout=timeout)
    else:
        raise StorageError("不支持的地址协议: " + (parts.scheme or "(空)"))
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    conn.putrequest(method, path, skip_accept_encoding=True)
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
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    return resp.status, resp_headers, resp


def _read_error_body(resp):
    try:
        return resp.read(4096).decode("utf-8", "replace")[:300]
    except Exception:
        return ""
    finally:
        resp.close()


# ---- S3-compatible -------------------------------------------------------- #
def _s3_cfg():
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


def _s3_object_key(cfg, code):
    prefix = cfg["prefix"]
    return (prefix + "/" if prefix else "") + code + ".bin"


def _s3_url(cfg, object_key, query=None):
    endpoint = cfg["endpoint"] or ("https://s3." + cfg["region"] + ".amazonaws.com")
    quoted = urllib.parse.quote(object_key, safe="/")
    if cfg["path_style"]:
        url = endpoint + "/" + cfg["bucket"] + "/" + quoted
    else:
        parts = urllib.parse.urlsplit(endpoint)
        host = cfg["bucket"] + "." + parts.netloc
        url = urllib.parse.urlunsplit((parts.scheme, host, "/" + quoted, "", ""))
    if query:
        url += "?" + urllib.parse.urlencode(query)
    return url


def _s3_signed_headers(cfg, method, url, payload_hash, extra=None):
    """SigV4 headers for one request. extra: dict of additional headers to
    sign and send (e.g. Range)."""
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        raise StorageError("S3 尚未配置完整（bucket / access key / secret key）")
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
    canonical_headers = "".join("%s:%s\n" % (k, headers[k].strip()) for k in sorted(headers))
    query_pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    canonical_query = "&".join(
        "%s=%s" % (urllib.parse.quote(k, safe="-_.~"), urllib.parse.quote(v, safe="-_.~"))
        for k, v in sorted(query_pairs)
    )
    canonical_request = "\n".join(
        [method, parts.path, canonical_query, canonical_headers, signed_headers, payload_hash]
    )
    scope = date_stamp + "/" + cfg["region"] + "/s3/aws4_request"
    string_to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical_request.encode()).hexdigest()]
    )

    def _sign(key, msg):
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()

    k_signing = _sign(_sign(_sign(_sign(("AWS4" + cfg["secret"]).encode(), date_stamp),
                                   cfg["region"]), "s3"), "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode(), hashlib.sha256).hexdigest()
    out = {
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        "Authorization": (
            "AWS4-HMAC-SHA256 Credential=" + cfg["access"] + "/" + scope
            + ", SignedHeaders=" + signed_headers + ", Signature=" + signature
        ),
    }
    if extra:
        out.update(extra)
    return out


def _s3_presign_url(cfg, method, object_key, expires=900, query=None):
    """Generate a SigV4 query-authenticated presigned URL (UNSIGNED-PAYLOAD)."""
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        raise StorageError("S3 尚未配置完整")
    if method == "GET" and cfg.get("public_domain"):
        dom = cfg["public_domain"]
        if not dom.startswith("http"):
            dom = "https://" + dom
        return dom + "/" + urllib.parse.quote(object_key, safe="/-_.~")
    base_url = _s3_url(cfg, object_key, None)
    parts = urllib.parse.urlsplit(base_url)
    now = time.gmtime()
    amz_date = time.strftime("%Y%m%dT%H%M%SZ", now)
    date_stamp = time.strftime("%Y%m%d", now)
    scope = date_stamp + "/" + cfg["region"] + "/s3/aws4_request"
    q = dict(query or {})
    q["X-Amz-Algorithm"] = "AWS4-HMAC-SHA256"
    q["X-Amz-Credential"] = cfg["access"] + "/" + scope
    q["X-Amz-Date"] = amz_date
    q["X-Amz-Expires"] = str(int(expires))
    q["X-Amz-SignedHeaders"] = "host"
    canonical_query = "&".join(
        "%s=%s" % (urllib.parse.quote(str(k), safe="-_.~"), urllib.parse.quote(str(v), safe="-_.~"))
        for k, v in sorted(q.items())
    )
    canonical_headers = "host:" + parts.netloc + "\n"
    canonical_request = "\n".join(
        [method, parts.path, canonical_query, canonical_headers, "host", "UNSIGNED-PAYLOAD"]
    )
    string_to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical_request.encode()).hexdigest()]
    )

    def _sign(key, msg):
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()

    k_signing = _sign(_sign(_sign(_sign(("AWS4" + cfg["secret"]).encode(), date_stamp),
                                   cfg["region"]), "s3"), "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode(), hashlib.sha256).hexdigest()
    return base_url + "?" + canonical_query + "&X-Amz-Signature=" + signature


def _s3_head_size(cfg, object_key):
    status, headers, resp = _s3_open(cfg, "HEAD", object_key)
    resp.close()
    if status == 404:
        raise FileNotFoundError("s3 object not found")
    if status >= 400:
        raise StorageError("S3 HEAD 失败 HTTP %s" % status)
    return int(headers.get("content-length", "0"))


def _s3_open(cfg, method, object_key, query=None, payload_hash=None,
             body_file=None, body_len=None, extra=None):
    url = _s3_url(cfg, object_key, query)
    if payload_hash is None:
        payload_hash = hashlib.sha256(b"").hexdigest()
    headers = _s3_signed_headers(cfg, method, url, payload_hash, extra)
    if body_len is not None:
        headers["Content-Type"] = "application/octet-stream"
    try:
        return _http_open(url, method, headers, body_file, body_len)
    except (OSError, http.client.HTTPException) as e:
        raise StorageError("S3 连接失败: %s" % e)


def _s3_check(status, resp, method):
    if status == 404:
        resp.close()
        raise FileNotFoundError("s3 object not found")
    if status >= 400:
        raise StorageError("S3 %s 失败 HTTP %s: %s" % (method, status, _read_error_body(resp)))


def _s3_small(cfg, method, object_key, query=None, data=None):
    """Small request/response ops: DELETE, multipart init/complete/abort."""
    import io
    payload_hash = hashlib.sha256(data or b"").hexdigest()
    status, headers, resp = _s3_open(
        cfg, method, object_key, query=query, payload_hash=payload_hash,
        body_file=io.BytesIO(data) if data is not None else None,
        body_len=len(data) if data is not None else None,
    )
    _s3_check(status, resp, method)
    body = resp.read()
    resp.close()
    return headers, body


def _s3_put_file(cfg, key, path, size):
    if size <= S3_MULTIPART_THRESHOLD:
        with open(path, "rb") as fh:
            status, _h, resp = _s3_open(
                cfg, "PUT", key, payload_hash=_hash_file(path),
                body_file=fh, body_len=size)
        _s3_check(status, resp, "PUT")
        resp.read()
        resp.close()
        return
    # Multipart: single PUT is capped at 5 GB by S3; items here can be 10 GB.
    _h, body = _s3_small(cfg, "POST", key, query={"uploads": ""})
    m = re.search(rb"<UploadId>([^<]+)</UploadId>", body)
    if not m:
        raise StorageError("S3 分片上传初始化失败: %s" % body[:300].decode("utf-8", "replace"))
    upload_id = m.group(1).decode()
    etags = []
    try:
        offset = 0
        part_no = 1
        while offset < size:
            part_len = min(S3_PART_SIZE, size - offset)
            with open(path, "rb") as fh:
                fh.seek(offset)
                part = fh.read(part_len)
            import io
            status, headers, resp = _s3_open(
                cfg, "PUT", key,
                query={"partNumber": str(part_no), "uploadId": upload_id},
                payload_hash=hashlib.sha256(part).hexdigest(),
                body_file=io.BytesIO(part), body_len=part_len)
            _s3_check(status, resp, "PUT part")
            resp.read()
            resp.close()
            etag = headers.get("etag", "").strip('"')
            if not etag:
                raise StorageError("S3 分片 %d 未返回 ETag" % part_no)
            etags.append((part_no, etag))
            offset += part_len
            part_no += 1
        xml = ["<CompleteMultipartUpload>"]
        for n, etag in etags:
            xml.append("<Part><PartNumber>%d</PartNumber><ETag>\"%s\"</ETag></Part>" % (n, etag))
        xml.append("</CompleteMultipartUpload>")
        _h, body = _s3_small(cfg, "POST", key, query={"uploadId": upload_id},
                             data="".join(xml).encode())
        # Complete can return HTTP 200 with an <Error> body.
        if b"<Error>" in body:
            raise StorageError("S3 分片合并失败: %s" % body[:300].decode("utf-8", "replace"))
    except Exception:
        try:
            _s3_small(cfg, "DELETE", key, query={"uploadId": upload_id})
        except Exception:
            pass
        raise


# ---- WebDAV --------------------------------------------------------------- #
def _dav_cfg():
    s = get_settings()
    return {
        "url": s["webdav_url"].strip().rstrip("/"),
        "username": s["webdav_username"].strip(),
        "password": s["webdav_password"],
        "prefix": s["webdav_prefix"].strip().strip("/"),
    }


def _dav_object_key(cfg, code):
    prefix = cfg["prefix"]
    return (prefix + "/" if prefix else "") + code + ".bin"


def _dav_digest_header(cfg, method, uri, challenge):
    params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
    realm = params.get("realm", "")
    nonce = params.get("nonce", "")
    qop = params.get("qop", "")
    algorithm = params.get("algorithm", "MD5")
    if algorithm.upper() not in ("MD5", ""):
        raise StorageError("WebDAV 服务器要求不支持的 Digest 算法: " + algorithm)
    ha1 = hashlib.md5((cfg["username"] + ":" + realm + ":" + cfg["password"]).encode()).hexdigest()
    ha2 = hashlib.md5((method + ":" + uri).encode()).hexdigest()
    parts = [
        'username="%s"' % cfg["username"],
        'realm="%s"' % realm,
        'nonce="%s"' % nonce,
        'uri="%s"' % uri,
    ]
    if "auth" in qop.split(","):
        cnonce = secrets.token_hex(8)
        response = hashlib.md5(
            ("%s:%s:00000001:%s:auth:%s" % (ha1, nonce, cnonce, ha2)).encode()).hexdigest()
        parts += ['qop=auth', 'nc=00000001', 'cnonce="%s"' % cnonce]
    else:
        response = hashlib.md5(("%s:%s:%s" % (ha1, nonce, ha2)).encode()).hexdigest()
    parts.append('response="%s"' % response)
    if params.get("opaque"):
        parts.append('opaque="%s"' % params["opaque"])
    return "Digest " + ", ".join(parts)


def _dav_open(cfg, method, path, body_file=None, body_len=None, extra=None):
    """One WebDAV request with Basic/Digest auth and redirect following.
    body_file must be seekable so it can be resent after 401/redirect."""
    if not cfg["url"]:
        raise StorageError("WebDAV 尚未配置地址")
    url = cfg["url"] + "/" + urllib.parse.quote(path, safe="/")
    auth = None
    if cfg["username"]:
        token = base64.b64encode((cfg["username"] + ":" + cfg["password"]).encode()).decode()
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
        except (OSError, http.client.HTTPException) as e:
            raise StorageError("WebDAV 连接失败: %s" % e)
        if status == 401 and cfg["username"]:
            challenge = resp_headers.get("www-authenticate", "")
            resp.read()
            resp.close()
            if challenge.lower().startswith("digest") and not (auth or "").startswith("Digest"):
                uri = urllib.parse.urlsplit(url).path
                auth = _dav_digest_header(cfg, method, uri, challenge)
                continue
            raise StorageError("WebDAV 认证失败（用户名/密码不对）")
        if status in (301, 302, 307, 308) and resp_headers.get("location"):
            location = urllib.parse.urljoin(url, resp_headers["location"])
            resp.read()
            resp.close()
            # Credentials only follow redirects to the same host.
            if urllib.parse.urlsplit(location).netloc != urllib.parse.urlsplit(url).netloc:
                auth = None
            url = location
            continue
        return status, resp_headers, resp
    raise StorageError("WebDAV 重定向/认证次数过多")


def _dav_check(status, resp, method):
    if status == 404:
        resp.close()
        raise FileNotFoundError("webdav object not found")
    if status >= 400:
        raise StorageError("WebDAV %s 失败 HTTP %s: %s" % (method, status, _read_error_body(resp)))


def _dav_mkdirs(cfg, object_key):
    parts = object_key.split("/")[:-1]
    cur = ""
    for part in parts:
        cur = (cur + "/" + part) if cur else part
        try:
            status, _h, resp = _dav_open(cfg, "MKCOL", cur)
            resp.read()
            resp.close()
        except (StorageError, FileNotFoundError):
            pass  # already exists etc.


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
        raise StorageError("FTP 尚未配置主机")
    try:
        ftp = ftplib.FTP_TLS(timeout=60) if cfg["tls"] else ftplib.FTP(timeout=60)
        ftp.connect(cfg["host"], cfg["port"], timeout=60)
        ftp.login(cfg["username"] or "anonymous", cfg["password"] or "anonymous@")
        if cfg["tls"]:
            ftp.prot_p()
    except (OSError, ftplib.Error) as e:
        raise StorageError("FTP 连接/登录失败: %s" % e)
    return ftp


def _ftp_mkdirs(ftp, prefix):
    if not prefix:
        return
    cur = ""
    for part in prefix.split("/"):
        cur = (cur + "/" + part) if cur else part
        try:
            ftp.mkd(cur)
        except ftplib.Error:
            pass  # already exists etc.


# ---- SFTP ----------------------------------------------------------------- #
def _sftp_cfg():
    s = get_settings()
    return {
        "host": s["sftp_host"].strip(),
        "port": setting_int("sftp_port", 22) or 22,
        "username": s["sftp_username"].strip(),
        "password": s["sftp_password"],
        "prefix": s["sftp_prefix"].strip().strip("/"),
    }


def _sftp_connect(cfg):
    """Returns (transport, sftp_client). Host keys are accepted on first
    connect (TOFU without persistence) — acceptable for a ciphertext store,
    and documented in the install guide."""
    if not cfg["host"] or not cfg["username"]:
        raise StorageError("SFTP 尚未配置完整（主机 / 用户名）")
    try:
        import paramiko
    except ImportError:
        raise StorageError("服务器未安装 paramiko，SFTP 不可用（Docker 镜像已内置）")
    transport = None
    try:
        transport = paramiko.Transport((cfg["host"], cfg["port"]))
        transport.connect(username=cfg["username"], password=cfg["password"])
        return transport, paramiko.SFTPClient.from_transport(transport)
    except Exception as e:
        if transport is not None:
            transport.close()
        raise StorageError("SFTP 连接/登录失败: %s" % e)


def _sftp_mkdirs(sftp, prefix):
    if not prefix:
        return
    cur = ""
    for part in prefix.split("/"):
        cur = (cur + "/" + part) if cur else part
        try:
            sftp.stat(cur)
        except OSError:
            sftp.mkdir(cur)


def _prefixed_key(prefix, code):
    return (prefix + "/" if prefix else "") + code + ".bin"


# ---- dispatch ------------------------------------------------------------- #
def storage_save(backend, code, tmp_path):
    """Move/copy the spooled temp file into the backend. Returns storage_key.
    Remote backends stream from disk; the caller removes tmp_path."""
    size = os.path.getsize(tmp_path)
    if backend == "local":
        key = code + ".bin"
        os.replace(tmp_path, _local_path(key))
        return key
    if backend == "s3":
        cfg = _s3_cfg()
        key = _s3_object_key(cfg, code)
        _s3_put_file(cfg, key, tmp_path, size)
        return key
    if backend == "webdav":
        cfg = _dav_cfg()
        key = _dav_object_key(cfg, code)
        _dav_mkdirs(cfg, key)
        with open(tmp_path, "rb") as fh:
            status, _h, resp = _dav_open(cfg, "PUT", key, body_file=fh, body_len=size)
        _dav_check(status, resp, "PUT")
        resp.read()
        resp.close()
        return key
    if backend == "ftp":
        cfg = _ftp_cfg()
        key = _prefixed_key(cfg["prefix"], code)
        ftp = _ftp_connect(cfg)
        try:
            _ftp_mkdirs(ftp, cfg["prefix"])
            with open(tmp_path, "rb") as fh:
                ftp.storbinary("STOR " + key, fh, blocksize=STREAM_CHUNK)
        except (OSError, ftplib.Error) as e:
            raise StorageError("FTP 上传失败: %s" % e)
        finally:
            try:
                ftp.quit()
            except Exception:
                ftp.close()
        return key
    if backend == "sftp":
        cfg = _sftp_cfg()
        key = _prefixed_key(cfg["prefix"], code)
        transport, sftp = _sftp_connect(cfg)
        try:
            _sftp_mkdirs(sftp, cfg["prefix"])
            with open(tmp_path, "rb") as fh:
                sftp.putfo(fh, key, file_size=size)
        except OSError as e:
            raise StorageError("SFTP 上传失败: %s" % e)
        finally:
            sftp.close()
            transport.close()
        return key
    raise StorageError("未知存储后端: " + backend)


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


def storage_stream(backend, key, start=0, end=None):
    """Open ciphertext for streaming read of bytes [start, end] (end None =
    to EOF). Opens eagerly so missing objects raise before the response
    starts; returns an iterator the caller must exhaust or close."""
    limit = None if end is None else end - start + 1
    if backend == "local":
        path = _local_path(key)
        if not os.path.exists(path):
            raise FileNotFoundError("local blob missing")
        fh = open(path, "rb")
        fh.seek(start)
        return _stream_from(fh, limit)
    if backend == "s3":
        cfg = _s3_cfg()
        extra = {}
        if start or end is not None:
            extra["Range"] = "bytes=%d-%s" % (start, "" if end is None else end)
        status, _h, resp = _s3_open(cfg, "GET", key, extra=extra or None)
        _s3_check(status, resp, "GET")
        return _stream_from(resp, limit)
    if backend == "webdav":
        cfg = _dav_cfg()
        extra = {}
        if start or end is not None:
            extra["Range"] = "bytes=%d-%s" % (start, "" if end is None else end)
        status, _h, resp = _dav_open(cfg, "GET", key, extra=extra or None)
        _dav_check(status, resp, "GET")
        # A server ignoring Range returns 200 with the whole object; skip
        # the prefix ourselves so the caller still gets the right slice.
        if start and status == 200:
            to_skip = start
            while to_skip > 0:
                skipped = resp.read(min(STREAM_CHUNK, to_skip))
                if not skipped:
                    break
                to_skip -= len(skipped)
        return _stream_from(resp, limit)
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
            raise StorageError("FTP 读取失败: %s" % e)
        except (OSError, ftplib.Error) as e:
            ftp.close()
            raise StorageError("FTP 读取失败: %s" % e)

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
                sock.close()
                try:
                    ftp.voidresp()
                    ftp.quit()
                except Exception:
                    ftp.close()
        return gen()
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
        return gen()
    raise StorageError("未知存储后端: " + backend)


def storage_read(backend, key):
    return b"".join(storage_stream(backend, key))


def storage_delete(backend, key):
    try:
        if backend == "local":
            os.remove(_local_path(key))
        elif backend == "s3":
            _s3_small(_s3_cfg(), "DELETE", key)
        elif backend == "webdav":
            status, _h, resp = _dav_open(_dav_cfg(), "DELETE", key)
            resp.read()
            resp.close()
            if status >= 400 and status != 404:
                raise StorageError("WebDAV DELETE HTTP %s" % status)
        elif backend == "ftp":
            ftp = _ftp_connect(_ftp_cfg())
            try:
                ftp.delete(key)
            finally:
                try:
                    ftp.quit()
                except Exception:
                    ftp.close()
        elif backend == "sftp":
            transport, sftp = _sftp_connect(_sftp_cfg())
            try:
                sftp.remove(key)
            finally:
                sftp.close()
                transport.close()
    except (OSError, FileNotFoundError, StorageError, ftplib.Error):
        pass


def storage_test(backend):
    """Write + read back + delete a tiny probe object. Returns (ok, message)."""
    probe_code = "probe" + secrets.token_hex(3)
    tmp = os.path.join(TMP_DIR, probe_code + ".part")
    payload = ("wjkdg-storage-test-" + probe_code).encode()
    try:
        with open(tmp, "wb") as fh:
            fh.write(payload)
        key = storage_save(backend, probe_code, tmp)
        back = storage_read(backend, key)
        storage_delete(backend, key)
        if back != payload:
            return False, "回读内容不一致"
        return True, "连接正常，写入/读取/删除都通过"
    except FileNotFoundError:
        return False, "写入后回读不到（对象不存在）"
    except StorageError as e:
        return False, str(e)
    except Exception as e:  # keep the admin UI informative
        return False, "异常: %s" % e
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


# --------------------------------------------------------------------------- #
# items
# --------------------------------------------------------------------------- #
def delete_item(code):
    with db() as conn:
        row = conn.execute("SELECT backend, storage_key, files FROM items WHERE code = ?", (code,)).fetchone()
    if row:
        keys = []
        if "files" in row.keys() and row["files"]:
            try:
                keys = [f["key"] for f in json.loads(row["files"])]
            except Exception:
                keys = []
        if not keys:
            keys = [row["storage_key"] or (code + ".bin")]
        for k in keys:
            storage_delete(row["backend"], k)
    with db() as conn:
        conn.execute("DELETE FROM items WHERE code = ?", (code,))


def get_item(code, include_burned=False):
    with db() as conn:
        row = conn.execute("SELECT * FROM items WHERE code = ?", (code,)).fetchone()
    if row is None:
        return None
    if row["expires"] <= int(time.time()):
        delete_item(code)
        return "expired"
    if not include_burned and row["burn"] and row["downloads"] > 0:
        return None
    return row


def new_code():
    with db() as conn:
        while True:
            code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(6))
            if conn.execute("SELECT 1 FROM items WHERE code = ?", (code,)).fetchone() is None:
                return code


# --------------------------------------------------------------------------- #
# public routes
# --------------------------------------------------------------------------- #
@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval' https://challenges.cloudflare.com; "
        "worker-src 'self'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; "
        "connect-src 'self' https:; frame-src 'self' https://challenges.cloudflare.com; "
        "object-src 'none'; base-uri 'self'; form-action 'self'"
    )
    if request.path.startswith("/static/") or request.path in (
        "/favicon.ico",
        "/favicon.svg",
        "/apple-touch-icon.png",
    ):
        resp.headers["Cache-Control"] = "public, max-age=604800"
    return resp


@app.route("/sw.js")
def service_worker():
    resp = send_from_directory(app.static_folder, "sw.js", mimetype="application/javascript")
    resp.headers["Cache-Control"] = "no-cache"
    resp.headers["Service-Worker-Allowed"] = "/"
    return resp


@app.route("/robots.txt")
def robots():
    return app.response_class("User-agent: *\nDisallow: /api/\nDisallow: /admin\n", mimetype="text/plain")

@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.route("/inbox/<code>")
@app.route("/inbox/<code>/manage")
def inbox_page(code):
    return send_from_directory(app.static_folder, "index.html")


@app.route("/admin")
def admin_page():
    return send_from_directory(app.static_folder, "admin.html")


@app.route("/favicon.ico")
def favicon_ico():
    return send_from_directory(app.static_folder, "favicon.ico", mimetype="image/x-icon")


@app.route("/favicon.svg")
def favicon_svg():
    return send_from_directory(app.static_folder, "favicon.svg", mimetype="image/svg+xml")


@app.route("/apple-touch-icon.png")
def apple_touch_icon():
    return send_from_directory(app.static_folder, "apple-touch-icon.png")


@app.route("/api/health")
def health():
    return jsonify({"ok": True})


@app.route("/api/config")
def public_config():
    return jsonify(
        {
            "uploads_enabled": get_setting("uploads_enabled") == "1",
            "max_file_size_mb": effective_max_bytes() // (1024 * 1024),
            "max_file_bytes": effective_max_bytes(),
            "max_single_bytes": effective_single_bytes(),
            "max_files": effective_max_files(),
            "max_text_chars": setting_int("max_text_chars", 200000),
            "expiry_options": sorted(EXPIRY_OPTIONS),
            "turnstile_site_key": get_setting("turnstile_site_key") if get_setting("turnstile_secret_key") else "",
            "turnstile_appearance": get_setting("turnstile_appearance") or "interaction-only",
            "donate_wechat_qr": get_setting("donate_wechat_qr") or "",
            "donate_alipay_qr": get_setting("donate_alipay_qr") or "",
        }
    )


@app.route("/api/upload", methods=["POST"])
def upload():
    if get_setting("uploads_enabled") != "1":
        return jsonify({"error": "uploads_disabled"}), 403
    blob = request.files.get("blob")
    if blob is None:
        return jsonify({"error": "missing_blob"}), 400
    kind = request.form.get("kind", "")
    if kind not in ("file", "text"):
        return jsonify({"error": "bad_kind"}), 400
    try:
        expires_in = int(request.form.get("expires_in", "86400"))
    except ValueError:
        return jsonify({"error": "bad_expiry"}), 400
    if expires_in not in EXPIRY_OPTIONS:
        return jsonify({"error": "bad_expiry"}), 400
    burn = 1 if request.form.get("burn") == "1" else 0
    kdf = _kdf_version(request.form.get("kdf"))
    requested_code = (request.form.get("code") or "").strip().upper()
    if requested_code:
        if len(requested_code) != 6 or any(c not in CODE_ALPHABET for c in requested_code):
            return jsonify({"error": "bad_code"}), 400
        with db() as conn:
            taken = conn.execute("SELECT 1 FROM items WHERE code = ?", (requested_code,)).fetchone()
        if taken:
            return jsonify({"error": "code_taken"}), 409

    max_bytes = effective_max_bytes()
    if kind == "text":
        # ciphertext is ~1x the UTF-8 text; allow 3 bytes/char + overhead
        max_bytes = min(max_bytes, setting_int("max_text_chars", 200000) * 3 + 4096)

    err = _turnstile_error(request.form.get("cf_turnstile_response", ""), request.form.get("upload_ticket", ""))
    if err:
        return err
    ip_hash = client_ip_hash()
    with db() as conn:
        total = conn.execute("SELECT COUNT(*) AS c FROM items").fetchone()["c"]
        max_total = setting_int("max_items_total", 0)
        if max_total > 0 and total >= max_total:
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

    tmp_path = os.path.join(TMP_DIR, secrets.token_hex(8) + ".part")
    size = 0
    try:
        with open(tmp_path, "wb") as out:
            while True:
                chunk = blob.stream.read(1024 * 256)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    return jsonify({"error": "too_large"}), 413
                out.write(chunk)
        if size == 0:
            return jsonify({"error": "empty"}), 400
        err = _disk_guard_error(size, already_on_disk=size)
        if err:
            return err

        backend = get_setting("default_backend")
        if backend not in BACKENDS:
            backend = "local"
        code = requested_code or new_code()
        try:
            storage_key = storage_save(backend, code, tmp_path)
        except StorageError as e:
            return jsonify({"error": "storage_error", "detail": str(e)}), 502

        now = int(time.time())
        with db() as conn:
            conn.execute(
                "INSERT INTO items (code, kind, size, created, expires, burn, backend, storage_key, ip_hash, kdf)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (code, kind, size, now, now + expires_in, burn, backend, storage_key, ip_hash, kdf),
            )
        return jsonify({"code": code, "expires_at": now + expires_in, "size": size, "backend": backend})
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


# --------------------------------------------------------------------------- #
# chunked upload (parallel parts -> assemble -> store)
# Long-haul single streams get throttled/lossy; the browser uploads the
# ciphertext in 4 MB parts with several connections in parallel and retries
# per part. Sessions live in TMP_DIR/up-<id>/ and are cleaned up after 1 h.
# --------------------------------------------------------------------------- #
UPLOAD_CHUNK_MAX = 8 * 1024 * 1024


def _validate_code(requested_code):
    if len(requested_code) != 6 or any(c not in CODE_ALPHABET for c in requested_code):
        return jsonify({"error": "bad_code"}), 400
    with db() as conn:
        taken = conn.execute("SELECT 1 FROM items WHERE code = ?", (requested_code,)).fetchone()
    if taken:
        return jsonify({"error": "code_taken"}), 409
    return None


def _disk_guard_error(total_size, already_on_disk=0):
    """Refuse a local-backend upload that would eat into the free-disk reserve.

    The locker shares its host (and disk) with other sites, and uploads are
    anonymous: without this, a handful of max-size items can fill the disk
    and take every site on the box down. already_on_disk counts bytes of
    this same upload already written (chunk parts / assembled tmp), so the
    check at completion does not double-count them.
    """
    if not total_size or get_setting("default_backend") != "local":
        return None
    reserve_gb = setting_int("min_free_disk_gb", 15)
    if reserve_gb <= 0:
        return None
    try:
        free = shutil.disk_usage(DATA_DIR).free
    except OSError:
        return None
    if free + already_on_disk - total_size < reserve_gb * 1024 ** 3:
        return jsonify({"error": "disk_full"}), 429
    return None


def _upload_ticket():
    exp = int(time.time()) + 600
    msg = f"{client_ip_hash()}.{exp}".encode()
    sig = hmac.new(app.secret_key if isinstance(app.secret_key, bytes) else str(app.secret_key).encode(), msg, hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"

def _ticket_ok(ticket):
    try:
        exp_s, sig = str(ticket).split(".", 1)
        exp = int(exp_s)
    except Exception:
        return False
    if exp < int(time.time()):
        return False
    msg = f"{client_ip_hash()}.{exp}".encode()
    want = hmac.new(app.secret_key if isinstance(app.secret_key, bytes) else str(app.secret_key).encode(), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, want)

def _turnstile_error(token, ticket=""):
    if ticket and _ticket_ok(ticket):
        return None
    """Cloudflare Turnstile human check. Disabled unless both keys are set."""
    site = get_setting("turnstile_site_key")
    secret = get_setting("turnstile_secret_key")
    if not site or not secret:
        return None
    if not token:
        return jsonify({"error": "captcha_required"}), 403
    try:
        body = urllib.parse.urlencode({"secret": secret, "response": token}).encode()
        req = urllib.request.Request(
            "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            data=body, headers={"User-Agent": "filecodebox"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            ok = json.loads(resp.read().decode()).get("success") is True
    except Exception:
        ok = False
    if not ok:
        return jsonify({"error": "captcha_failed"}), 403
    return None

def _limits_error(kind, total_size, ip_hash, already_on_disk=0):
    """Shared quota checks for single-shot and chunked uploads."""
    if get_setting("uploads_enabled") != "1":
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
    return _disk_guard_error(total_size, already_on_disk)


def _store_and_insert(tmp_path, code, kind, size, expires_in, burn, kdf, ip_hash):
    backend = get_setting("default_backend")
    if backend not in BACKENDS:
        backend = "local"
    storage_key = storage_save(backend, code, tmp_path)
    now = int(time.time())
    with db() as conn:
        conn.execute(
            "INSERT INTO items (code, kind, size, created, expires, burn, backend, storage_key, ip_hash, kdf)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (code, kind, size, now, now + expires_in, burn, backend, storage_key, ip_hash, kdf),
        )
    return {"code": code, "expires_at": now + expires_in, "size": size, "backend": backend}


def _session_dir(upload_id):
    if not upload_id or not re.fullmatch(r"[a-f0-9]{16}", upload_id):
        return None
    return os.path.join(TMP_DIR, "up-" + upload_id)


def _load_session(upload_id):
    sdir = _session_dir(upload_id)
    if not sdir or not os.path.isdir(sdir):
        return None, None
    try:
        with open(os.path.join(sdir, "meta.json")) as fh:
            return sdir, json.load(fh)
    except (OSError, ValueError):
        return None, None


@app.route("/api/upload/init", methods=["POST"])
def upload_init():
    data = request.get_json(silent=True) or {}
    kind = data.get("kind", "")
    if kind not in ("file", "text"):
        return jsonify({"error": "bad_kind"}), 400
    try:
        expires_in = int(data.get("expires_in", 86400))
        total_size = int(data.get("total_size", 0))
        chunks = int(data.get("chunks", 0))
    except (TypeError, ValueError):
        return jsonify({"error": "bad_params"}), 400
    if expires_in not in EXPIRY_OPTIONS:
        return jsonify({"error": "bad_expiry"}), 400
    if total_size <= 0 or not (1 <= chunks <= 3000):
        return jsonify({"error": "bad_params"}), 400
    requested_code = (data.get("code") or "").strip().upper()
    if requested_code:
        err = _validate_code(requested_code)
        if err:
            return err
    err = _turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
    if err:
        return err
    ip_hash = client_ip_hash()
    err = _limits_error(kind, total_size, ip_hash)
    if err:
        return err
    upload_id = secrets.token_hex(8)
    sdir = _session_dir(upload_id)
    os.makedirs(sdir, exist_ok=True)
    meta = {
        "kind": kind,
        "expires_in": expires_in,
        "burn": 1 if data.get("burn") else 0,
        "code": requested_code,
        "kdf": _kdf_version(data.get("kdf")),
        "total_size": total_size,
        "chunks": chunks,
        "ip_hash": ip_hash,
        "created": int(time.time()),
    }
    with open(os.path.join(sdir, "meta.json"), "w") as fh:
        json.dump(meta, fh)
    return jsonify({"upload_id": upload_id, "upload_ticket": _upload_ticket()})


@app.route("/api/upload/part", methods=["POST"])
def upload_part():
    upload_id = request.form.get("upload_id", "")
    sdir, meta = _load_session(upload_id)
    if meta is None:
        return jsonify({"error": "no_session"}), 404
    try:
        index = int(request.form.get("index", "-1"))
    except ValueError:
        return jsonify({"error": "bad_index"}), 400
    if not (0 <= index < meta["chunks"]):
        return jsonify({"error": "bad_index"}), 400
    chunk = request.files.get("chunk")
    if chunk is None:
        return jsonify({"error": "missing_chunk"}), 400
    path = os.path.join(sdir, "part-%05d" % index)
    size = 0
    with open(path, "wb") as out:
        while True:
            data = chunk.stream.read(1024 * 256)
            if not data:
                break
            size += len(data)
            if size > UPLOAD_CHUNK_MAX:
                out.close()
                os.remove(path)
                return jsonify({"error": "chunk_too_large"}), 413
            out.write(data)
    part_names = [n for n in os.listdir(sdir) if n.startswith("part-")]
    received_bytes = sum(os.path.getsize(os.path.join(sdir, n)) for n in part_names)
    if received_bytes > meta["total_size"]:
        # Declared total was checked at init; parts beyond it are abuse and
        # would otherwise let one session park far more than the cap on disk.
        shutil.rmtree(sdir, ignore_errors=True)
        return jsonify({"error": "too_large"}), 413
    return jsonify({"ok": True, "received": len(part_names)})


@app.route("/api/upload/complete", methods=["POST"])
def upload_complete():
    data = request.get_json(silent=True) or {}
    upload_id = data.get("upload_id", "")
    sdir, meta = _load_session(upload_id)
    if meta is None:
        return jsonify({"error": "no_session"}), 404
    parts = []
    for i in range(meta["chunks"]):
        p = os.path.join(sdir, "part-%05d" % i)
        if not os.path.exists(p):
            return jsonify({"error": "missing_parts"}), 400
        parts.append(p)
    tmp_path = os.path.join(TMP_DIR, secrets.token_hex(8) + ".part")
    size = 0
    try:
        with open(tmp_path, "wb") as out:
            for p in parts:
                with open(p, "rb") as fh:
                    while True:
                        data = fh.read(1024 * 256)
                        if not data:
                            break
                        size += len(data)
                        out.write(data)
        if size != meta["total_size"]:
            os.remove(tmp_path)
            shutil.rmtree(sdir, ignore_errors=True)
            return jsonify({"error": "size_mismatch"}), 400
        err = _limits_error(meta["kind"], size, meta["ip_hash"], already_on_disk=size)
        if err:
            os.remove(tmp_path)
            shutil.rmtree(sdir, ignore_errors=True)
            return err
        code = meta["code"] or new_code()
        if meta["code"]:
            err = _validate_code(meta["code"])
            if err:
                os.remove(tmp_path)
                shutil.rmtree(sdir, ignore_errors=True)
                return err
        result = _store_and_insert(
            tmp_path, code, meta["kind"], size, meta["expires_in"],
            meta["burn"], meta["kdf"], meta["ip_hash"],
        )
        return jsonify(result)
    except StorageError as e:
        return jsonify({"error": "storage_error", "detail": str(e)}), 502
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        shutil.rmtree(sdir, ignore_errors=True)


@app.route("/api/upload/abort", methods=["POST"])
def upload_abort():
    data = request.get_json(silent=True) or {}
    sdir = _session_dir(data.get("upload_id", ""))
    if sdir:
        shutil.rmtree(sdir, ignore_errors=True)
    return jsonify({"ok": True})


def _direct_meta_path(session_id):
    if not session_id or not re.fullmatch(r"[a-f0-9]{16}", session_id):
        return None
    return os.path.join(TMP_DIR, "dup-" + session_id + ".json")


@app.route("/api/upload/direct/init", methods=["POST"])
def upload_direct_init():
    if get_setting("default_backend") != "s3":
        return jsonify({"direct": False})
    cfg = _s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return jsonify({"direct": False})
    data = request.get_json(silent=True) or {}
    kind = data.get("kind", "")
    if kind not in ("file", "text"):
        return jsonify({"error": "bad_kind"}), 400
    try:
        expires_in = int(data.get("expires_in", 86400))
        total_size = int(data.get("total_size", 0))
    except (TypeError, ValueError):
        return jsonify({"error": "bad_params"}), 400
    if expires_in not in EXPIRY_OPTIONS or total_size <= 0:
        return jsonify({"error": "bad_params"}), 400
    requested_code = (data.get("code") or "").strip().upper()
    if requested_code:
        err = _validate_code(requested_code)
        if err:
            return err
    err = _turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
    if err:
        return err
    ip_hash = client_ip_hash()
    err = _limits_error(kind, total_size, ip_hash)
    if err:
        return err
    code = requested_code or new_code()
    key = _s3_object_key(cfg, code)
    session_id = secrets.token_hex(8)
    try:
        if total_size <= S3_MULTIPART_THRESHOLD:
            put_url = _s3_presign_url(cfg, "PUT", key, expires=1800)
            meta = {
                "code": code, "key": key, "kind": kind, "total_size": total_size,
                "expires_in": expires_in, "burn": 1 if data.get("burn") else 0,
                "kdf": _kdf_version(data.get("kdf")), "ip_hash": ip_hash,
                "multipart": False, "s3_upload_id": "", "created": int(time.time()),
            }
            with open(_direct_meta_path(session_id), "w") as fh:
                json.dump(meta, fh)
            return jsonify({"direct": True, "session_id": session_id, "upload_ticket": _upload_ticket(), "multipart": False, "url": put_url})
        else:
            part_size = max(8 * 1024 * 1024, (total_size + 999) // 1000)
            num_parts = (total_size + part_size - 1) // part_size
            _h, body = _s3_small(cfg, "POST", key, query={"uploads": ""})
            m = re.search(rb"<UploadId>([^<]+)</UploadId>", body)
            if not m:
                return jsonify({"direct": False})
            s3_uid = m.group(1).decode()
            urls = [
                _s3_presign_url(cfg, "PUT", key, expires=3600, query={"partNumber": str(i), "uploadId": s3_uid})
                for i in range(1, num_parts + 1)
            ]
            meta = {
                "code": code, "key": key, "kind": kind, "total_size": total_size,
                "expires_in": expires_in, "burn": 1 if data.get("burn") else 0,
                "kdf": _kdf_version(data.get("kdf")), "ip_hash": ip_hash,
                "multipart": True, "s3_upload_id": s3_uid, "num_parts": num_parts,
                "created": int(time.time()),
            }
            with open(_direct_meta_path(session_id), "w") as fh:
                json.dump(meta, fh)
            return jsonify({
                "direct": True, "session_id": session_id, "upload_ticket": _upload_ticket(), "multipart": True,
                "part_size": part_size, "urls": urls,
            })
    except StorageError:
        return jsonify({"direct": False})


@app.route("/api/upload/direct/complete", methods=["POST"])
def upload_direct_complete():
    data = request.get_json(silent=True) or {}
    mpath = _direct_meta_path(data.get("session_id", ""))
    if not mpath or not os.path.exists(mpath):
        return jsonify({"error": "no_session"}), 404
    try:
        with open(mpath) as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        return jsonify({"error": "no_session"}), 404
    cfg = _s3_cfg()
    try:
        if meta["multipart"]:
            etags = data.get("etags") or []
            if len(etags) != meta.get("num_parts"):
                return jsonify({"error": "missing_parts"}), 400
            xml_parts = ["<CompleteMultipartUpload>"]
            for idx, etag in enumerate(etags, 1):
                clean = str(etag).strip().strip('"')
                if not re.fullmatch(r"[A-Za-z0-9._-]+", clean):
                    return jsonify({"error": "bad_etag"}), 400
                xml_parts.append("<Part><PartNumber>%d</PartNumber><ETag>\"%s\"</ETag></Part>" % (idx, clean))
            xml_parts.append("</CompleteMultipartUpload>")
            _s3_small(cfg, "POST", meta["key"], query={"uploadId": meta["s3_upload_id"]},
                      data="".join(xml_parts).encode())
        actual_size = _s3_head_size(cfg, meta["key"])
        if actual_size != meta["total_size"]:
            try:
                _s3_small(cfg, "DELETE", meta["key"])
            except Exception:
                pass
            return jsonify({"error": "size_mismatch"}), 400
        err = _validate_code(meta["code"])
        if err:
            try:
                _s3_small(cfg, "DELETE", meta["key"])
            except Exception:
                pass
            return err
        now = int(time.time())
        with db() as conn:
            conn.execute(
                "INSERT INTO items (code, kind, size, created, expires, burn, backend, storage_key, ip_hash, kdf)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (meta["code"], meta["kind"], actual_size, now, now + meta["expires_in"],
                 meta["burn"], "s3", meta["key"], meta["ip_hash"], meta["kdf"]),
            )
        return jsonify({
            "code": meta["code"],
            "expires_at": now + meta["expires_in"],
            "size": actual_size,
            "backend": "s3",
        })
    except (StorageError, FileNotFoundError) as e:
        return jsonify({"error": "storage_error", "detail": str(e)}), 502
    finally:
        try:
            os.remove(mpath)
        except OSError:
            pass


@app.route("/api/upload/direct/abort", methods=["POST"])
def upload_direct_abort():
    data = request.get_json(silent=True) or {}
    mpath = _direct_meta_path(data.get("session_id", ""))
    if mpath and os.path.exists(mpath):
        try:
            with open(mpath) as fh:
                meta = json.load(fh)
            if meta.get("multipart") and meta.get("s3_upload_id"):
                _s3_small(_s3_cfg(), "DELETE", meta["key"], query={"uploadId": meta["s3_upload_id"]})
        except Exception:
            pass
        try:
            os.remove(mpath)
        except OSError:
            pass
    return jsonify({"ok": True})


@app.route("/api/fetch/<code>/url")
def fetch_direct_url(code):
    if _pickup_blocked():
        return jsonify({"error": "too_many_attempts"}), 429
    code = code.upper()
    row = get_item(code)
    if row is None:
        _pickup_failed()
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    if row["burn"] or row["backend"] != "s3":
        return jsonify({"direct": False})
    cfg = _s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return jsonify({"direct": False})
    try:
        url = _s3_presign_url(cfg, "GET", row["storage_key"] or _s3_object_key(cfg, code), expires=900)
        with db() as conn:
            conn.execute("UPDATE items SET downloads = downloads + 1 WHERE code = ?", (code,))
        return jsonify({"direct": True, "url": url})
    except StorageError:
        return jsonify({"direct": False})



# --------------------------------------------------------------------------- #
# v3 multi-file direct R2: per-file objects, browser chunk-encrypts (4MiB
# AES-GCM chunks) and PUTs parts straight to R2; server only signs + metadata.
# --------------------------------------------------------------------------- #
V3_PART_SIZE = 8 * 1024 * 1024 + 16  # ct chunk = 8MiB plain + GCM tag (R2 part >=5MiB)
V3_MAX_FILES = 30
V3_MAX_SINGLE = 10 * 1024 * 1024 * 1024 + 16 * 1024 * 1024  # 10GB single + overhead

@app.route("/api/upload/direct3/init", methods=["POST"])
def upload_direct3_init():
    if get_setting("default_backend") != "s3":
        return jsonify({"direct": False})
    cfg = _s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return jsonify({"direct": False})
    data = request.get_json(silent=True) or {}
    try:
        expires_in = int(data.get("expires_in", 86400))
        sizes = [int(x) for x in (data.get("sizes") or [])]
    except (TypeError, ValueError):
        return jsonify({"error": "bad_params"}), 400
    if expires_in not in EXPIRY_OPTIONS or not (1 <= len(sizes) <= effective_max_files()):
        return jsonify({"error": "bad_params"}), 400
    if any(sz <= 0 or sz > effective_single_bytes() + 16 * 1024 * 1024 for sz in sizes):
        return jsonify({"error": "too_large"}), 413
    total = sum(sizes)
    requested_code = (data.get("code") or "").strip().upper()
    if requested_code:
        err = _validate_code(requested_code)
        if err:
            return err
    err = _turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
    if err:
        return err
    ip_hash = client_ip_hash()
    err = _limits_error("file", total, ip_hash)
    if err:
        return err
    code = requested_code or new_code()
    session_id = secrets.token_hex(8)
    files_meta = []
    out_files = []
    try:
        for i, sz in enumerate(sizes):
            key = "%s/%s-%s-%d.bin" % (cfg["prefix"], code, secrets.token_hex(8), i)
            if sz <= V3_PART_SIZE + 12:
                url = _s3_presign_url(cfg, "PUT", key, expires=3600)
                files_meta.append({"key": key, "size": sz, "multipart": False, "s3_upload_id": "", "num_parts": 1})
                out_files.append({"multipart": False, "url": url})
            else:
                # first part carries 12B base IV + first ct chunk
                part_size = V3_PART_SIZE
                num_parts = (sz + part_size - 1) // part_size
                _h, body = _s3_small(cfg, "POST", key, query={"uploads": ""})
                m = re.search(rb"<UploadId>([^<]+)</UploadId>", body)
                if not m:
                    raise StorageError("multipart init failed")
                uid = m.group(1).decode()
                urls = [_s3_presign_url(cfg, "PUT", key, expires=7200,
                        query={"partNumber": str(n), "uploadId": uid})
                        for n in range(1, num_parts + 1)]
                files_meta.append({"key": key, "size": sz, "multipart": True,
                                   "s3_upload_id": uid, "num_parts": num_parts, "part_size": part_size})
                out_files.append({"multipart": True, "part_size": part_size, "urls": urls})
    except StorageError:
        for fm in files_meta:
            if fm["multipart"]:
                try: _s3_small(cfg, "DELETE", fm["key"], query={"uploadId": fm["s3_upload_id"]})
                except Exception: pass
        return jsonify({"direct": False})
    meta = {"code": code, "kind": "file", "total_size": total, "expires_in": expires_in,
            "burn": 1 if data.get("burn") else 0, "kdf": _kdf_version(data.get("kdf")),
            "ip_hash": ip_hash, "files": files_meta, "created": int(time.time()), "v3": True}
    with open(_direct_meta_path(session_id), "w") as fh:
        json.dump(meta, fh)
    return jsonify({"direct": True, "session_id": session_id, "upload_ticket": _upload_ticket(), "files": out_files})


@app.route("/api/upload/direct3/complete", methods=["POST"])
def upload_direct3_complete():
    data = request.get_json(silent=True) or {}
    mpath = _direct_meta_path(data.get("session_id", ""))
    if not mpath or not os.path.exists(mpath):
        return jsonify({"error": "no_session"}), 404
    try:
        with open(mpath) as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        return jsonify({"error": "no_session"}), 404
    if not meta.get("v3"):
        return jsonify({"error": "bad_session"}), 400
    cfg = _s3_cfg()
    etags_all = data.get("etags") or []
    try:
        for idx, fm in enumerate(meta["files"]):
            if fm["multipart"]:
                etags = etags_all[idx] if idx < len(etags_all) else []
                if len(etags) != fm["num_parts"]:
                    return jsonify({"error": "missing_parts"}), 400
                xml = ["<CompleteMultipartUpload>"]
                for n, etag in enumerate(etags, 1):
                    clean = str(etag).strip().strip('"')
                    if not re.fullmatch(r"[A-Za-z0-9._-]+", clean):
                        return jsonify({"error": "bad_etag"}), 400
                    xml.append('<Part><PartNumber>%d</PartNumber><ETag>"%s"</ETag></Part>' % (n, clean))
                xml.append("</CompleteMultipartUpload>")
                _s3_small(cfg, "POST", fm["key"], query={"uploadId": fm["s3_upload_id"]},
                          data="".join(xml).encode())
            if _s3_head_size(cfg, fm["key"]) != fm["size"]:
                raise StorageError("size_mismatch")
        err = _validate_code(meta["code"])
        if err:
            for fm in meta["files"]:
                storage_delete("s3", fm["key"])
            return err
        now = int(time.time())
        manifest = json.dumps([{"key": fm["key"], "size": fm["size"]} for fm in meta["files"]])
        with db() as conn:
            conn.execute(
                "INSERT INTO items (code, kind, size, created, expires, burn, backend, storage_key, ip_hash, kdf, files)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (meta["code"], "file", meta["total_size"], now, now + meta["expires_in"],
                 meta["burn"], "s3", meta["files"][0]["key"], meta["ip_hash"], meta["kdf"], manifest),
            )
        return jsonify({"code": meta["code"], "expires_at": now + meta["expires_in"],
                        "size": meta["total_size"], "backend": "s3"})
    except (StorageError, FileNotFoundError) as e:
        return jsonify({"error": "storage_error", "detail": str(e)}), 502
    finally:
        try: os.remove(mpath)
        except OSError: pass


@app.route("/api/upload/direct3/abort", methods=["POST"])
def upload_direct3_abort():
    data = request.get_json(silent=True) or {}
    mpath = _direct_meta_path(data.get("session_id", ""))
    if mpath and os.path.exists(mpath):
        try:
            with open(mpath) as fh:
                meta = json.load(fh)
            cfg = _s3_cfg()
            for fm in meta.get("files", []):
                if fm.get("multipart") and fm.get("s3_upload_id"):
                    try: _s3_small(cfg, "DELETE", fm["key"], query={"uploadId": fm["s3_upload_id"]})
                    except Exception: pass
                storage_delete("s3", fm["key"])
        except Exception:
            pass
        try: os.remove(mpath)
        except OSError: pass
    return jsonify({"ok": True})


@app.route("/api/fetch/<code>/urls")
def fetch_direct_urls(code):
    if _pickup_blocked():
        return jsonify({"error": "too_many_attempts"}), 429
    code = code.upper()
    row = get_item(code)
    if row is None:
        _pickup_failed()
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    if row["backend"] != "s3" or not ("files" in row.keys() and row["files"]):
        return jsonify({"direct": False})
    cfg = _s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return jsonify({"direct": False})
    try:
        manifest = json.loads(row["files"])
        ttl = 1800 if row["burn"] else 3600
        urls = [_s3_presign_url(cfg, "GET", f["key"], expires=ttl) for f in manifest]
        fallback_urls = None
        if cfg.get("public_domain"):
            direct_cfg = dict(cfg, public_domain="")
            fallback_urls = [_s3_presign_url(direct_cfg, "GET", f["key"], expires=ttl) for f in manifest]
        with db() as conn:
            if row["burn"]:
                # Burn-after-read: atomically consume on first link issuance so
                # concurrent or repeated /urls calls cannot renew or re-fetch it.
                cur = conn.execute(
                    "UPDATE items SET downloads = downloads + 1, expires = MIN(expires, ?) "
                    "WHERE code = ? AND downloads = 0",
                    (int(time.time()) + ttl + 60, code),
                )
                if cur.rowcount == 0:
                    return jsonify({"error": "not_found"}), 404
            else:
                conn.execute("UPDATE items SET downloads = downloads + 1 WHERE code = ?", (code,))
        out = {"direct": True, "urls": urls,
               "sizes": [f["size"] for f in manifest], "burn": bool(row["burn"])}
        if fallback_urls:
            out["fallback_urls"] = fallback_urls
        return jsonify(out)
    except StorageError:
        return jsonify({"direct": False})


@app.route("/api/fetch/<code>/burned", methods=["POST"])
def fetch_burned(code):
    if _pickup_blocked():
        return jsonify({"error": "too_many_attempts"}), 429
    code = code.upper()
    row = get_item(code, include_burned=True)
    if row is None:
        _pickup_failed()
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"ok": True})
    # Only delete burn items whose download links were actually issued.
    if row["burn"] and row["downloads"] > 0:
        delete_item(code)
    return jsonify({"ok": True})



# pickup brute-force guard: failed code lookups per IP (DB, shared by workers)
def _pickup_blocked():
    cutoff = int(time.time()) - 60
    with db() as conn:
        c = conn.execute(
            "SELECT COUNT(*) AS c FROM pickup_fails WHERE ip_hash = ? AND ts >= ?",
            (client_ip_hash(), cutoff),
        ).fetchone()["c"]
    return c >= 10

def _pickup_failed():
    with db() as conn:
        conn.execute(
            "INSERT INTO pickup_fails (ip_hash, ts) VALUES (?, ?)",
            (client_ip_hash(), int(time.time())),
        )

@app.route("/api/item/<code>")
def item_info(code):
    if _pickup_blocked():
        return jsonify({"error": "too_many_attempts"}), 429
    row = get_item(code.upper())
    if row is None:
        _pickup_failed()
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    return jsonify(
        {
            "code": row["code"],
            "kind": row["kind"],
            "size": row["size"],
            "created": row["created"],
            "expires": row["expires"],
            "burn": bool(row["burn"]),
            "downloads": row["downloads"],
            "kdf": int(row["kdf"]) if "kdf" in row.keys() and row["kdf"] is not None else 0,
            "v3": bool("files" in row.keys() and row["files"]),
            "file_count": len(json.loads(row["files"])) if ("files" in row.keys() and row["files"]) else 1,
        }
    )


@app.route("/api/fetch/<code>")
def fetch(code):
    if _pickup_blocked():
        return jsonify({"error": "too_many_attempts"}), 429
    code = code.upper()
    row = get_item(code)
    if row is None:
        _pickup_failed()
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    total = row["size"]
    status = 200
    start, end = 0, total - 1
    count_download = True
    range_header = request.headers.get("Range")
    if range_header and not row["burn"]:
        # Range lets the browser pull the ciphertext over several parallel
        # connections; burn-after-read items always go in one full response.
        m = re.fullmatch(r"bytes=(\d*)-(\d*)", range_header.strip())
        if m and (m.group(1) or m.group(2)):
            if not m.group(1):  # suffix range: last N bytes
                start = max(0, total - int(m.group(2)))
                end = total - 1
            else:
                start = int(m.group(1))
                end = int(m.group(2)) if m.group(2) else total - 1
            end = min(end, total - 1)
            if start >= total:
                return app.response_class(b"", status=416, headers={"Content-Range": "bytes */%d" % total})
            if start > 0 or end < total - 1:
                status = 206
                count_download = start == 0
    try:
        stream = storage_stream(row["backend"], row["storage_key"] or (code + ".bin"), start, end)
    except FileNotFoundError:
        return jsonify({"error": "not_found"}), 404
    except StorageError:
        return jsonify({"error": "storage_error"}), 502
    if count_download and not row["burn"]:
        with db() as conn:
            conn.execute("UPDATE items SET downloads = downloads + 1 WHERE code = ?", (code,))
    burn = bool(row["burn"]) and request.method != "HEAD"

    def body():
        sent = 0
        try:
            for chunk in stream:
                sent += len(chunk)
                yield chunk
        finally:
            # Burn-after-read: destroy only once the whole ciphertext has
            # actually been sent. A mid-stream disconnect leaves the item
            # in place so the pickup can be retried (matches the UI copy:
            # destroyed after a successful pickup).
            if burn and sent >= end - start + 1:
                delete_item(code)

    headers = {
        "Accept-Ranges": "bytes",
        "X-Accel-Buffering": "no",
        "Cache-Control": "no-store",
        "Content-Length": str(end - start + 1),
        "Content-Disposition": "attachment; filename=cipher.bin",
    }
    if status == 206:
        headers["Content-Range"] = "bytes %d-%d/%d" % (start, end, total)
    return app.response_class(body(), status=status,
                              mimetype="application/octet-stream", headers=headers)



# --------------------------------------------------------------------------- #
# inbox (收件箱): owner creates a drop box; anyone with the link can submit
# a file encrypted to the owner's public key (ECDH P-256 in the browser).
# The private key and manage token live only in the manage link's fragment;
# the server stores the public key, a hash of the token, and ciphertext.
# --------------------------------------------------------------------------- #
INBOX_EXPIRY_OPTIONS = {86400, 604800, 2592000}  # 1d / 7d / 30d
INBOX_MAX_FILE_OPTIONS = {100 * 1024 * 1024, 500 * 1024 * 1024, 1024 * 1024 * 1024}


def _inbox_row(code):
    with db() as conn:
        return conn.execute("SELECT * FROM inboxes WHERE code = ?", (code.upper(),)).fetchone()


def delete_inbox(code):
    code = code.upper()
    with db() as conn:
        rows = conn.execute(
            "SELECT backend, storage_key FROM inbox_files WHERE inbox_code = ?", (code,)
        ).fetchall()
    for r in rows:
        storage_delete(r["backend"], r["storage_key"])
    with db() as conn:
        conn.execute("DELETE FROM inbox_files WHERE inbox_code = ?", (code,))
        conn.execute("DELETE FROM inboxes WHERE code = ?", (code,))


def _inbox_public(row):
    now = int(time.time())
    return {
        "code": row["code"], "name": row["name"], "note": row["note"],
        "pubkey": row["pubkey"], "max_file_bytes": row["max_file_bytes"],
        "created": row["created"], "expires": row["expires"],
        "closed": bool(row["closed"]), "expired": row["expires"] <= now,
    }


def _inbox_manage_ok(row):
    token = request.headers.get("X-Inbox-Token", "")
    if not token:
        return False
    digest = hashlib.sha256(token.encode()).hexdigest()
    return hmac.compare_digest(digest, row["token_hash"])


def _inbox_submit_gate(row, size):
    """Shared checks before accepting a submission. Returns error or None."""
    now = int(time.time())
    if row["expires"] <= now:
        return jsonify({"error": "inbox_expired"}), 410
    if row["closed"]:
        return jsonify({"error": "inbox_closed"}), 403
    if get_setting("uploads_enabled") != "1":
        return jsonify({"error": "uploads_disabled"}), 403
    if size <= 0 or size > row["max_file_bytes"] + 16 * 1024 * 1024:
        return jsonify({"error": "too_large"}), 413
    ip_hash = client_ip_hash()
    with db() as conn:
        cap = setting_int("inbox_max_files_per_box", 500)
        if cap > 0:
            cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM inbox_files WHERE inbox_code = ?", (row["code"],)
            ).fetchone()["c"]
            if cnt >= cap:
                return jsonify({"error": "inbox_full"}), 429
        per_day = setting_int("inbox_submit_per_ip_day", 100)
        if per_day > 0:
            cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM inbox_files WHERE ip_hash = ? AND created >= ?",
                (ip_hash, local_day_start()),
            ).fetchone()["c"]
            if cnt >= per_day:
                return jsonify({"error": "rate_limited"}), 429
    return _disk_guard_error(size)


def _inbox_crypto_fields(data):
    """Validate the wrapped-key bundle the submitter sends. All values are
    base64url ciphertext / public material; the server cannot decrypt."""
    out = {}
    for key, limit in (("wrapped_key", 512), ("eph_pub", 512), ("wrap_iv", 64),
                       ("meta_ct", 8192), ("meta_iv", 64)):
        val = str(data.get(key) or "")
        if not val or len(val) > limit or not re.fullmatch(r"[A-Za-z0-9_-]+", val):
            return None
        out[key] = val
    return out


def _inbox_insert_file(code, size, backend, storage_key, crypto, ip_hash):
    now = int(time.time())
    with db() as conn:
        cur = conn.execute(
            "INSERT INTO inbox_files (inbox_code, size, backend, storage_key, wrapped_key,"
            " eph_pub, wrap_iv, meta_ct, meta_iv, created, ip_hash)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (code, size, backend, storage_key, crypto["wrapped_key"], crypto["eph_pub"],
             crypto["wrap_iv"], crypto["meta_ct"], crypto["meta_iv"], now, ip_hash),
        )
        return cur.lastrowid


@app.route("/api/inbox/create", methods=["POST"])
def inbox_create():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name") or "").strip()[:80]
    note = str(data.get("note") or "").strip()[:300]
    pubkey = str(data.get("pubkey") or "")
    try:
        expires_in = int(data.get("expires_in", 604800))
        max_file_bytes = int(data.get("max_file_bytes", 100 * 1024 * 1024))
    except (TypeError, ValueError):
        return jsonify({"error": "bad_params"}), 400
    if not name or expires_in not in INBOX_EXPIRY_OPTIONS \
            or max_file_bytes not in INBOX_MAX_FILE_OPTIONS \
            or not (20 <= len(pubkey) <= 512) \
            or not re.fullmatch(r"[A-Za-z0-9_-]+", pubkey):
        return jsonify({"error": "bad_params"}), 400
    if get_setting("uploads_enabled") != "1":
        return jsonify({"error": "uploads_disabled"}), 403
    err = _turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
    if err:
        return err
    ip_hash = client_ip_hash()
    with db() as conn:
        cap = setting_int("inbox_max_total", 500)
        if cap > 0:
            total = conn.execute("SELECT COUNT(*) AS c FROM inboxes").fetchone()["c"]
            if total >= cap:
                return jsonify({"error": "storage_full"}), 429
        per_day = setting_int("inbox_create_per_ip_day", 20)
        if per_day > 0:
            cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM inboxes WHERE ip_hash = ? AND created >= ?",
                (ip_hash, local_day_start()),
            ).fetchone()["c"]
            if cnt >= per_day:
                return jsonify({"error": "rate_limited"}), 429
        while True:
            code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(6))
            if conn.execute("SELECT 1 FROM inboxes WHERE code = ?", (code,)).fetchone() is None \
                    and conn.execute("SELECT 1 FROM items WHERE code = ?", (code,)).fetchone() is None:
                break
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        conn.execute(
            "INSERT INTO inboxes (code, name, note, pubkey, token_hash, max_file_bytes,"
            " created, expires, closed, ip_hash) VALUES (?,?,?,?,?,?,?,?,0,?)",
            (code, name, note, pubkey, hashlib.sha256(token.encode()).hexdigest(),
             max_file_bytes, now, now + expires_in, ip_hash),
        )
    return jsonify({"code": code, "token": token, "expires_at": now + expires_in,
                    "upload_ticket": _upload_ticket()})


@app.route("/api/inbox/<code>")
def inbox_info(code):
    row = _inbox_row(code)
    if row is None:
        return jsonify({"error": "not_found"}), 404
    return jsonify(_inbox_public(row))


@app.route("/api/inbox/<code>/submit/init", methods=["POST"])
def inbox_submit_init(code):
    row = _inbox_row(code)
    if row is None:
        return jsonify({"error": "not_found"}), 404
    data = request.get_json(silent=True) or {}
    try:
        size = int(data.get("size", 0))
    except (TypeError, ValueError):
        return jsonify({"error": "bad_params"}), 400
    crypto = _inbox_crypto_fields(data)
    if crypto is None:
        return jsonify({"error": "bad_params"}), 400
    err = _inbox_submit_gate(row, size)
    if err:
        return err
    err = _turnstile_error(data.get("cf_turnstile_response", ""), data.get("upload_ticket", ""))
    if err:
        return err
    if get_setting("default_backend") != "s3":
        return jsonify({"direct": False, "upload_ticket": _upload_ticket()})
    cfg = _s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return jsonify({"direct": False, "upload_ticket": _upload_ticket()})
    session_id = secrets.token_hex(8)
    key = "%s/inbox-%s-%s.bin" % (cfg["prefix"], row["code"], secrets.token_hex(8))
    try:
        if size <= V3_PART_SIZE + 12:
            url = _s3_presign_url(cfg, "PUT", key, expires=3600)
            meta = {"inbox": row["code"], "size": size, "key": key, "multipart": False,
                    "s3_upload_id": "", "num_parts": 1, "crypto": crypto,
                    "ip_hash": client_ip_hash(), "created": int(time.time())}
            out = {"direct": True, "session_id": session_id, "multipart": False, "url": url}
        else:
            part_size = V3_PART_SIZE
            num_parts = (size + part_size - 1) // part_size
            _h, body = _s3_small(cfg, "POST", key, query={"uploads": ""})
            m = re.search(rb"<UploadId>([^<]+)</UploadId>", body)
            if not m:
                raise StorageError("multipart init failed")
            uid = m.group(1).decode()
            urls = [_s3_presign_url(cfg, "PUT", key, expires=7200,
                    query={"partNumber": str(n), "uploadId": uid})
                    for n in range(1, num_parts + 1)]
            meta = {"inbox": row["code"], "size": size, "key": key, "multipart": True,
                    "s3_upload_id": uid, "num_parts": num_parts, "crypto": crypto,
                    "ip_hash": client_ip_hash(), "created": int(time.time())}
            out = {"direct": True, "session_id": session_id, "multipart": True,
                   "part_size": part_size, "urls": urls}
    except StorageError:
        return jsonify({"direct": False, "upload_ticket": _upload_ticket()})
    with open(_direct_meta_path(session_id), "w") as fh:
        json.dump(meta, fh)
    out["upload_ticket"] = _upload_ticket()
    return jsonify(out)


@app.route("/api/inbox/<code>/submit/complete", methods=["POST"])
def inbox_submit_complete(code):
    data = request.get_json(silent=True) or {}
    mpath = _direct_meta_path(data.get("session_id", ""))
    if not mpath or not os.path.exists(mpath):
        return jsonify({"error": "no_session"}), 404
    try:
        with open(mpath) as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        return jsonify({"error": "no_session"}), 404
    if meta.get("inbox") != code.upper():
        return jsonify({"error": "bad_session"}), 400
    row = _inbox_row(code)
    if row is None:
        return jsonify({"error": "not_found"}), 404
    err = _inbox_submit_gate(row, meta["size"])
    if err:
        return err
    cfg = _s3_cfg()
    try:
        if meta["multipart"]:
            etags = data.get("etags") or []
            if len(etags) != meta["num_parts"]:
                return jsonify({"error": "missing_parts"}), 400
            xml = ["<CompleteMultipartUpload>"]
            for n, etag in enumerate(etags, 1):
                clean = str(etag).strip().strip('"')
                if not re.fullmatch(r"[A-Za-z0-9._-]+", clean):
                    return jsonify({"error": "bad_etag"}), 400
                xml.append('<Part><PartNumber>%d</PartNumber><ETag>"%s"</ETag></Part>' % (n, clean))
            xml.append("</CompleteMultipartUpload>")
            _s3_small(cfg, "POST", meta["key"], query={"uploadId": meta["s3_upload_id"]},
                      data="".join(xml).encode())
        if _s3_head_size(cfg, meta["key"]) != meta["size"]:
            raise StorageError("size_mismatch")
        fid = _inbox_insert_file(row["code"], meta["size"], "s3", meta["key"],
                                 meta["crypto"], meta["ip_hash"])
        return jsonify({"ok": True, "id": fid})
    except (StorageError, FileNotFoundError) as e:
        return jsonify({"error": "storage_error", "detail": str(e)}), 502
    finally:
        try: os.remove(mpath)
        except OSError: pass


@app.route("/api/inbox/<code>/submit/abort", methods=["POST"])
def inbox_submit_abort(code):
    data = request.get_json(silent=True) or {}
    mpath = _direct_meta_path(data.get("session_id", ""))
    if mpath and os.path.exists(mpath):
        try:
            with open(mpath) as fh:
                meta = json.load(fh)
            if meta.get("inbox") == code.upper():
                cfg = _s3_cfg()
                if meta.get("multipart") and meta.get("s3_upload_id"):
                    try: _s3_small(cfg, "DELETE", meta["key"], query={"uploadId": meta["s3_upload_id"]})
                    except Exception: pass
                storage_delete("s3", meta["key"])
        except Exception:
            pass
        try: os.remove(mpath)
        except OSError: pass
    return jsonify({"ok": True})


@app.route("/api/inbox/<code>/submit", methods=["POST"])
def inbox_submit_spool(code):
    """Fallback when direct-to-S3 is unavailable: ciphertext spools through
    the server into the configured backend (same as legacy item uploads)."""
    row = _inbox_row(code)
    if row is None:
        return jsonify({"error": "not_found"}), 404
    crypto = _inbox_crypto_fields(request.form)
    if crypto is None:
        return jsonify({"error": "bad_params"}), 400
    err = _turnstile_error(request.form.get("cf_turnstile_response", ""),
                           request.form.get("upload_ticket", ""))
    if err:
        return err
    f = request.files.get("file")
    if f is None:
        return jsonify({"error": "bad_params"}), 400
    tmp_path = os.path.join(TMP_DIR, "inbox-" + secrets.token_hex(8) + ".bin")
    size = 0
    try:
        with open(tmp_path, "wb") as out:
            while True:
                chunk = f.stream.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > row["max_file_bytes"] + 16 * 1024 * 1024:
                    return jsonify({"error": "too_large"}), 413
                out.write(chunk)
        err = _inbox_submit_gate(row, size)
        if err:
            return err
        backend = get_setting("default_backend")
        if backend not in BACKENDS:
            backend = "local"
        storage_key = storage_save(backend, "inbox-%s-%s" % (row["code"], secrets.token_hex(8)), tmp_path)
        fid = _inbox_insert_file(row["code"], size, backend, storage_key, crypto, client_ip_hash())
        return jsonify({"ok": True, "id": fid, "upload_ticket": _upload_ticket()})
    except StorageError as e:
        return jsonify({"error": "storage_error", "detail": str(e)}), 502
    finally:
        try: os.remove(tmp_path)
        except OSError: pass


@app.route("/api/inbox/<code>/manage")
def inbox_manage_list(code):
    row = _inbox_row(code)
    if row is None:
        return jsonify({"error": "not_found"}), 404
    if not _inbox_manage_ok(row):
        return jsonify({"error": "forbidden"}), 403
    with db() as conn:
        files = conn.execute(
            "SELECT id, size, backend, wrapped_key, eph_pub, wrap_iv, meta_ct, meta_iv, created"
            " FROM inbox_files WHERE inbox_code = ? ORDER BY created, id", (row["code"],)
        ).fetchall()
    out = _inbox_public(row)
    out["files"] = [dict(r) for r in files]
    return jsonify(out)


@app.route("/api/inbox/<code>/close", methods=["POST"])
def inbox_close(code):
    row = _inbox_row(code)
    if row is None:
        return jsonify({"error": "not_found"}), 404
    if not _inbox_manage_ok(row):
        return jsonify({"error": "forbidden"}), 403
    with db() as conn:
        conn.execute("UPDATE inboxes SET closed = 1 WHERE code = ?", (row["code"],))
    return jsonify({"ok": True})


def _inbox_file_row(code, fid):
    row = _inbox_row(code)
    if row is None or not _inbox_manage_ok(row):
        return None, None
    with db() as conn:
        frow = conn.execute(
            "SELECT * FROM inbox_files WHERE id = ? AND inbox_code = ?", (fid, row["code"])
        ).fetchone()
    return row, frow


@app.route("/api/inbox/<code>/files/<int:fid>/url")
def inbox_file_url(code, fid):
    row, frow = _inbox_file_row(code, fid)
    if row is None:
        return jsonify({"error": "forbidden"}), 403
    if frow is None:
        return jsonify({"error": "not_found"}), 404
    if frow["backend"] != "s3":
        return jsonify({"direct": False})
    cfg = _s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return jsonify({"direct": False})
    url = _s3_presign_url(cfg, "GET", frow["storage_key"], expires=3600)
    fallback = None
    if cfg.get("public_domain"):
        fallback = _s3_presign_url(dict(cfg, public_domain=""), "GET",
                                   frow["storage_key"], expires=3600)
    return jsonify({"direct": True, "url": url, "fallback_url": fallback, "size": frow["size"]})


@app.route("/api/inbox/<code>/files/<int:fid>")
def inbox_file_stream(code, fid):
    row, frow = _inbox_file_row(code, fid)
    if row is None:
        return jsonify({"error": "forbidden"}), 403
    if frow is None:
        return jsonify({"error": "not_found"}), 404
    total = frow["size"]
    status, start, end = 200, 0, total - 1
    range_header = request.headers.get("Range")
    if range_header:
        m = re.fullmatch(r"bytes=(\d*)-(\d*)", range_header.strip())
        if m and (m.group(1) or m.group(2)):
            if not m.group(1):
                start = max(0, total - int(m.group(2)))
            else:
                start = int(m.group(1))
                end = int(m.group(2)) if m.group(2) else total - 1
            end = min(end, total - 1)
            if start >= total:
                return app.response_class(b"", status=416,
                                          headers={"Content-Range": "bytes */%d" % total})
            if start > 0 or end < total - 1:
                status = 206
    try:
        stream = storage_stream(frow["backend"], frow["storage_key"], start, end)
    except FileNotFoundError:
        return jsonify({"error": "not_found"}), 404
    except StorageError:
        return jsonify({"error": "storage_error"}), 502
    headers = {"Accept-Ranges": "bytes", "X-Accel-Buffering": "no",
               "Cache-Control": "no-store", "Content-Length": str(end - start + 1),
               "Content-Disposition": "attachment; filename=cipher.bin"}
    if status == 206:
        headers["Content-Range"] = "bytes %d-%d/%d" % (start, end, total)
    return app.response_class(stream, status=status,
                              mimetype="application/octet-stream", headers=headers)


# --------------------------------------------------------------------------- #
# admin
# --------------------------------------------------------------------------- #
_login_failures = {}


def admin_required(fn):
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            return jsonify({"error": "unauthorized"}), 401
        if fn.__name__ != "admin_password" and get_setting("admin_must_change_password") == "1":
            return jsonify({"error": "password_change_required"}), 403
        return fn(*args, **kwargs)

    wrapper.__name__ = fn.__name__
    return wrapper


@app.route("/api/admin/login", methods=["POST"])
def admin_login():
    # behind nginx/Cloudflare remote_addr is always 127.0.0.1; key the
    # failure counter by the real client IP in SQLite so all workers share it
    ip = (
        request.headers.get("X-Real-IP")
        or (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        or request.remote_addr
        or "?"
    )
    now = int(time.time())
    with db() as conn:
        fail_count = conn.execute(
            "SELECT COUNT(*) AS c FROM login_fails WHERE ip = ? AND ts >= ?",
            (ip, now - 600),
        ).fetchone()["c"]
    if fail_count >= 10:
        return jsonify({"error": "too_many_attempts"}), 429
    data = request.get_json(silent=True) or {}
    pw = data.get("password", "")
    if pw and check_password_hash(get_setting("admin_password_hash"), pw):
        session["admin"] = True
        session.permanent = True
        with db() as conn:
            conn.execute("DELETE FROM login_fails WHERE ip = ?", (ip,))
        return jsonify({"ok": True, "must_change_password": get_setting("admin_must_change_password") == "1"})
    with db() as conn:
        conn.execute("INSERT INTO login_fails (ip, ts) VALUES (?, ?)", (ip, now))
    return jsonify({"error": "bad_password"}), 403


@app.route("/api/admin/logout", methods=["POST"])
def admin_logout():
    session.pop("admin", None)
    return jsonify({"ok": True})


@app.route("/api/admin/me")
def admin_me():
    return jsonify({"logged_in": bool(session.get("admin")),
                    "must_change_password": bool(session.get("admin")) and get_setting("admin_must_change_password") == "1"})


@app.route("/api/admin/stats")
@admin_required
def admin_stats():
    with db() as conn:
        total = conn.execute("SELECT COUNT(*) AS c, COALESCE(SUM(size),0) AS s FROM items").fetchone()
        by_backend = conn.execute(
            "SELECT backend, COUNT(*) AS c, COALESCE(SUM(size),0) AS s FROM items GROUP BY backend"
        ).fetchall()
        day_start = local_day_start()
        today = conn.execute(
            "SELECT COUNT(*) AS c FROM items WHERE created >= ?", (day_start,)
        ).fetchone()["c"]
    usage = shutil.disk_usage(DATA_DIR)
    return jsonify(
        {
            "items": total["c"],
            "bytes": total["s"],
            "today_uploads": today,
            "by_backend": {r["backend"]: {"items": r["c"], "bytes": r["s"]} for r in by_backend},
            "disk": {"total": usage.total, "used": usage.used, "free": usage.free},
            "default_backend": get_setting("default_backend"),
        }
    )


@app.route("/api/admin/settings")
@admin_required
def admin_settings_get():
    s = get_settings()
    out = {k: v for k, v in s.items() if k not in SECRET_SETTING_KEYS and k != "admin_must_change_password"}
    out["s3_secret_key_set"] = bool(s["s3_secret_key"])
    out["webdav_password_set"] = bool(s["webdav_password"])
    out["ftp_password_set"] = bool(s["ftp_password"])
    out["sftp_password_set"] = bool(s["sftp_password"])
    out["turnstile_secret_key_set"] = bool(s.get("turnstile_secret_key"))
    return jsonify(out)


@app.route("/api/admin/settings", methods=["POST"])
@admin_required
def admin_settings_post():
    data = request.get_json(silent=True) or {}
    pairs = {}
    editable = set(DEFAULT_SETTINGS) - {"admin_password_hash", "admin_must_change_password"}
    for key, value in data.items():
        if key.endswith("_clear") and key[:-6] in SECRET_SETTING_KEYS:
            if str(value) == "1":
                pairs[key[:-6]] = ""  # explicit clear of a saved secret
            continue
        if key not in editable:
            continue
        if key in SECRET_SETTING_KEYS and (value is None or str(value) == ""):
            continue  # empty secret field = keep existing
        pairs[key] = str(value)
    # validation
    for key in ("max_file_size_mb", "max_single_mb", "max_files", "max_items_total", "max_uploads_per_ip_day", "max_bytes_per_ip_day_mb", "max_text_chars", "min_free_disk_gb", "inbox_max_total", "inbox_max_files_per_box", "inbox_create_per_ip_day", "inbox_submit_per_ip_day"):
        if key in pairs:
            try:
                v = int(pairs[key])
            except ValueError:
                return jsonify({"error": "bad_number", "field": key}), 400
            if v < 0:
                return jsonify({"error": "bad_number", "field": key}), 400
    if "max_file_size_mb" in pairs and not (1 <= int(pairs["max_file_size_mb"]) <= ABS_MAX_BYTES // (1024 * 1024)):
        return jsonify({"error": "max_file_size_out_of_range"}), 400
    if "max_single_mb" in pairs and not (1 <= int(pairs["max_single_mb"]) <= ABS_MAX_BYTES // (1024 * 1024)):
        return jsonify({"error": "max_single_out_of_range"}), 400
    if "max_files" in pairs and not (1 <= int(pairs["max_files"]) <= 100):
        return jsonify({"error": "max_files_out_of_range"}), 400
    if "max_text_chars" in pairs and not (100 <= int(pairs["max_text_chars"]) <= 10000000):
        return jsonify({"error": "max_text_chars_out_of_range"}), 400
    if pairs.get("uploads_enabled") not in (None, "0", "1"):
        return jsonify({"error": "bad_bool", "field": "uploads_enabled"}), 400
    if pairs.get("s3_path_style") not in (None, "0", "1"):
        return jsonify({"error": "bad_bool", "field": "s3_path_style"}), 400
    if pairs.get("ftp_tls") not in (None, "0", "1"):
        return jsonify({"error": "bad_bool", "field": "ftp_tls"}), 400
    for key in ("ftp_port", "sftp_port"):
        if key in pairs:
            try:
                v = int(pairs[key])
            except ValueError:
                return jsonify({"error": "bad_number", "field": key}), 400
            if not (1 <= v <= 65535):
                return jsonify({"error": "bad_number", "field": key}), 400
    if pairs.get("default_backend") not in (None,) + BACKENDS:
        return jsonify({"error": "bad_backend"}), 400
    set_settings(pairs)
    return jsonify({"ok": True})


@app.route("/api/admin/storage/test", methods=["POST"])
@admin_required
def admin_storage_test():
    data = request.get_json(silent=True) or {}
    backend = data.get("backend", "")
    if backend not in BACKENDS:
        return jsonify({"error": "bad_backend"}), 400
    ok, message = storage_test(backend)
    return jsonify({"ok": ok, "message": message})


@app.route("/api/admin/items")
@admin_required
def admin_items():
    try:
        limit = max(1, min(int(request.args.get("limit", 50)), 200))
        offset = max(0, int(request.args.get("offset", 0)))
    except ValueError:
        limit, offset = 50, 0
    q = (request.args.get("q") or "").strip().upper()
    with db() as conn:
        if q:
            rows = conn.execute(
                "SELECT code, kind, size, created, expires, burn, downloads, backend FROM items"
                " WHERE code LIKE ? ORDER BY created DESC LIMIT ? OFFSET ?",
                ("%" + q + "%", limit, offset),
            ).fetchall()
            total = conn.execute("SELECT COUNT(*) AS c FROM items WHERE code LIKE ?", ("%" + q + "%",)).fetchone()["c"]
        else:
            rows = conn.execute(
                "SELECT code, kind, size, created, expires, burn, downloads, backend FROM items"
                " ORDER BY created DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            total = conn.execute("SELECT COUNT(*) AS c FROM items").fetchone()["c"]
    return jsonify({"total": total, "items": [dict(r) for r in rows]})


@app.route("/api/admin/items/<code>", methods=["DELETE"])
@admin_required
def admin_item_delete(code):
    delete_item(code.upper())
    return jsonify({"ok": True})


@app.route("/api/admin/inboxes")
@admin_required
def admin_inboxes():
    with db() as conn:
        rows = conn.execute(
            "SELECT i.code, i.name, i.created, i.expires, i.closed, i.max_file_bytes,"
            " COUNT(f.id) AS files, COALESCE(SUM(f.size),0) AS bytes"
            " FROM inboxes i LEFT JOIN inbox_files f ON f.inbox_code = i.code"
            " GROUP BY i.code ORDER BY i.created DESC LIMIT 200"
        ).fetchall()
    return jsonify({"inboxes": [dict(r) for r in rows]})


@app.route("/api/admin/inboxes/<code>", methods=["DELETE"])
@admin_required
def admin_inbox_delete(code):
    delete_inbox(code)
    return jsonify({"ok": True})


@app.route("/api/admin/password", methods=["POST"])
@admin_required
def admin_password():
    data = request.get_json(silent=True) or {}
    current = data.get("current", "")
    new = data.get("new", "")
    if not check_password_hash(get_setting("admin_password_hash"), current):
        return jsonify({"error": "bad_current_password"}), 403
    if len(new) < 8:
        return jsonify({"error": "password_too_short"}), 400
    if new == DEFAULT_ADMIN_PASSWORD:
        return jsonify({"error": "password_is_default"}), 400
    set_settings({"admin_password_hash": generate_password_hash(new),
                  "admin_must_change_password": "0"})
    return jsonify({"ok": True})


# --------------------------------------------------------------------------- #
# cleanup
# --------------------------------------------------------------------------- #
def cleanup_loop():
    while True:
        time.sleep(600)
        now = int(time.time())
        try:
            with db() as conn:
                rows = conn.execute("SELECT code FROM items WHERE expires <= ?", (now,)).fetchall()
                conn.execute("DELETE FROM pickup_fails WHERE ts < ?", (now - 120,))
                conn.execute("DELETE FROM login_fails WHERE ts < ?", (now - 1200,))
            for r in rows:
                delete_item(r["code"])
            with db() as conn:
                irows = conn.execute("SELECT code FROM inboxes WHERE expires <= ?", (now,)).fetchall()
            for r in irows:
                delete_inbox(r["code"])
            for name in os.listdir(TMP_DIR):
                path = os.path.join(TMP_DIR, name)
                if os.path.isdir(path) and name.startswith("up-"):
                    if now - os.path.getmtime(path) > 3600:
                        shutil.rmtree(path, ignore_errors=True)
                elif os.path.isfile(path) and now - os.path.getmtime(path) > 3600:
                    os.remove(path)
        except Exception:
            pass


init_db()
threading.Thread(target=cleanup_loop, daemon=True).start()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
