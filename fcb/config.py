# -*- coding: utf-8 -*-
"""Configuration, defaults, and settings helpers for FileCodeBox."""
import logging
import os
import time

_log = logging.getLogger("filecodebox")


def _load_app_version():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    vpath = os.path.join(root, "VERSION")
    try:
        with open(vpath, encoding="utf-8") as fh:
            ver = fh.read().strip()
            if ver:
                return ver
    except OSError:
        pass
    return "2.2.6"


APP_VERSION = _load_app_version()

ABS_MAX_BYTES = 30 * 1024 * 1024 * 1024  # 30 GB hard ceiling per item
EXPIRY_OPTIONS = {600, 3600, 21600, 86400, 604800, 2592000}  # 10m / 1h / 6h / 1d / 7d / 30d
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
BACKENDS = ("local", "s3", "webdav", "ftp", "sftp")
WEBHOOK_EVENTS = ("share.created", "share.picked", "collect.submitted")
WEBHOOK_FORMATS = ("auto", "json", "feishu", "dingtalk", "bark")

DEFAULT_ADMIN_PASSWORD = "admin123"  # rejected for new passwords; kept only for legacy migration checks

DEFAULT_SETTINGS = {
    "uploads_enabled": "1",
    "max_file_size_mb": "30720",        # total per item
    "max_single_mb": "10240",           # single file
    "max_files": "30",                  # files per item
    "max_items_total": "0",             # 0 = unlimited
    "max_uploads_per_ip_day": "0",      # 0 = unlimited
    "max_bytes_per_ip_day_mb": "0",     # 0 = unlimited
    "turnstile_site_key": "",
    "turnstile_secret_key": "",
    "turnstile_appearance": "interaction-only",  # always | interaction-only
    "donate_wechat_qr": "",
    "donate_alipay_qr": "",
    "min_free_disk_gb": "15",           # disk reserve for spool/local (0 = off)
    "max_inflight_sessions": "200",     # concurrent upload sessions, all paths (0 = unlimited)
    "max_inflight_per_ip": "20",        # concurrent upload sessions per IP (0 = unlimited)
    "max_tmp_gb": "50",                 # spool/tmp occupancy cap GB (0 = off)
    "inbox_max_total": "500",           # max live inboxes (0 = unlimited)
    "inbox_max_files_per_box": "500",   # max submissions per inbox
    "inbox_create_per_ip_day": "20",    # inbox creations per IP per day
    "inbox_submit_per_ip_day": "100",   # inbox submissions per IP per day
    "inbox_max_total_mb_per_box": "10240",   # per-inbox total ciphertext cap MB (0 = unlimited)
    "inbox_max_bytes_per_ip_day_mb": "5120", # per-IP inbox delivery cap MB/day (0 = unlimited)
    "collect_max_total_mb_per_box": "10240", # per-collect-box total cap MB (0 = unlimited)
    "collect_max_bytes_per_ip_day_mb": "5120",  # per-IP collect delivery cap MB/day
    "collect_submit_per_ip_day": "100",  # collect submissions per IP per day
    "plain_max_uploads_per_ip_day": "100",   # CLI/MCP plaintext uploads per IP per day
    "plain_max_bytes_per_ip_day_mb": "5120", # CLI/MCP plaintext bytes per IP per day
    "max_text_chars": "200000",
    "default_backend": "local",
    # Security & network
    "trusted_proxies": "",              # comma-separated CIDR/IPs; empty = env TRUSTED_PROXIES or direct remote_addr
    "allow_private_endpoints": "0",     # 1 = allow private/LAN IPs for S3/WebDAV/FTP/SFTP
    # S3-compatible
    "s3_endpoint": "",
    "s3_bucket": "",
    "s3_region": "us-east-1",
    "s3_access_key": "",
    "s3_secret_key": "",
    "s3_prefix": "wjkdg",
    "s3_path_style": "1",
    "s3_public_domain": "",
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
    "ftp_tls": "0",
    # SFTP
    "sftp_host": "",
    "sftp_port": "22",
    "sftp_username": "",
    "sftp_password": "",
    "sftp_prefix": "wjkdg",
    "sftp_host_key": "",
    # Features & integrations
    "p2p_enabled": "1",
    "p2p_force_relay": "0",  # 1 = iceTransportPolicy relay (requires TURN)
    "pickup_code_length": "6",  # generated code length, clamped 6-10
    "p2p_ice_servers": "stun:stun.miwifi.com:3478,stun:stun.qq.com:3478,stun:stun.cloudflare.com:3478",
    "collect_enabled": "1",
    "cli_enabled": "0",  # plaintext, no Turnstile: opt-in only
    "mcp_enabled": "1",
    "mcp_require_token": "1",  # MCP needs admin Bearer token by default
    "mcp_allow_pickup": "1",
    "webhook_enabled": "0",
    "webhook_url": "",
    "webhook_format": "auto",
    "webhook_events": "share.created,share.picked,collect.submitted",
    "webhook_secret": "",
    "webhook_allow_private": "0",
    # Admin credentials
    "admin_password_hash": "",
    "admin_must_change_password": "0",
    "admin_api_token_hash": "",
    "admin_session_epoch": "0",  # bumped on logout/password change to revoke sessions
}

SECRET_SETTING_KEYS = {
    "s3_secret_key",
    "webdav_password",
    "ftp_password",
    "sftp_password",
    "turnstile_secret_key",
    "webhook_secret",
    "admin_password_hash",
    "admin_api_token_hash",
    "admin_session_epoch",
}


class Paths:
    """Mutable runtime paths bound to DATA_DIR (supports isolated test dirs)."""

    def __init__(self, data_dir=None):
        self.configure(data_dir or os.environ.get("DATA_DIR", "/data"), create=False)

    def configure(self, data_dir, create=True):
        self.data_dir = os.path.abspath(data_dir)
        self.blob_dir = os.path.join(self.data_dir, "blobs")
        self.tmp_dir = os.path.join(self.data_dir, "tmp")
        self.db_path = os.path.join(self.data_dir, "items.db")
        self.lock_path = os.path.join(self.data_dir, "cleanup.lock")
        if create:
            for d in (self.data_dir, self.blob_dir, self.tmp_dir):
                os.makedirs(d, exist_ok=True)
                try:
                    os.chmod(d, 0o700)
                except OSError as exc:
                    # Non-fatal: some mounts (NAS/SMB/FUSE) reject chmod.
                    # Tightening is defense-in-depth; never block startup.
                    _log.warning("could not chmod 700 %s: %s", d, exc)


paths = Paths()


import re as _re


def strict_int(value):
    """Parse an int strictly: rejects bool/float/list/dict and non-digit
    strings (JSON true / 1.5 / "1e3" must not silently become sizes).
    Absurdly long digit strings return None instead of tripping Python's
    int-conversion digit cap with a ValueError (L2)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        # No legitimate size/count in this app needs >18 digits; rejecting
        # longer strings here also avoids the 4300-digit int() ValueError.
        if len(s) <= 19 and _re.fullmatch(r"-?\d+", s):
            try:
                return int(s)
            except ValueError:
                return None
    return None


def strict_bool(value):
    """Parse a bool strictly: True/False for bool, int 0/1, and the strings
    "0"/"1"/"true"/"false" (case-insensitive, stripped). Anything else --
    including None, "yes", 2, lists -- returns None so callers can 400
    instead of silently inverting privacy semantics (M19/L1)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value == 0:
            return False
        if value == 1:
            return True
        return None
    if isinstance(value, str):
        s = value.strip().lower()
        if s in ("1", "true"):
            return True
        if s in ("0", "false"):
            return False
    return None


def kdf_version(value, default=2):
    """Client-supplied KDF version: 0=legacy random, 1=PBKDF2, 2=Argon2id,
    3=Argon2id+link secret. Absent = default; present-but-invalid returns
    None so callers reject with 400 instead of silently downgrading."""
    if value is None or value == "":
        return default
    version = strict_int(value)
    return version if version in (0, 1, 2, 3) else None


def crypto_version(value, default=0):
    """Chunk crypto framing version: 0=single-shot/legacy, 3=v3 chunked,
    4=v4 chunked+AAD. Absent = default; invalid returns None (reject)."""
    if value is None or value == "":
        return default
    version = strict_int(value)
    return version if version in (0, 3, 4) else None


def local_day_start():
    """Epoch of local midnight (honours TZ), for daily quotas/stats."""
    lt = time.localtime()
    return int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1)))
