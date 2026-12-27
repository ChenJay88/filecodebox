# -*- coding: utf-8 -*-
"""Configuration, defaults, and settings helpers for FileCodeBox."""
import os
import time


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
    return "2.1.0"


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
    "min_free_disk_gb": "15",           # local backend reserve (0 = off)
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
    # Features & integrations
    "p2p_enabled": "1",
    "p2p_ice_servers": "stun:stun.l.google.com:19302,stun:stun.cloudflare.com:3478",
    "collect_enabled": "1",
    "cli_enabled": "1",
    "mcp_enabled": "1",
    "mcp_require_token": "0",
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
            os.makedirs(self.blob_dir, exist_ok=True)
            os.makedirs(self.tmp_dir, exist_ok=True)


paths = Paths()


def kdf_version(value):
    """Normalize client-supplied KDF version: 0=legacy random, 1=PBKDF2, 2=Argon2id, 3=Argon2id+secret."""
    try:
        version = int(value)
    except (TypeError, ValueError):
        return 0
    return version if version in (0, 1, 2, 3) else 0


def crypto_version(value):
    """Normalize chunk crypto framing version: 0=single-shot/legacy, 3=v3 chunked, 4=v4 chunked+AAD."""
    try:
        version = int(value)
    except (TypeError, ValueError):
        return 0
    return version if version in (0, 3, 4) else 0


def local_day_start():
    """Epoch of local midnight (honours TZ), for daily quotas/stats."""
    lt = time.localtime()
    return int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1)))
