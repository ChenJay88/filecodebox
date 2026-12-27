# -*- coding: utf-8 -*-
"""SQLite WAL database layer, additive migrations, and settings CRUD."""
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from werkzeug.security import generate_password_hash

from fcb.config import (
    ABS_MAX_BYTES,
    CODE_ALPHABET,
    DEFAULT_ADMIN_PASSWORD,
    DEFAULT_SETTINGS,
    paths,
)


@contextmanager
def db():
    conn = sqlite3.connect(paths.db_path, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=15000")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.execute("PRAGMA cache_size=-16000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _chmod_private(path, mode):
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def init_db():
    for d in (paths.data_dir, paths.blob_dir, paths.tmp_dir):
        os.makedirs(d, exist_ok=True)
        _chmod_private(d, 0o700)
    with db() as conn:
        if (conn.execute("PRAGMA journal_mode").fetchone()[0] or "").lower() != "wal":
            conn.execute("PRAGMA journal_mode=WAL")

        # Core share items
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
                ip_hash TEXT,
                kdf INTEGER NOT NULL DEFAULT 0,
                files TEXT,
                encrypted INTEGER NOT NULL DEFAULT 1,
                max_downloads INTEGER NOT NULL DEFAULT 0,
                crypto_ver INTEGER NOT NULL DEFAULT 0,
                meta TEXT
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
            """CREATE TABLE IF NOT EXISTS login_fails (
                ip TEXT NOT NULL,
                ts INTEGER NOT NULL
            )"""
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_login_fails_ip_ts ON login_fails (ip, ts)"
        )
        # Single-use upload tickets (Turnstile chain), v1-compatible
        conn.execute(
            """CREATE TABLE IF NOT EXISTS used_tickets (
                ticket_hash TEXT PRIMARY KEY,
                exp INTEGER NOT NULL
            )"""
        )
        # Inbox (收件箱): ECDH P-256 encrypted drop boxes, schema identical
        # to v1 so live boxes/files/manage links survive the v2 upgrade.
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
            "CREATE INDEX IF NOT EXISTS idx_inbox_files_ip_created ON inbox_files (ip_hash, created)"
        )
        # Old keys from async rotation, deleted after a grace window
        conn.execute(
            """CREATE TABLE IF NOT EXISTS pending_deletes (
                backend TEXT NOT NULL,
                storage_key TEXT NOT NULL,
                delete_after INTEGER NOT NULL,
                PRIMARY KEY (backend, storage_key)
            )"""
        )

        # Reverse Collect Boxes
        conn.execute(
            """CREATE TABLE IF NOT EXISTS collect_boxes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                drop_code TEXT UNIQUE NOT NULL,
                manage_token_hash TEXT UNIQUE NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                max_files INTEGER NOT NULL DEFAULT 20,
                max_file_size INTEGER NOT NULL DEFAULT 0,
                allowed_exts TEXT NOT NULL DEFAULT '["*"]',
                submitted_count INTEGER NOT NULL DEFAULT 0,
                total_size INTEGER NOT NULL DEFAULT 0,
                created INTEGER NOT NULL,
                expires INTEGER NOT NULL,
                is_closed INTEGER NOT NULL DEFAULT 0,
                ip_hash TEXT
            )"""
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_collect_boxes_expires ON collect_boxes (expires)"
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS collect_submissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                box_id INTEGER NOT NULL,
                kind TEXT NOT NULL DEFAULT 'file',
                filename TEXT NOT NULL DEFAULT '',
                mime TEXT NOT NULL DEFAULT 'application/octet-stream',
                size INTEGER NOT NULL DEFAULT 0,
                backend TEXT NOT NULL DEFAULT 'local',
                storage_key TEXT,
                text_content TEXT,
                sender_note TEXT NOT NULL DEFAULT '',
                created INTEGER NOT NULL
            )"""
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_collect_subs_box ON collect_submissions (box_id, id)"
        )

        # Multi-worker safe WebRTC P2P signaling
        conn.execute(
            """CREATE TABLE IF NOT EXISTS p2p_rooms (
                code TEXT PRIMARY KEY,
                sender_token_hash TEXT NOT NULL,
                receiver_token_hash TEXT,
                files_json TEXT NOT NULL,
                total_size INTEGER NOT NULL DEFAULT 0,
                state TEXT NOT NULL DEFAULT 'waiting',
                fallback_code TEXT,
                signal_count INTEGER NOT NULL DEFAULT 0,
                created INTEGER NOT NULL,
                expires INTEGER NOT NULL,
                ip_hash TEXT
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS p2p_signals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                room_code TEXT NOT NULL,
                target_role TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created INTEGER NOT NULL
            )"""
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_p2p_signals_room ON p2p_signals (room_code, target_role, id)"
        )

        # Multi-worker safe MCP single-use upload tickets
        conn.execute(
            """CREATE TABLE IF NOT EXISTS mcp_tickets (
                ticket TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                expires_in INTEGER NOT NULL,
                max_downloads INTEGER NOT NULL DEFAULT 0,
                burn INTEGER NOT NULL DEFAULT 0,
                created INTEGER NOT NULL,
                expires INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0
            )"""
        )

        # Additive migrations for databases created by v1.x
        cols = {r[1] for r in conn.execute("PRAGMA table_info(items)")}
        migrations = (
            ("backend", "ALTER TABLE items ADD COLUMN backend TEXT NOT NULL DEFAULT 'local'"),
            ("storage_key", "ALTER TABLE items ADD COLUMN storage_key TEXT"),
            ("ip_hash", "ALTER TABLE items ADD COLUMN ip_hash TEXT"),
            ("kdf", "ALTER TABLE items ADD COLUMN kdf INTEGER NOT NULL DEFAULT 0"),
            ("files", "ALTER TABLE items ADD COLUMN files TEXT"),
            ("encrypted", "ALTER TABLE items ADD COLUMN encrypted INTEGER NOT NULL DEFAULT 1"),
            ("max_downloads", "ALTER TABLE items ADD COLUMN max_downloads INTEGER NOT NULL DEFAULT 0"),
            ("crypto_ver", "ALTER TABLE items ADD COLUMN crypto_ver INTEGER NOT NULL DEFAULT 0"),
            ("meta", "ALTER TABLE items ADD COLUMN meta TEXT"),
        )
        for col, sql in migrations:
            if col not in cols:
                conn.execute(sql)
        conn.execute("UPDATE items SET storage_key = code || '.bin' WHERE storage_key IS NULL")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_items_expires ON items (expires)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_items_created ON items (created)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_items_ip_created ON items (ip_hash, created)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_collect_boxes_ip_created ON collect_boxes (ip_hash, created)")

        pf_cols = {r[1] for r in conn.execute("PRAGMA table_info(pickup_fails)")}
        if "code_hash" not in pf_cols:
            conn.execute("ALTER TABLE pickup_fails ADD COLUMN code_hash TEXT")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_pickup_fails_code_ts ON pickup_fails (code_hash, ts)"
        )
        cs_cols = {r[1] for r in conn.execute("PRAGMA table_info(collect_submissions)")}
        if "ip_hash" not in cs_cols:
            conn.execute("ALTER TABLE collect_submissions ADD COLUMN ip_hash TEXT")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_collect_subs_ip_created "
            "ON collect_submissions (ip_hash, created)"
        )

        # Additive migration for v2.0.0 -> v2.0.1 p2p_rooms ip_hash column
        p2p_cols = {r[1] for r in conn.execute("PRAGMA table_info(p2p_rooms)")}
        if "ip_hash" not in p2p_cols:
            conn.execute("ALTER TABLE p2p_rooms ADD COLUMN ip_hash TEXT")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_p2p_rooms_ip ON p2p_rooms (ip_hash, expires)")

        for k, v in DEFAULT_SETTINGS.items():
            conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))

        # Password rescue file: write new password (>=8 chars) to data/reset-password.txt
        # (or recently-created admin-password.txt) and restart to reset admin password.
        for fname, max_age in (("reset-password.txt", None), ("admin-password.txt", 3600)):
            pwfile = os.path.join(paths.data_dir, fname)
            try:
                if not os.path.isfile(pwfile):
                    continue
                if max_age and time.time() - os.path.getmtime(pwfile) > max_age:
                    continue
                with open(pwfile, encoding="utf-8") as fh:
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
    for suffix in ("", "-wal", "-shm"):
        _chmod_private(paths.db_path + suffix, 0o600)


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


def needs_setup():
    return not bool(get_setting("admin_password_hash"))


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


def code_in_use(conn, code):
    """Ensure codes never collide across items, collect_boxes, or active p2p_rooms."""
    if conn.execute("SELECT 1 FROM items WHERE code = ?", (code,)).fetchone():
        return True
    if conn.execute("SELECT 1 FROM collect_boxes WHERE drop_code = ?", (code,)).fetchone():
        return True
    if conn.execute("SELECT 1 FROM inboxes WHERE code = ?", (code,)).fetchone():
        return True
    now = int(time.time())
    if conn.execute(
        "SELECT 1 FROM p2p_rooms WHERE code = ? AND expires > ? AND state != 'closed'",
        (code, now),
    ).fetchone():
        return True
    return False


def new_code():
    with db() as conn:
        for _ in range(200):
            code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(6))
            if not code_in_use(conn, code):
                return code
    raise RuntimeError("Unable to allocate unique pickup code")
