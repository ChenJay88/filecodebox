# -*- coding: utf-8 -*-
"""SQLite WAL database layer, additive migrations, and settings CRUD."""
import logging
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from contextvars import ContextVar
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
    conn.execute("PRAGMA busy_timeout=30000")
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


_log = logging.getLogger("filecodebox")


def _chmod_private(path, mode):
    try:
        os.chmod(path, mode)
    except FileNotFoundError:
        pass  # e.g. -wal/-shm not created yet
    except OSError as exc:
        # Non-fatal (NAS/SMB/FUSE mounts may reject chmod); warn so the
        # operator can fix ownership/permissions at the mount level.
        _log.warning("could not chmod %o %s: %s", mode, path, exc)


def _add_column(conn, sql):
    """ALTER TABLE ADD COLUMN, idempotent against a concurrent migrator
    that added the same column first (M14 belt-and-braces alongside the
    BEGIN IMMEDIATE in init_db)."""
    try:
        conn.execute(sql)
    except Exception as exc:  # sqlite3.OperationalError: duplicate column name
        if "duplicate column" not in str(exc).lower():
            raise


def _init_db_locked(conn):
    """All DDL/migrations; caller holds BEGIN IMMEDIATE (M14)."""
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

    # Custom-code reservations (M5): init reserves the code for the upload
    # session so a long upload cannot be sniped at complete time.
    conn.execute(
        """CREATE TABLE IF NOT EXISTS code_reservations (
            code TEXT PRIMARY KEY,
            owner TEXT NOT NULL,
            expires INTEGER NOT NULL
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_code_reservations_expires "
        "ON code_reservations (expires)"
    )
    # Persisted async-rotate intent (L21): survives process restart so
    # cleanup can finish repointing DB rows at the rotated key.
    conn.execute(
        """CREATE TABLE IF NOT EXISTS pending_rotates (
            old_key TEXT PRIMARY KEY,
            new_key TEXT,
            size INTEGER NOT NULL DEFAULT 0,
            no_store INTEGER NOT NULL DEFAULT 0,
            created INTEGER NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            last_attempt INTEGER NOT NULL DEFAULT 0
        )"""
    )
    # Server-side S3 multipart uploads we started (L19): heartbeat lets the
    # sweep distinguish a live slow upload from an abandoned one.
    conn.execute(
        """CREATE TABLE IF NOT EXISTS multipart_uploads (
            storage_key TEXT NOT NULL,
            upload_id TEXT NOT NULL,
            created INTEGER NOT NULL,
            heartbeat INTEGER NOT NULL,
            PRIMARY KEY (storage_key, upload_id)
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

    # Scoped API tokens (admin/mcp/cli scopes, optional expiry/revocation).
    # Legacy single admin token remains in settings for rollback compat.
    conn.execute(
        """CREATE TABLE IF NOT EXISTS api_tokens (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            token_hash TEXT UNIQUE NOT NULL,
            scopes TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER,
            revoked_at INTEGER,
            last_used_at INTEGER
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens (token_hash)"
    )
    # Snapshot ICE policy on the room so both peers agree even if the
    # admin flips p2p_force_relay mid-room.
    cols = {r[1] for r in conn.execute("PRAGMA table_info(p2p_rooms)")}
    if "ice_policy" not in cols:
        _add_column(conn, "ALTER TABLE p2p_rooms ADD COLUMN ice_policy TEXT NOT NULL DEFAULT 'all'")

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
            used INTEGER NOT NULL DEFAULT 0,
            max_size INTEGER NOT NULL DEFAULT 0,
            ip_hash TEXT
        )"""
    )
    tcols = {r[1] for r in conn.execute("PRAGMA table_info(mcp_tickets)")}
    if "max_size" not in tcols:
        _add_column(conn, "ALTER TABLE mcp_tickets ADD COLUMN max_size INTEGER NOT NULL DEFAULT 0")
    if "ip_hash" not in tcols:
        _add_column(conn, "ALTER TABLE mcp_tickets ADD COLUMN ip_hash TEXT")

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
            _add_column(conn, sql)
    conn.execute("UPDATE items SET storage_key = code || '.bin' WHERE storage_key IS NULL")
    # Stable per-instance identity (M3): download tokens bind to this, so a
    # token for a burned/deleted item cannot open a later item that reuses
    # the same code. A trigger fills it for every INSERT path (routes do
    # not set it); existing rows are backfilled once.
    if "instance_id" not in cols:
        _add_column(conn, "ALTER TABLE items ADD COLUMN instance_id TEXT")
    conn.execute(
        "UPDATE items SET instance_id = lower(hex(randomblob(16))) "
        "WHERE instance_id IS NULL OR instance_id = ''"
    )
    conn.execute(
        """CREATE TRIGGER IF NOT EXISTS trg_items_instance_id
           AFTER INSERT ON items
           WHEN NEW.instance_id IS NULL OR NEW.instance_id = ''
           BEGIN
               UPDATE items SET instance_id = lower(hex(randomblob(16)))
               WHERE code = NEW.code;
           END"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_items_expires ON items (expires)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_items_created ON items (created)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_items_ip_created ON items (ip_hash, created)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_collect_boxes_ip_created ON collect_boxes (ip_hash, created)")

    pf_cols = {r[1] for r in conn.execute("PRAGMA table_info(pickup_fails)")}
    if "code_hash" not in pf_cols:
        _add_column(conn, "ALTER TABLE pickup_fails ADD COLUMN code_hash TEXT")
    if "namespace" not in pf_cols:
        _add_column(conn, "ALTER TABLE pickup_fails ADD COLUMN namespace TEXT")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_pickup_fails_code_ts ON pickup_fails (code_hash, ts)"
    )
    cs_cols = {r[1] for r in conn.execute("PRAGMA table_info(collect_submissions)")}
    if "ip_hash" not in cs_cols:
        _add_column(conn, "ALTER TABLE collect_submissions ADD COLUMN ip_hash TEXT")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_collect_subs_ip_created "
        "ON collect_submissions (ip_hash, created)"
    )

    # Additive migration for v2.0.0 -> v2.0.1 p2p_rooms ip_hash column
    p2p_cols = {r[1] for r in conn.execute("PRAGMA table_info(p2p_rooms)")}
    if "ip_hash" not in p2p_cols:
        _add_column(conn, "ALTER TABLE p2p_rooms ADD COLUMN ip_hash TEXT")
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
                # Rescue reset must revoke everything the old password
                # authorized: legacy + scoped API tokens and all sessions.
                conn.execute(
                    "UPDATE settings SET value = '' WHERE key = 'admin_api_token_hash'"
                )
                try:
                    conn.execute(
                        "UPDATE api_tokens SET revoked_at = ? WHERE revoked_at IS NULL",
                        (int(time.time()),),
                    )
                except Exception:
                    pass  # pre-scoped-token schema
                row = conn.execute(
                    "SELECT value FROM settings WHERE key = 'admin_session_epoch'"
                ).fetchone()
                try:
                    epoch = int(row[0]) if row else 0
                except (TypeError, ValueError):
                    epoch = 0
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES ('admin_session_epoch', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (str(epoch + 1),),
                )
                _log.warning("admin password reset via %s; API tokens and sessions revoked", fname)
            os.remove(pwfile)
        except OSError:
            pass


def init_db():
    for d in (paths.data_dir, paths.blob_dir, paths.tmp_dir):
        os.makedirs(d, exist_ok=True)
        _chmod_private(d, 0o700)
    with db() as conn:
        if (conn.execute("PRAGMA journal_mode").fetchone()[0] or "").lower() != "wal":
            # journal_mode changes ignore busy_timeout and fail with
            # "database is locked" when workers race first init: retry.
            mode = ""
            for _ in range(50):
                try:
                    mode = (conn.execute("PRAGMA journal_mode=WAL").fetchone()[0] or "").lower()
                    break
                except sqlite3.OperationalError:
                    time.sleep(0.1)
                    mode = (conn.execute("PRAGMA journal_mode").fetchone()[0] or "").lower()
                    if mode == "wal":
                        break
            if mode != "wal":
                # Never silently run in rollback-journal mode: multi-worker
                # locking assumptions (and busy_timeout behavior) differ.
                raise RuntimeError(f"could not enable SQLite WAL mode (got {mode!r})")

        # M14: serialize the whole migration under BEGIN IMMEDIATE so
        # concurrent workers cannot both pass the PRAGMA table_info check
        # and then race the same ALTER TABLE (duplicate column crash).
        conn.execute("BEGIN IMMEDIATE")
        try:
            _init_db_locked(conn)
        except BaseException:
            conn.rollback()
            raise
        conn.commit()
    for suffix in ("", "-wal", "-shm"):
        _chmod_private(paths.db_path + suffix, 0o600)


# Thread/task-local settings overlay (storage test with unsaved config):
# never written to DB, invisible to other workers/threads.
settings_override = ContextVar("fcb_settings_override", default=None)


def get_setting(key):
    ov = settings_override.get()
    if ov and key in ov:
        return ov[key]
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
    ov = settings_override.get()
    if ov:
        out.update(ov)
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


def code_in_use(conn, code, owner=None):
    """True if `code` collides with an item, collect box, inbox, active
    p2p room, or an unexpired code reservation (M5). When `owner` is
    given, that owner's own reservation does not count as in use (so the
    reserving session can re-validate/complete). Expired reservations for
    this code are cleaned up opportunistically."""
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
    try:
        conn.execute(
            "DELETE FROM code_reservations WHERE code = ? AND expires <= ?", (code, now)
        )
        row = conn.execute(
            "SELECT owner FROM code_reservations WHERE code = ? AND expires > ?",
            (code, now),
        ).fetchone()
    except Exception:
        # Pre-reservation schema (init_db not run yet): no reservations exist.
        row = None
    if row is not None and (owner is None or row[0] != owner):
        return True
    return False


def reserve_code(code, owner, ttl_seconds):
    """Atomically reserve `code` for `owner` for ttl_seconds (M5).

    Returns True if the code is now held by `owner` (re-reserving by the
    same owner renews the expiry), False if the code is in use or held by
    someone else. Serialized with BEGIN IMMEDIATE so two concurrent inits
    cannot both win the same custom code."""
    code = (code or "").strip().upper()
    if not code or not owner:
        return False
    now = int(time.time())
    expires = now + max(1, int(ttl_seconds or 0))
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM code_reservations WHERE expires <= ?", (now,))
            if code_in_use(conn, code, owner=owner):
                conn.rollback()
                return False
            conn.execute(
                "INSERT INTO code_reservations (code, owner, expires) VALUES (?, ?, ?) "
                "ON CONFLICT(code) DO UPDATE SET owner = excluded.owner, "
                "expires = excluded.expires",
                (code, owner, expires),
            )
        except BaseException:
            conn.rollback()
            raise
        conn.commit()
    return True


def release_code_reservation(code, owner=None):
    """Drop a reservation. With `owner`, only that owner's reservation is
    released (a completing/aborting session cannot free someone else's)."""
    code = (code or "").strip().upper()
    if not code:
        return
    with db() as conn:
        if owner is None:
            conn.execute("DELETE FROM code_reservations WHERE code = ?", (code,))
        else:
            conn.execute(
                "DELETE FROM code_reservations WHERE code = ? AND owner = ?",
                (code, owner),
            )


def pickup_code_length():
    """Configured generated-code length, clamped 6-10 (never weaker
    than the historical 6; lookup paths stay length-agnostic so old
    6-char codes keep working after raising it)."""
    return max(6, min(setting_int("pickup_code_length", 6), 10))


def new_code():
    """Allocate a random unused code, checking every code table including
    unexpired reservations (L23).

    Residual race (documented): allocation itself does not reserve, so a
    concurrent insert of the same code between this check and the caller's
    INSERT is still possible in principle. Same-table collisions are
    caught by the PRIMARY KEY/UNIQUE constraints at insert time (callers
    already handle IntegrityError as code_taken); a cross-table collision
    would need the same 6-char code to be drawn concurrently by two
    different flows, which the reservation path (custom codes, M5) and
    the 200-try redraw make negligible. Callers that hold a code across a
    long upload must reserve_code() it instead of relying on new_code()."""
    with db() as conn:
        for _ in range(200):
            code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(pickup_code_length()))
            if not code_in_use(conn, code):
                return code
    raise RuntimeError("Unable to allocate unique pickup code")
