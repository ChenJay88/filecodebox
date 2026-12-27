# -*- coding: utf-8 -*-
"""Multi-worker safe background cleanup loop using a non-blocking cross-platform file lock."""
import json
import os
import shutil
import threading
import time
from contextlib import contextmanager

from fcb.config import paths
from fcb.db import db
from fcb.storage import storage_delete

try:
    import fcntl
except ImportError:
    fcntl = None

try:
    import msvcrt
except ImportError:
    msvcrt = None


@contextmanager
def _try_cleanup_lock():
    """Acquire non-blocking exclusive lock so only ONE gunicorn worker runs cleanup at a time."""
    fh = None
    locked = False
    try:
        fh = open(paths.lock_path, "a+b")
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        elif msvcrt is not None:
            fh.seek(0)
            if os.path.getsize(paths.lock_path) == 0:
                fh.write(b"0")
                fh.flush()
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            locked = True
        else:
            locked = True
        yield locked
    except OSError:
        yield False
    finally:
        if fh is not None:
            if locked:
                try:
                    if fcntl is not None:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                    elif msvcrt is not None:
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            try:
                fh.close()
            except OSError:
                pass


def delete_item(code):
    with db() as conn:
        row = conn.execute(
            "SELECT backend, storage_key, files FROM items WHERE code = ?", (code,)
        ).fetchone()
    if row:
        keys = []
        if row["files"]:
            try:
                keys = [f["key"] for f in json.loads(row["files"])]
            except Exception:
                keys = []
        if not keys and row["storage_key"]:
            keys = [row["storage_key"]]
        for k in keys:
            storage_delete(row["backend"], k)
    with db() as conn:
        conn.execute("DELETE FROM items WHERE code = ?", (code,))


def delete_collect_box(box_id):
    with db() as conn:
        subs = conn.execute(
            "SELECT backend, storage_key FROM collect_submissions WHERE box_id = ?", (box_id,)
        ).fetchall()
    for s in subs:
        if s["storage_key"]:
            storage_delete(s["backend"], s["storage_key"])
    with db() as conn:
        conn.execute("DELETE FROM collect_submissions WHERE box_id = ?", (box_id,))
        conn.execute("DELETE FROM collect_boxes WHERE id = ?", (box_id,))


def run_cleanup_once(now=None):
    """Execute one cleanup pass if lock is acquired. Returns True if pass ran."""
    with _try_cleanup_lock() as acquired:
        if not acquired:
            return False
        ts = int(now if now is not None else time.time())
        try:
            with db() as conn:
                expired_items = conn.execute(
                    "SELECT code FROM items WHERE expires <= ?", (ts,)
                ).fetchall()
                expired_boxes = conn.execute(
                    "SELECT id FROM collect_boxes WHERE expires <= ?", (ts,)
                ).fetchall()
                conn.execute("DELETE FROM pickup_fails WHERE ts < ?", (ts - 120,))
                conn.execute("DELETE FROM login_fails WHERE ts < ?", (ts - 1200,))
                conn.execute("DELETE FROM p2p_signals WHERE created < ?", (ts - 1800,))
                conn.execute("DELETE FROM p2p_rooms WHERE expires <= ? OR state = 'closed'", (ts,))
                conn.execute("DELETE FROM mcp_tickets WHERE expires <= ? OR used = 1", (ts,))
            for r in expired_items:
                delete_item(r["code"])
            for b in expired_boxes:
                delete_collect_box(b["id"])
            if os.path.isdir(paths.tmp_dir):
                for name in os.listdir(paths.tmp_dir):
                    path = os.path.join(paths.tmp_dir, name)
                    try:
                        age = ts - os.path.getmtime(path)
                    except OSError:
                        continue
                    if os.path.isdir(path) and (name.startswith("up-") or name.startswith("up3-")):
                        if age > 3600:
                            shutil.rmtree(path, ignore_errors=True)
                    elif os.path.isfile(path) and age > 3600:
                        try:
                            os.remove(path)
                        except OSError:
                            pass
            with db() as conn:
                conn.execute("PRAGMA optimize")
                conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
        except Exception:
            pass
        return True


def start_cleanup_thread(interval=600):
    def _loop():
        while True:
            time.sleep(interval)
            run_cleanup_once()

    t = threading.Thread(target=_loop, daemon=True)
    t.start()
    return t
