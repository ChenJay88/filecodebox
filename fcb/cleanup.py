# -*- coding: utf-8 -*-
"""Multi-worker safe background cleanup loop using a non-blocking cross-platform file lock.

Every phase and every record is exception-isolated: one failure logs and
the rest still run. Storage-delete failures keep the DB record so the
next pass retries instead of orphaning bytes. An hourly S3/R2 sweep
aborts stale multipart uploads, deletes orphan objects >24h, removes
expired session metas, and only counts dangling DB references."""
import calendar
import json
import logging
import os
import shutil
import threading
import time
from contextlib import contextmanager

from fcb.config import paths
from fcb.db import db
from fcb.storage import (
    StorageError,
    s3_cfg,
    s3_open,
    s3_small,
    storage_delete,
)

_log = logging.getLogger("filecodebox")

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
        if not all(storage_delete(row["backend"], k) for k in keys):
            _log.warning("delete_item %s: storage delete failed, keeping record for retry", code)
            return False
    with db() as conn:
        conn.execute("DELETE FROM items WHERE code = ?", (code,))
    return True


def delete_collect_box(box_id):
    with db() as conn:
        subs = conn.execute(
            "SELECT backend, storage_key FROM collect_submissions WHERE box_id = ?", (box_id,)
        ).fetchall()
    ok = all(
        storage_delete(s["backend"], s["storage_key"]) for s in subs if s["storage_key"]
    )
    if not ok:
        _log.warning("delete_collect_box %s: storage delete failed, keeping records", box_id)
        return False
    with db() as conn:
        conn.execute("DELETE FROM collect_submissions WHERE box_id = ?", (box_id,))
        conn.execute("DELETE FROM collect_boxes WHERE id = ?", (box_id,))
    return True


def delete_inbox(code):
    code = code.upper()
    with db() as conn:
        rows = conn.execute(
            "SELECT backend, storage_key FROM inbox_files WHERE inbox_code = ?", (code,)
        ).fetchall()
    if not all(storage_delete(r["backend"], r["storage_key"]) for r in rows):
        _log.warning("delete_inbox %s: storage delete failed, keeping records for retry", code)
        return False
    with db() as conn:
        conn.execute("DELETE FROM inbox_files WHERE inbox_code = ?", (code,))
        conn.execute("DELETE FROM inboxes WHERE code = ?", (code,))
    return True


# ---- S3/R2 sweep (hourly) ------------------------------------------------- #
def _s3_xml(body):
    import xml.etree.ElementTree as ET

    return ET.fromstring(body)


def _xml_local(tag):
    return tag.rsplit("}", 1)[-1]


def _xml_children(elem, name):
    return [ch for ch in elem if _xml_local(ch.tag) == name]


def _xml_text(elem, name):
    for ch in elem:
        if _xml_local(ch.tag) == name:
            return ch.text or ""
    return ""


def _parse_s3_time(value):
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S.%f+00:00",
        "%Y-%m-%dT%H:%M:%S+00:00",
    ):
        try:
            return calendar.timegm(time.strptime(value, fmt))
        except (ValueError, TypeError):
            continue
    return None


def _s3_bucket_get(cfg, query):
    status, _h, resp = s3_open(cfg, "GET", "", query=query)
    if status >= 400:
        body = resp.read(300)
        resp.close()
        raise StorageError(f"S3 bucket GET HTTP {status}: {body!r}")
    body = resp.read()
    resp.close()
    return body


def _s3_list_multipart(cfg, prefix):
    out = []
    key_marker = upload_marker = None
    for _page in range(100):
        query = {"uploads": ""}
        if prefix:
            query["prefix"] = prefix
        if key_marker:
            query["key-marker"] = key_marker
        if upload_marker:
            query["upload-id-marker"] = upload_marker
        root = _s3_xml(_s3_bucket_get(cfg, query))
        for up in _xml_children(root, "Upload"):
            out.append(
                {
                    "key": _xml_text(up, "Key"),
                    "upload_id": _xml_text(up, "UploadId"),
                    "initiated": _parse_s3_time(_xml_text(up, "Initiated")),
                }
            )
        if _xml_text(root, "IsTruncated").lower() != "true":
            break
        key_marker = _xml_text(root, "NextKeyMarker") or None
        upload_marker = _xml_text(root, "NextUploadIdMarker") or None
        if not key_marker and not upload_marker:
            break
    return out


def _s3_list_objects(cfg, prefix):
    out = []
    token = None
    for _page in range(1000):
        query = {"list-type": "2", "max-keys": "1000"}
        if prefix:
            query["prefix"] = prefix
        if token:
            query["continuation-token"] = token
        root = _s3_xml(_s3_bucket_get(cfg, query))
        for obj in _xml_children(root, "Contents"):
            out.append(
                {
                    "key": _xml_text(obj, "Key"),
                    "last_modified": _parse_s3_time(_xml_text(obj, "LastModified")),
                }
            )
        if _xml_text(root, "IsTruncated").lower() != "true":
            break
        token = _xml_text(root, "NextContinuationToken") or None
        if not token:
            break
    return out


def _referenced_s3_keys():
    keys = set()
    with db() as conn:
        for row in conn.execute("SELECT storage_key, files FROM items WHERE backend = 's3'"):
            if row[0]:
                keys.add(row[0])
            if row[1]:
                try:
                    for f in json.loads(row[1]):
                        if isinstance(f, dict) and f.get("key"):
                            keys.add(f["key"])
                except (ValueError, TypeError):
                    _log.warning("sweep: unparseable files manifest in items")
        for row in conn.execute("SELECT storage_key FROM inbox_files WHERE backend = 's3'"):
            if row[0]:
                keys.add(row[0])
        for row in conn.execute(
            "SELECT storage_key FROM collect_submissions WHERE backend = 's3'"
        ):
            if row[0]:
                keys.add(row[0])
        for row in conn.execute(
            "SELECT storage_key FROM pending_deletes WHERE backend = 's3'"
        ):
            if row[0]:
                keys.add(row[0])
    try:
        for name in os.listdir(paths.tmp_dir):
            if not (name.startswith("dup-") and name.endswith(".json")):
                continue
            try:
                with open(os.path.join(paths.tmp_dir, name), encoding="utf-8") as fh:
                    meta = json.load(fh)
            except (OSError, ValueError):
                continue
            if isinstance(meta, dict):
                if meta.get("key"):
                    keys.add(meta["key"])
                for fm in meta.get("files") or []:
                    if isinstance(fm, dict) and fm.get("key"):
                        keys.add(fm["key"])
    except OSError:
        pass
    return keys


def _abort_multipart(cfg, key, upload_id):
    if upload_id:
        try:
            s3_small(cfg, "DELETE", key, query={"uploadId": upload_id})
        except Exception as e:
            _log.warning("abort multipart %s failed: %s", key, e)


def _sweep_expired_sessions(cfg, now):
    removed = 0
    try:
        names = os.listdir(paths.tmp_dir)
    except OSError:
        return 0
    for name in names:
        if not (name.startswith("dup-") and name.endswith(".json")):
            continue
        path = os.path.join(paths.tmp_dir, name)
        try:
            if now - os.path.getmtime(path) <= 4 * 3600:
                continue
            try:
                with open(path, encoding="utf-8") as fh:
                    meta = json.load(fh)
                files = meta.get("files") or [meta]
                for fm in files:
                    if isinstance(fm, dict) and fm.get("multipart"):
                        _abort_multipart(cfg, fm.get("key", ""), fm.get("s3_upload_id"))
            except Exception:
                _log.exception("sweep: abort expired session %s failed", name)
            os.remove(path)
            removed += 1
        except OSError:
            _log.exception("sweep: remove expired session %s failed", name)
    return removed


def s3_sweep(now=None):
    now = int(time.time()) if now is None else now
    cfg = s3_cfg()
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        return {"skipped": "s3 not configured"}
    prefix = (cfg["prefix"] + "/") if cfg["prefix"] else ""
    stats = {"multipart_aborted": 0, "orphans_deleted": 0, "sessions_removed": 0, "dangling": 0}
    try:
        stats["sessions_removed"] = _sweep_expired_sessions(cfg, now)
    except Exception:
        _log.exception("sweep: expired sessions phase failed")
    try:
        for up in _s3_list_multipart(cfg, prefix):
            if up["initiated"] is not None and now - up["initiated"] > 4 * 3600:
                try:
                    s3_small(cfg, "DELETE", up["key"], query={"uploadId": up["upload_id"]})
                    stats["multipart_aborted"] += 1
                except Exception:
                    _log.exception("sweep: abort multipart %s failed", up["key"])
    except Exception:
        _log.exception("sweep: list/abort multipart phase failed")
    if not prefix:
        _log.warning("sweep: s3_prefix empty, skipping orphan/dangling scan")
        return stats
    try:
        objects = _s3_list_objects(cfg, prefix)
        referenced = _referenced_s3_keys()
        listed = {o["key"] for o in objects}
        for obj in objects:
            if obj["key"] in referenced:
                continue
            if obj["last_modified"] is None or now - obj["last_modified"] <= 24 * 3600:
                continue
            try:
                s3_small(cfg, "DELETE", obj["key"])
                stats["orphans_deleted"] += 1
            except Exception:
                _log.exception("sweep: delete orphan %s failed", obj["key"])
        dangling = sorted(k for k in referenced if k.startswith(prefix) and k not in listed)
        stats["dangling"] = len(dangling)
        for key in dangling[:50]:
            _log.warning(
                "sweep: dangling DB reference, object missing key=%s (record kept)", key
            )
    except Exception:
        _log.exception("sweep: orphan/dangling phase failed")
    _log.info("sweep: done %s", stats)
    return stats


_last_sweep = 0


def run_cleanup_once(now=None):
    """Execute one cleanup pass if lock is acquired. Returns True if pass ran."""
    global _last_sweep
    with _try_cleanup_lock() as acquired:
        if not acquired:
            return False
        ts = int(now if now is not None else time.time())
        if ts - _last_sweep >= 3600:
            _last_sweep = ts
            try:
                s3_sweep(ts)
            except Exception:
                _log.exception("cleanup: s3 sweep failed")
        try:
            with db() as conn:
                expired_items = conn.execute(
                    "SELECT code FROM items WHERE expires <= ?", (ts,)
                ).fetchall()
                expired_boxes = conn.execute(
                    "SELECT id FROM collect_boxes WHERE expires <= ?", (ts,)
                ).fetchall()
                expired_inboxes = conn.execute(
                    "SELECT code FROM inboxes WHERE expires <= ?", (ts,)
                ).fetchall()
                pending = conn.execute(
                    "SELECT backend, storage_key FROM pending_deletes WHERE delete_after <= ?",
                    (ts,),
                ).fetchall()
                conn.execute("DELETE FROM pickup_fails WHERE ts < ?", (ts - 3600,))
                conn.execute("DELETE FROM login_fails WHERE ts < ?", (ts - 1200,))
                conn.execute("DELETE FROM used_tickets WHERE exp < ?", (ts,))
                conn.execute("DELETE FROM p2p_signals WHERE created < ?", (ts - 1800,))
                conn.execute("DELETE FROM p2p_rooms WHERE expires <= ? OR state = 'closed'", (ts,))
                conn.execute("DELETE FROM mcp_tickets WHERE expires <= ? OR used = 1", (ts,))
        except Exception:
            _log.exception("cleanup: query phase failed")
            return True
        for r in expired_items:
            try:
                delete_item(r["code"])
            except Exception:
                _log.exception("cleanup: delete_item %s failed", r["code"])
        for b in expired_boxes:
            try:
                delete_collect_box(b["id"])
            except Exception:
                _log.exception("cleanup: delete_collect_box %s failed", b["id"])
        for r in expired_inboxes:
            try:
                delete_inbox(r["code"])
            except Exception:
                _log.exception("cleanup: delete_inbox %s failed", r["code"])
        for r in pending:
            try:
                if storage_delete(r["backend"], r["storage_key"]):
                    with db() as conn:
                        conn.execute(
                            "DELETE FROM pending_deletes WHERE backend = ? AND storage_key = ?",
                            (r["backend"], r["storage_key"]),
                        )
            except Exception:
                _log.exception("cleanup: pending delete %s failed", r["storage_key"])
        try:
            if os.path.isdir(paths.tmp_dir):
                for name in os.listdir(paths.tmp_dir):
                    path = os.path.join(paths.tmp_dir, name)
                    try:
                        age = ts - os.path.getmtime(path)
                    except OSError:
                        continue
                    try:
                        if os.path.isdir(path) and (
                            name.startswith("up-") or name.startswith("up3-")
                        ):
                            if age > 3600:
                                shutil.rmtree(path, ignore_errors=True)
                        elif os.path.isfile(path) and age > 3600:
                            if name.startswith("dup-") and name.endswith(".json"):
                                try:
                                    with open(path, encoding="utf-8") as fh:
                                        meta = json.load(fh)
                                    cfg = s3_cfg()
                                    files = meta.get("files") or [meta]
                                    for fm in files:
                                        if isinstance(fm, dict) and fm.get("multipart"):
                                            _abort_multipart(
                                                cfg, fm.get("key", ""), fm.get("s3_upload_id")
                                            )
                                except Exception:
                                    _log.exception(
                                        "cleanup: abort stale session %s failed", name
                                    )
                            os.remove(path)
                    except OSError:
                        _log.exception("cleanup: tmp entry %s failed", name)
        except Exception:
            _log.exception("cleanup: tmp phase failed")
        try:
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
            try:
                run_cleanup_once()
            except Exception:
                _log.exception("cleanup loop failed")

    t = threading.Thread(target=_loop, daemon=True)
    t.start()
    return t
