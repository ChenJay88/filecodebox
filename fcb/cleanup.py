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
import re
import shutil
import threading
import time
from contextlib import contextmanager

from fcb.config import paths
from fcb.db import db
from fcb.storage import (
    StorageError,
    resume_pending_rotates,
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
    """Acquire non-blocking exclusive lock so only ONE gunicorn worker runs cleanup at a time.

    L6: acquisition errors yield False, but errors raised by the locked
    body propagate unchanged (previously the yield sat inside the
    try/except OSError, turning body OSErrors into
    "RuntimeError: generator didn't stop" and losing the original)."""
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
    except OSError:
        locked = False
    try:
        yield locked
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
    """Delete an item and its blobs. Returns False (record kept for
    retry) on storage failure or an unparseable files manifest (M7).

    Race-safe against async key rotation: the row is deleted
    conditionally on the exact storage_key/files snapshot whose blobs
    were just deleted; if rotation repointed the row meanwhile, the loop
    re-reads and deletes the new key too, so burn content is actually
    destroyed instead of surviving under the rotated key."""
    for _attempt in range(5):
        with db() as conn:
            row = conn.execute(
                "SELECT backend, storage_key, files FROM items WHERE code = ?", (code,)
            ).fetchone()
        if row is None:
            return True
        keys = []
        if row["files"]:
            try:
                manifest = json.loads(row["files"])
                if not isinstance(manifest, list) or any(
                    not isinstance(f, dict) or not f.get("key") for f in manifest
                ):
                    raise ValueError("manifest entries missing key")
                keys = [f["key"] for f in manifest]
            except Exception:
                # M7: never delete the row when we cannot enumerate its
                # blobs -- the unlisted blobs would be orphaned forever.
                _log.warning(
                    "delete_item %s: unparseable files manifest, keeping record", code
                )
                return False
        if row["storage_key"] and row["storage_key"] not in keys:
            keys.append(row["storage_key"])
        if not all(storage_delete(row["backend"], k) for k in keys):
            _log.warning("delete_item %s: storage delete failed, keeping record for retry", code)
            return False
        with db() as conn:
            cur = conn.execute(
                "DELETE FROM items WHERE code = ? AND storage_key IS ? AND files IS ?",
                (code, row["storage_key"], row["files"]),
            )
            deleted = cur.rowcount
        if deleted:
            return True
        # Row changed under us (rotation repoint): loop and delete the
        # newly referenced key as well.
    _log.warning("delete_item %s: row kept changing, keeping record for retry", code)
    return False


def delete_collect_box(box_id):
    """Delete a collect box, its submissions, and their blobs (H6).

    The parent row is deleted FIRST, in the same BEGIN IMMEDIATE
    transaction that snapshots the submissions, so a concurrent submit
    whose INSERT is guarded by EXISTS(parent) either lands before the
    snapshot (and is included) or is rejected -- it can no longer be
    accepted and then silently wiped by an unconditional child delete.
    Only snapshot submission ids are deleted; any row that still appears
    afterwards (unguarded legacy insert) is picked up by the next loop
    iteration and its blob deleted too, never orphaned. Storage failure
    returns False with child rows kept; retry works even though the
    parent is already gone (cleanup also retries orphaned children)."""
    for _attempt in range(5):
        with db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                subs = conn.execute(
                    "SELECT id, backend, storage_key FROM collect_submissions "
                    "WHERE box_id = ?",
                    (box_id,),
                ).fetchall()
                conn.execute("DELETE FROM collect_boxes WHERE id = ?", (box_id,))
            except BaseException:
                conn.rollback()
                raise
            conn.commit()
        if not subs:
            return True
        if not all(
            storage_delete(s["backend"], s["storage_key"])
            for s in subs if s["storage_key"]
        ):
            _log.warning("delete_collect_box %s: storage delete failed, keeping records", box_id)
            return False
        ids = [s["id"] for s in subs]
        with db() as conn:
            conn.execute(
                "DELETE FROM collect_submissions WHERE id IN (%s)"
                % ",".join("?" * len(ids)),
                ids,
            )
    return False


def delete_inbox(code):
    """Delete an inbox, its files, and their blobs (H6; same
    parent-row-first design as delete_collect_box)."""
    code = code.upper()
    for _attempt in range(5):
        with db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                rows = conn.execute(
                    "SELECT id, backend, storage_key FROM inbox_files "
                    "WHERE inbox_code = ?",
                    (code,),
                ).fetchall()
                conn.execute("DELETE FROM inboxes WHERE code = ?", (code,))
            except BaseException:
                conn.rollback()
                raise
            conn.commit()
        if not rows:
            return True
        if not all(storage_delete(r["backend"], r["storage_key"]) for r in rows):
            _log.warning("delete_inbox %s: storage delete failed, keeping records for retry", code)
            return False
        ids = [r["id"] for r in rows]
        with db() as conn:
            conn.execute(
                "DELETE FROM inbox_files WHERE id IN (%s)" % ",".join("?" * len(ids)),
                ids,
            )
    return False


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
        # L21/L19: rotated copies and in-flight multipart targets are
        # referenced even before the DB row points at them.
        try:
            for row in conn.execute("SELECT old_key, new_key FROM pending_rotates"):
                keys.update(k for k in row if k)
            for row in conn.execute("SELECT storage_key FROM multipart_uploads"):
                if row[0]:
                    keys.add(row[0])
        except Exception:
            pass  # pre-migration schema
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


SESSION_TTL_SECONDS = 4 * 3600  # unified upload-session inactivity TTL (H5)
# Untracked multipart uploads (no heartbeat row, no session meta) are only
# aborted after this much longer threshold (L19): they may be presigned
# direct uploads whose session state lives elsewhere.
UNTRACKED_MULTIPART_TTL_SECONDS = 7 * 24 * 3600
# App object-key shape (make_object_name / legacy), for orphan scans that
# must not touch unrelated objects in a shared bucket (L20).
_APP_KEY_RE = re.compile(
    r"^(?:[A-Za-z0-9._-]+/)*[A-Z0-9]{6,10}(?:-[0-9a-f]{32}(?:-\d+)?)?\.bin$"
)


def _session_activity_mtime(path):
    """Latest mtime of a session dir/file and everything inside it (H5):
    overwriting an existing part or touching a heartbeat/in-progress
    marker counts as activity even when the directory mtime is old."""
    try:
        latest = os.path.getmtime(path)
    except OSError:
        return 0
    if os.path.isdir(path):
        for root, _dirs, files in os.walk(path):
            for name in files:
                try:
                    latest = max(latest, os.path.getmtime(os.path.join(root, name)))
                except OSError:
                    pass
    else:
        # Sibling heartbeat / in-progress markers: dup-<id>.heartbeat etc.
        stem = path[:-5] if path.endswith(".json") else path
        for suffix in (".heartbeat", ".inprogress"):
            try:
                latest = max(latest, os.path.getmtime(stem + suffix))
            except OSError:
                pass
    return latest


def _session_multipart_uploads():
    """{(key, upload_id): session_activity_mtime} from dup- session metas."""
    out = {}
    try:
        names = os.listdir(paths.tmp_dir)
    except OSError:
        return out
    for name in names:
        if not (name.startswith("dup-") and name.endswith(".json")):
            continue
        path = os.path.join(paths.tmp_dir, name)
        try:
            with open(path, encoding="utf-8") as fh:
                meta = json.load(fh)
        except (OSError, ValueError):
            continue
        if not isinstance(meta, dict):
            continue
        activity = _session_activity_mtime(path)
        for fm in meta.get("files") or [meta]:
            if isinstance(fm, dict) and fm.get("multipart") and fm.get("s3_upload_id"):
                out[(fm.get("key", ""), fm["s3_upload_id"])] = activity
    return out


def _tracked_multipart_uploads():
    """{(key, upload_id): heartbeat} for server-side multipart (L19)."""
    out = {}
    try:
        with db() as conn:
            for row in conn.execute(
                "SELECT storage_key, upload_id, heartbeat FROM multipart_uploads"
            ):
                out[(row[0], row[1])] = row[2]
    except Exception:
        pass
    return out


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
            if now - _session_activity_mtime(path) <= SESSION_TTL_SECONDS:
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
        # L19: never abort a multipart upload that is still active.
        # Server-side uploads heartbeat per part (multipart_uploads);
        # presigned direct uploads are tracked by their dup- session
        # meta activity. Only tracked-but-stale (>4h silent) uploads are
        # aborted promptly; untracked uploads (session state lost, or
        # another app sharing the bucket) need the 7-day threshold and an
        # app-shaped key.
        tracked = _tracked_multipart_uploads()
        session_ups = _session_multipart_uploads()
        for up in _s3_list_multipart(cfg, prefix):
            ident = (up["key"], up["upload_id"])
            if ident in tracked:
                if now - tracked[ident] <= SESSION_TTL_SECONDS:
                    continue
            elif ident in session_ups:
                if now - session_ups[ident] <= SESSION_TTL_SECONDS:
                    continue
            else:
                if not _APP_KEY_RE.match(up["key"] or ""):
                    continue
                if up["initiated"] is None or \
                        now - up["initiated"] <= UNTRACKED_MULTIPART_TTL_SECONDS:
                    continue
            try:
                s3_small(cfg, "DELETE", up["key"], query={"uploadId": up["upload_id"]})
                stats["multipart_aborted"] += 1
                if ident in tracked:
                    with db() as conn:
                        conn.execute(
                            "DELETE FROM multipart_uploads "
                            "WHERE storage_key = ? AND upload_id = ?",
                            ident,
                        )
            except Exception:
                _log.exception("sweep: abort multipart %s failed", up["key"])
    except Exception:
        _log.exception("sweep: list/abort multipart phase failed")
    try:
        # L20: with an empty prefix the bucket may be shared, so only
        # objects whose key matches this app's naming pattern are ever
        # considered orphans; unrelated objects are left untouched.
        objects = _s3_list_objects(cfg, prefix)
        referenced = _referenced_s3_keys()
        listed = {o["key"] for o in objects}
        for obj in objects:
            if obj["key"] in referenced:
                continue
            if not prefix and not _APP_KEY_RE.match(obj["key"] or ""):
                continue
            if obj["last_modified"] is None or now - obj["last_modified"] <= 24 * 3600:
                continue
            try:
                s3_small(cfg, "DELETE", obj["key"])
                stats["orphans_deleted"] += 1
            except Exception:
                _log.exception("sweep: delete orphan %s failed", obj["key"])
        dangling = sorted(
            k for k in referenced
            if (k.startswith(prefix) if prefix else _APP_KEY_RE.match(k or ""))
            and k not in listed
        )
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
                # H6 retry: children whose parent row is already gone
                # (storage failed during an earlier delete) must keep
                # being retried, not orphaned.
                orphan_boxes = conn.execute(
                    "SELECT DISTINCT box_id AS id FROM collect_submissions "
                    "WHERE box_id NOT IN (SELECT id FROM collect_boxes)"
                ).fetchall()
                orphan_inboxes = conn.execute(
                    "SELECT DISTINCT inbox_code AS code FROM inbox_files "
                    "WHERE inbox_code NOT IN (SELECT code FROM inboxes)"
                ).fetchall()
                try:
                    conn.execute(
                        "DELETE FROM code_reservations WHERE expires <= ?", (ts,)
                    )
                    conn.execute(
                        "DELETE FROM multipart_uploads WHERE heartbeat < ?",
                        (ts - UNTRACKED_MULTIPART_TTL_SECONDS,),
                    )
                except Exception:
                    pass  # pre-migration schema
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
        for b in orphan_boxes:
            try:
                delete_collect_box(b["id"])
            except Exception:
                _log.exception("cleanup: orphan collect box %s failed", b["id"])
        for r in orphan_inboxes:
            try:
                delete_inbox(r["code"])
            except Exception:
                _log.exception("cleanup: orphan inbox %s failed", r["code"])
        try:
            resume_pending_rotates(ts)  # L21
        except Exception:
            _log.exception("cleanup: resume pending rotates failed")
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
                        # H5: liveness is the newest mtime anywhere in
                        # the session (part overwrite, heartbeat,
                        # .inprogress marker, meta touch), not the
                        # directory mtime; session TTL is a unified 4h
                        # for chunked dirs and dup- direct sessions.
                        age = ts - _session_activity_mtime(path)
                    except OSError:
                        continue
                    try:
                        if os.path.isdir(path) and (
                            name.startswith("up-") or name.startswith("up3-")
                        ):
                            if age > SESSION_TTL_SECONDS:
                                shutil.rmtree(path, ignore_errors=True)
                        elif os.path.isfile(path) and name.startswith("dup-") \
                                and name.endswith(".json"):
                            if age > SESSION_TTL_SECONDS:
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
                                for suffix in (".heartbeat", ".inprogress"):
                                    try:
                                        os.remove(path[:-5] + suffix)
                                    except OSError:
                                        pass
                        elif os.path.isfile(path) and age > 3600:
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


_cleanup_threads = {}
_cleanup_threads_lock = threading.Lock()


def start_cleanup_thread(interval=600):
    """Start the cleanup loop, at most one thread per data_dir per
    process (L22: repeated create_app() calls used to stack duplicate
    threads all operating on the latest global paths). The first pass
    runs shortly after startup so persisted rotate intents and expired
    records are resumed promptly after a restart (L21)."""
    key = os.path.abspath(paths.data_dir)
    with _cleanup_threads_lock:
        existing = _cleanup_threads.get(key)
        if existing is not None and existing.is_alive():
            return existing

        def _loop():
            delay = min(interval, 5)
            while True:
                time.sleep(delay)
                delay = interval
                try:
                    run_cleanup_once()
                except Exception:
                    _log.exception("cleanup loop failed")

        t = threading.Thread(target=_loop, daemon=True, name="fcb-cleanup")
        _cleanup_threads[key] = t
        t.start()
        return t
