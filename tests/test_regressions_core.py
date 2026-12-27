# -*- coding: utf-8 -*-
"""Regression tests for core-module bug-audit fixes (H3-H6, M1/M3/M5/M7,
M11/M14-M16, L2-L8/L13/L17-L23/L27). Route-level regressions live in
sibling test files owned by the route agents."""
import io
import json
import os
import subprocess
import sys
import threading
import time
import zipfile

import pytest


# ---- config: strict_int / strict_bool (L2, M19 helper) -------------------- #
def test_strict_int_huge_digit_string_returns_none():
    from fcb.config import strict_int

    assert strict_int("9" * 5000) is None  # no ValueError from int() cap
    assert strict_int("-" + "9" * 5000) is None
    assert strict_int(" 42 ") == 42
    assert strict_int(-7) == -7
    assert strict_int(True) is None
    assert strict_int(1.5) is None
    assert strict_int("1e3") is None
    assert strict_int(None) is None


def test_strict_bool_contract():
    from fcb.config import strict_bool

    assert strict_bool(True) is True
    assert strict_bool(False) is False
    assert strict_bool(1) is True
    assert strict_bool(0) is False
    assert strict_bool("1") is True
    assert strict_bool("0") is False
    assert strict_bool(" true ") is True
    assert strict_bool("FALSE") is False
    for bad in (None, "yes", "on", "", 2, -1, 1.0, [], {}, "2"):
        assert strict_bool(bad) is None, bad


# ---- zip_stream: ZIP64, casefold dedupe, long names (H4, L17) ------------- #
def _read_zip(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        assert zf.testzip() is None
        return {name: zf.read(name) for name in zf.namelist()}


def test_zip64_forced_threshold_roundtrip():
    from fcb.zip_stream import stream_zip_entries

    entries = [
        ("a.txt", [b"hello world"], 11),
        ("b.bin", [b"y" * 50], 50),
        ("c.txt", [b"z"], 1),
    ]
    raw = b"".join(stream_zip_entries(entries, zip64_threshold=16))
    # ZIP64 EOCD + locator signatures present.
    assert b"PK\x06\x06" in raw and b"PK\x06\x07" in raw
    assert _read_zip(raw) == {
        "a.txt": b"hello world", "b.bin": b"y" * 50, "c.txt": b"z",
    }


def test_zip_unknown_size_entries_are_valid_zip64():
    from fcb.zip_stream import stream_zip_entries

    raw = b"".join(stream_zip_entries([("a.txt", [b"hello"]), ("b.txt", [b"!"])]))
    assert _read_zip(raw) == {"a.txt": b"hello", "b.txt": b"!"}


def test_zip_small_hinted_entries_stay_classic():
    from fcb.zip_stream import stream_zip_entries

    raw = b"".join(stream_zip_entries([("a.txt", [b"hello"], 5)]))
    assert b"PK\x06\x06" not in raw  # no ZIP64 EOCD for a tiny classic zip
    assert _read_zip(raw) == {"a.txt": b"hello"}


def test_zip_casefold_dedupe_and_long_filename():
    from fcb.zip_stream import stream_zip_entries

    long_name = "x" * 70000 + ".txt"
    raw = b"".join(stream_zip_entries([
        ("A.txt", [b"1"], 1),
        ("a.TXT", [b"2"], 1),
        (long_name, [b"3"], 1),
    ]))
    out = _read_zip(raw)
    names = list(out)
    assert names[0] == "A.txt" and names[1] == "a (1).TXT"  # L17
    assert len(names[2].encode("utf-8")) <= 65535
    assert names[2].endswith(".txt")
    assert out[names[1]] == b"2"


# ---- security: json_dict (L1), donate URL (L27) ---------------------------- #
def test_json_dict_contract(app):
    from fcb.security import json_dict

    with app.test_request_context("/x", method="POST", json={"a": 1}):
        assert json_dict() == {"a": 1}
    with app.test_request_context("/x", method="POST", json=[1, 2]):
        assert json_dict() is None
    with app.test_request_context("/x", method="POST", data=""):
        assert json_dict() == {}
    with app.test_request_context(
        "/x", method="POST", data="{oops", content_type="application/json"
    ):
        assert json_dict() is None
    with app.test_request_context("/x", method="POST", data={"a": "b"}):
        assert json_dict() == {}


def test_donate_url_backslash_rejected():
    from fcb.security import validate_safe_ui_url

    for bad in ("/\\evil.example/x.png", "//evil.example/x.png",
                "\\\\evil.example", "https://example.com\\@evil.example/"):
        with pytest.raises(ValueError):
            validate_safe_ui_url(bad)
    assert validate_safe_ui_url("/static/qr.png") == "/static/qr.png"
    assert validate_safe_ui_url("https://example.com/qr.png")


# ---- security: SSRF (M11) --------------------------------------------------- #
def test_ssrf_cgnat_and_special_ranges_blocked():
    from fcb.security import _ip_is_private_or_reserved, validate_outbound_host

    for ip in ("100.64.0.1", "100.100.100.200", "192.88.99.1", "127.0.0.1",
               "10.0.0.5", "169.254.169.254", "192.0.2.1", "::ffff:127.0.0.1",
               "fe80::1", "0.0.0.0"):
        assert _ip_is_private_or_reserved(ip) is True, ip
        with pytest.raises(ValueError):
            validate_outbound_host(ip, allow_private=False, resolve_dns=False)
    assert _ip_is_private_or_reserved("8.8.8.8") is False
    assert _ip_is_private_or_reserved("::ffff:8.8.8.8") is False
    # Explicit operator opt-in still permits private endpoints.
    assert validate_outbound_host("192.168.1.10", allow_private=True) == "192.168.1.10"
    assert validate_outbound_host("100.64.0.1", allow_private=True) == "100.64.0.1"


def test_validate_outbound_host_strict_dns_fail_closed(monkeypatch):
    import socket

    from fcb.security import resolve_pinned_ip, validate_outbound_host

    def boom(*a, **k):
        raise socket.gaierror("nope")

    monkeypatch.setattr(socket, "getaddrinfo", boom)
    # Config-time default stays fail-open; connection-time strict fails closed.
    assert validate_outbound_host("storage.example.com") == "storage.example.com"
    with pytest.raises(ValueError):
        validate_outbound_host("storage.example.com", strict_dns=True)
    with pytest.raises(ValueError):
        resolve_pinned_ip("storage.example.com", 443)


def test_resolve_pinned_ip_rejects_private_dns_answer(monkeypatch):
    import socket

    from fcb.security import resolve_pinned_ip

    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.64.0.9", 443)),
        ],
    )
    with pytest.raises(ValueError):
        resolve_pinned_ip("rebind.example.com", 443)
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ],
    )
    assert resolve_pinned_ip("ok.example.com", 443) == "93.184.216.34"
    assert resolve_pinned_ip("192.168.1.5", 443, allow_private=True) is None


def test_storage_http_open_pins_ip_and_keeps_host(monkeypatch):
    from fcb import storage as st

    monkeypatch.setattr(
        st, "resolve_and_validate_outbound_url",
        lambda url, allow_private=False, strict_dns=False: (url, "93.184.216.34"),
    )
    seen = {}

    class FakeResp:
        status = 200

        def getheaders(self):
            return []

    class FakeConn:
        def __init__(self, host, port=None, timeout=None):
            seen["host"] = host
            seen["port"] = port
            seen["headers"] = {}

        def putrequest(self, method, path, **kw):
            seen["method"] = method
            seen["path"] = path

        def putheader(self, k, v):
            seen["headers"][k] = v

        def endheaders(self):
            pass

        def getresponse(self):
            return FakeResp()

        def close(self):
            pass

    monkeypatch.setattr(st.http.client, "HTTPConnection", FakeConn)
    status, _h, _r = st._http_open("http://storage.example.com:8080/obj", "GET", {})
    assert status == 200
    assert seen["host"] == "93.184.216.34" and seen["port"] == 8080
    assert seen["headers"]["Host"] == "storage.example.com:8080"


# ---- security: pickup namespaces + code_taken DoS (M1) ---------------------- #
def test_pickup_namespace_isolation(app):
    from fcb.security import pickup_blocked, pickup_failed

    with app.test_request_context("/", environ_base={"REMOTE_ADDR": "203.0.113.9"}):
        for _ in range(25):
            pickup_failed("ABC234", namespace="collect")
        assert pickup_blocked("ABC234", namespace="collect") is True
        # Same code string in other namespaces is unaffected.
        assert pickup_blocked("ABC234", namespace="item") is False
        assert pickup_blocked("ABC234", namespace="p2p") is False
        assert pickup_blocked("ABC234") is False  # default namespace=item


def test_validate_requested_code_taken_does_not_feed_pickup_lock(app):
    from fcb.db import db
    from fcb.security import pickup_blocked, validate_requested_code

    now = int(time.time())
    with app.app_context():
        with db() as conn:
            conn.execute(
                "INSERT INTO items (code, kind, size, created, expires) "
                "VALUES ('VCTM22', 'file', 1, ?, ?)", (now, now + 3600),
            )
    with app.test_request_context("/", environ_base={"REMOTE_ADDR": "203.0.113.10"}):
        for _ in range(25):
            err = validate_requested_code("VCTM22")
            assert err is not None and err[1] == 409
        # Attacker probing cannot lock the victim's code for pickup.
        assert pickup_blocked("VCTM22") is False
        assert validate_requested_code("FREE23") is None


# ---- db/security: code reservations (M5) ------------------------------------ #
def test_code_reservation_lifecycle(app):
    from fcb.db import code_in_use, db, release_code_reservation, reserve_code
    from fcb.security import validate_requested_code

    with app.app_context():
        assert reserve_code("RESRV2", "session-a", 600) is True
        assert reserve_code("RESRV2", "session-b", 600) is False
        assert reserve_code("RESRV2", "session-a", 600) is True  # renew own
        with db() as conn:
            assert code_in_use(conn, "RESRV2") is True
            assert code_in_use(conn, "RESRV2", owner="session-a") is False
            assert code_in_use(conn, "RESRV2", owner="session-b") is True
        release_code_reservation("RESRV2", owner="session-b")  # not theirs
        with db() as conn:
            assert code_in_use(conn, "RESRV2") is True
        release_code_reservation("RESRV2", owner="session-a")
        with db() as conn:
            assert code_in_use(conn, "RESRV2") is False
        # Expired reservations do not block.
        assert reserve_code("EXPR22", "session-a", 600) is True
        with db() as conn:
            conn.execute(
                "UPDATE code_reservations SET expires = ? WHERE code = 'EXPR22'",
                (int(time.time()) - 1,),
            )
            assert code_in_use(conn, "EXPR22") is False
        assert reserve_code("EXPR22", "session-b", 600) is True

    with app.test_request_context("/"):
        assert validate_requested_code("NEWCD2", owner="s1", reserve_ttl=600) is None
        assert validate_requested_code("NEWCD2", owner="s1", reserve_ttl=600) is None
        err = validate_requested_code("NEWCD2", owner="s2", reserve_ttl=600)
        assert err is not None and err[1] == 409
        err = validate_requested_code("NEWCD2")  # no owner: still taken
        assert err is not None and err[1] == 409


# ---- security: download token instance binding (M3, L18) -------------------- #
def test_download_token_binds_item_instance(app):
    from fcb.db import db
    from fcb.security import (
        download_token_ttl,
        issue_download_token,
        item_instance_key,
        verify_download_token,
    )

    now = int(time.time())
    with app.app_context():
        with db() as conn:
            conn.execute(
                "INSERT INTO items (code, kind, size, created, expires, storage_key) "
                "VALUES ('TOK234', 'file', 10, ?, ?, 'TOK234-aaa.bin')",
                (now, now + 3600),
            )
            row1 = conn.execute("SELECT * FROM items WHERE code='TOK234'").fetchone()
        key1 = item_instance_key(row1)
        assert key1.startswith("iid:")  # trigger-filled instance_id
        token = issue_download_token("TOK234", 600, item_key=key1)
        assert verify_download_token("TOK234", token, item_key=key1) is True
        assert verify_download_token("TOK234", token, item_key="iid:other") is False
        assert verify_download_token("TOK234", token) is False  # bound needs instance
        legacy = issue_download_token("TOK234", 600)
        assert verify_download_token("TOK234", legacy) is True
        assert verify_download_token("TOK234", legacy, item_key=key1) is False
        # Burn + recreate same code: new instance, old token rejected.
        with db() as conn:
            conn.execute("DELETE FROM items WHERE code='TOK234'")
            conn.execute(
                "INSERT INTO items (code, kind, size, created, expires, storage_key) "
                "VALUES ('TOK234', 'file', 10, ?, ?, 'TOK234-bbb.bin')",
                (now, now + 3600),
            )
            row2 = conn.execute("SELECT * FROM items WHERE code='TOK234'").fetchone()
        key2 = item_instance_key(row2)
        assert key2 != key1
        assert verify_download_token("TOK234", token, item_key=key2) is False
        # dict rows and fallback hashing
        assert item_instance_key({"created": 1, "storage_key": "k"}) != \
            item_instance_key({"created": 2, "storage_key": "k"})
        # L18: TTL capped at remaining lifetime
        assert download_token_ttl(now + 120, ttl=1800) <= 120
        assert download_token_ttl(now - 5, ttl=1800) == 0


# ---- security: secret key atomicity (L5), XFF cap (L3), limits L4 ----------- #
def test_secret_key_concurrent_create_single_key(app, tmp_path, monkeypatch):
    from fcb import security
    from fcb.config import paths

    monkeypatch.setattr(paths, "data_dir", str(tmp_path))
    keys = []
    threads = [
        threading.Thread(target=lambda: keys.append(security.load_or_create_secret_key()))
        for _ in range(16)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(set(keys)) == 1 and len(keys[0]) == 64
    assert oct(os.stat(tmp_path / "secret_key").st_mode)[-3:] == "600"
    # Torn/empty file from a crashed first boot is repaired, not trusted.
    (tmp_path / "secret_key").write_text("")
    assert security.load_or_create_secret_key()


def test_xff_chain_capped_and_networks_loaded_once(app, monkeypatch):
    from fcb import security
    from fcb.db import set_settings

    with app.app_context():
        set_settings({"trusted_proxies": "127.0.0.0/8"})
    calls = []
    real = security._trusted_proxy_networks

    def counting():
        calls.append(1)
        return real()

    monkeypatch.setattr(security, "_trusted_proxy_networks", counting)
    chain = [f"127.0.1.{i % 250 + 1}" for i in range(500)]
    with app.test_request_context(
        "/", headers={"X-Forwarded-For": ", ".join(chain)},
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
    ):
        # All entries trusted: only the rightmost 32 are examined, so the
        # answer is chain[-32], and networks were loaded exactly once.
        assert security.get_client_ip() == chain[-32]
    assert len(calls) == 1


def test_limits_error_excludes_exact_session(app):
    from fcb.config import paths
    from fcb.db import set_settings
    from fcb.security import limits_error

    with app.app_context():
        set_settings({
            "max_inflight_per_ip": "2", "max_inflight_sessions": "200",
            "min_free_disk_gb": "0",
        })
    for sid in ("aaaa1111bbbb2222", "cccc3333dddd4444"):
        with open(os.path.join(paths.tmp_dir, f"dup-{sid}.json"), "w") as fh:
            json.dump(
                {"type": "direct", "session_id": sid, "ip_hash": "ipx",
                 "total_size": 10}, fh,
            )
    with app.app_context():
        # Excluding one exact session leaves 1 < 2: allowed.
        assert limits_error(
            "file", 10, "ipx", exclude_session_id="aaaa1111bbbb2222"
        ) is None
        # Excluding a non-existent session must not drop a real one (L4).
        err = limits_error("file", 10, "ipx", exclude_session_id="nope")
        assert err is not None and err[1] == 429


# ---- cleanup: lock (L6), active sessions (H5), delete races (H6/M7) --------- #
def test_cleanup_lock_propagates_body_oserror(app):
    from fcb.cleanup import _try_cleanup_lock

    with pytest.raises(OSError, match="boom"):
        with _try_cleanup_lock() as acquired:
            assert acquired is True
            raise OSError("boom")


def test_cleanup_keeps_active_sessions_unified_ttl(app):
    from fcb.cleanup import run_cleanup_once
    from fcb.config import paths

    now = int(time.time())
    # Chunked dir: directory mtime old, but a part was just overwritten.
    sdir = os.path.join(paths.tmp_dir, "up-activesession1")
    os.makedirs(sdir)
    part = os.path.join(sdir, "0.part")
    with open(part, "wb") as fh:
        fh.write(b"x")
    os.utime(sdir, (now - 7200, now - 7200))
    os.utime(part, (now - 60, now - 60))
    # Stale chunked dir: everything old.
    stale = os.path.join(paths.tmp_dir, "up-stalesession22")
    os.makedirs(stale)
    with open(os.path.join(stale, "meta.json"), "w") as fh:
        fh.write("{}")
    for p in (stale, os.path.join(stale, "meta.json")):
        os.utime(p, (now - 5 * 3600, now - 5 * 3600))
    # dup- direct session 2h old: kept under unified 4h TTL (was 1h).
    dup = os.path.join(paths.tmp_dir, "dup-aaaa1111bbbb2222.json")
    with open(dup, "w") as fh:
        json.dump({"type": "direct"}, fh)
    os.utime(dup, (now - 2 * 3600, now - 2 * 3600))
    # dup- session 5h old but with a fresh heartbeat sibling: kept.
    dup2 = os.path.join(paths.tmp_dir, "dup-cccc3333dddd4444.json")
    with open(dup2, "w") as fh:
        json.dump({"type": "direct"}, fh)
    os.utime(dup2, (now - 5 * 3600, now - 5 * 3600))
    hb = os.path.join(paths.tmp_dir, "dup-cccc3333dddd4444.heartbeat")
    with open(hb, "w") as fh:
        fh.write("1")
    os.utime(hb, (now - 30, now - 30))
    # dup- session 5h old, no heartbeat: removed.
    dup3 = os.path.join(paths.tmp_dir, "dup-eeee5555ffff6666.json")
    with open(dup3, "w") as fh:
        json.dump({"type": "direct"}, fh)
    os.utime(dup3, (now - 5 * 3600, now - 5 * 3600))

    assert run_cleanup_once(now=now) is True
    assert os.path.isdir(sdir)
    assert not os.path.exists(stale)
    assert os.path.exists(dup)
    assert os.path.exists(dup2)
    assert not os.path.exists(dup3)


def test_delete_item_rotation_race_and_bad_manifest(app, monkeypatch):
    from fcb import cleanup
    from fcb.db import db

    now = int(time.time())
    with app.app_context():
        with db() as conn:
            conn.execute(
                "INSERT INTO items (code, kind, size, created, expires, backend, storage_key) "
                "VALUES ('DEL234', 'file', 1, ?, ?, 's3', 'old.bin')", (now, now + 3600),
            )
    deleted = []

    def rotating_delete(backend, key):
        deleted.append(key)
        if key == "old.bin":
            # Async rotation repoints the row mid-delete (M7).
            with db() as conn:
                conn.execute(
                    "UPDATE items SET storage_key='new.bin' WHERE code='DEL234'"
                )
        return True

    monkeypatch.setattr(cleanup, "storage_delete", rotating_delete)
    with app.app_context():
        assert cleanup.delete_item("DEL234") is True
        with db() as conn:
            assert conn.execute(
                "SELECT 1 FROM items WHERE code='DEL234'"
            ).fetchone() is None
    assert deleted == ["old.bin", "new.bin"]

    # Corrupt manifest: abort, keep row, delete nothing.
    with app.app_context():
        with db() as conn:
            conn.execute(
                "INSERT INTO items (code, kind, size, created, expires, backend, storage_key, files) "
                "VALUES ('DEL235', 'file', 1, ?, ?, 's3', 'k.bin', '{broken')",
                (now, now + 3600),
            )
    deleted.clear()
    with app.app_context():
        assert cleanup.delete_item("DEL235") is False
        with db() as conn:
            assert conn.execute(
                "SELECT 1 FROM items WHERE code='DEL235'"
            ).fetchone() is not None
    assert deleted == []


def test_delete_collect_box_parent_first_and_race_insert(app, monkeypatch):
    from fcb import cleanup
    from fcb.db import db

    now = int(time.time())
    with app.app_context():
        with db() as conn:
            cur = conn.execute(
                "INSERT INTO collect_boxes (drop_code, manage_token_hash, title, created, expires) "
                "VALUES ('BOX234', 'hash1', 't', ?, ?)", (now, now + 3600),
            )
            box_id = cur.lastrowid
            conn.execute(
                "INSERT INTO collect_submissions (box_id, backend, storage_key, created) "
                "VALUES (?, 'local', 'sub1.bin', ?)", (box_id, now),
            )
    parent_seen_during_delete = []
    inserted = []

    def racing_delete(backend, key):
        with db() as conn:
            parent_seen_during_delete.append(
                conn.execute(
                    "SELECT 1 FROM collect_boxes WHERE id=?", (box_id,)
                ).fetchone() is not None
            )
            if not inserted:
                inserted.append(True)
                # A submission that somehow lands after the parent is
                # gone must be cleaned up, not orphaned (H6).
                conn.execute(
                    "INSERT INTO collect_submissions (box_id, backend, storage_key, created) "
                    "VALUES (?, 'local', 'sub2.bin', ?)", (box_id, now),
                )
        return True

    monkeypatch.setattr(cleanup, "storage_delete", racing_delete)
    with app.app_context():
        assert cleanup.delete_collect_box(box_id) is True
        with db() as conn:
            assert conn.execute(
                "SELECT COUNT(*) c FROM collect_submissions WHERE box_id=?", (box_id,)
            ).fetchone()["c"] == 0
            assert conn.execute(
                "SELECT 1 FROM collect_boxes WHERE id=?", (box_id,)
            ).fetchone() is None
    assert parent_seen_during_delete[0] is False  # parent deleted first

    # Storage failure: False, child rows kept for retry.
    with app.app_context():
        with db() as conn:
            cur = conn.execute(
                "INSERT INTO collect_boxes (drop_code, manage_token_hash, title, created, expires) "
                "VALUES ('BOX235', 'hash2', 't', ?, ?)", (now, now + 3600),
            )
            box2 = cur.lastrowid
            conn.execute(
                "INSERT INTO collect_submissions (box_id, backend, storage_key, created) "
                "VALUES (?, 'local', 'sub3.bin', ?)", (box2, now),
            )
    monkeypatch.setattr(cleanup, "storage_delete", lambda b, k: False)
    with app.app_context():
        assert cleanup.delete_collect_box(box2) is False
        with db() as conn:
            assert conn.execute(
                "SELECT COUNT(*) c FROM collect_submissions WHERE box_id=?", (box2,)
            ).fetchone()["c"] == 1
    monkeypatch.setattr(cleanup, "storage_delete", lambda b, k: True)
    with app.app_context():
        assert cleanup.delete_collect_box(box2) is True  # retry after parent gone


# ---- storage: delete honesty (M16), range skip (M15), close (L7), L8 -------- #
def test_storage_delete_false_success_mocks(app, monkeypatch):
    import ftplib

    from fcb import storage as st

    class FakeFTP:
        def __init__(self, exc):
            self.exc = exc

        def delete(self, key):
            raise self.exc

        def quit(self):
            pass

        def close(self):
            pass

    monkeypatch.setattr(
        st, "_ftp_connect",
        lambda cfg: FakeFTP(ftplib.error_perm("550 Permission denied")),
    )
    assert st.storage_delete("ftp", "k.bin") is False
    monkeypatch.setattr(
        st, "_ftp_connect",
        lambda cfg: FakeFTP(ftplib.error_perm("550 No such file or directory")),
    )
    assert st.storage_delete("ftp", "k.bin") is True

    class FakeSFTP:
        def __init__(self, exc):
            self.exc = exc

        def remove(self, key):
            raise self.exc

        def close(self):
            pass

    class FakeTransport:
        def close(self):
            pass

    monkeypatch.setattr(
        st, "_sftp_connect",
        lambda cfg: (FakeTransport(), FakeSFTP(PermissionError(13, "denied"))),
    )
    assert st.storage_delete("sftp", "k.bin") is False
    monkeypatch.setattr(
        st, "_sftp_connect",
        lambda cfg: (FakeTransport(), FakeSFTP(FileNotFoundError(2, "no such file"))),
    )
    assert st.storage_delete("sftp", "k.bin") is True


def test_s3_range_ignored_skips_to_offset(app, monkeypatch):
    from fcb import storage as st

    class FakeResp:
        def __init__(self, data):
            self.buf = io.BytesIO(data)
            self.closed = False

        def read(self, n=-1):
            return self.buf.read(n)

        def close(self):
            self.closed = True

    monkeypatch.setattr(st, "s3_cfg", lambda: {"bucket": "b"})
    monkeypatch.setattr(
        st, "s3_open",
        lambda cfg, method, key, extra=None: (200, {}, FakeResp(b"0123456789AB")),
    )
    # Endpoint ignored Range (200 full body): stream must start at 4 (M15).
    assert b"".join(st.storage_stream("s3", "k.bin", start=4, end=11)) == b"456789AB"


def test_storage_stream_close_before_iteration(app, monkeypatch):
    from fcb import storage as st

    class FakeResp:
        def __init__(self):
            self.closed = False

        def read(self, n=-1):
            return b"data"

        def close(self):
            self.closed = True

    resp = FakeResp()
    monkeypatch.setattr(st, "s3_cfg", lambda: {"bucket": "b"})
    monkeypatch.setattr(
        st, "s3_open", lambda cfg, method, key, extra=None: (200, {}, resp)
    )
    stream = st.storage_stream("s3", "k.bin")
    stream.close()  # never iterated (HEAD path, L7)
    assert resp.closed is True


def test_storage_url_consistency_l8():
    from fcb.storage import s3_presign_url, s3_url

    cfg = {
        "endpoint": "https://s3.example.com/proxy", "bucket": "bkt",
        "region": "auto", "access": "AK", "secret": "SK", "prefix": "wjkdg",
        "path_style": False, "public_domain": "httpevil.example.com",
    }
    # Virtual-host style keeps the endpoint path prefix.
    assert s3_url(cfg, "wjkdg/k.bin") == \
        "https://bkt.s3.example.com/proxy/wjkdg/k.bin"
    # "httpevil..." is a hostname, not a scheme.
    url = s3_presign_url(cfg, "GET", "wjkdg/k.bin", public_ok=True)
    assert url == "https://httpevil.example.com/wjkdg/k.bin"


def test_webdav_digest_dropped_after_redirect(monkeypatch):
    from fcb import storage as st

    calls = []

    class FakeResp:
        def read(self, n=-1):
            return b""

        def close(self):
            pass

    def fake_open(url, method, headers, body_file=None, body_len=None, timeout=300):
        calls.append((url, dict(headers)))
        if len(calls) == 1:
            return 401, {"www-authenticate": 'Digest realm="r", nonce="n", qop="auth"'}, FakeResp()
        if len(calls) == 2:
            return 302, {"location": "https://dav.example.com/other/obj.bin"}, FakeResp()
        return 200, {}, FakeResp()

    monkeypatch.setattr(st, "_http_open", fake_open)
    cfg = {"url": "https://dav.example.com/dav", "username": "alice",
           "password": "secret", "prefix": ""}
    status, _h, resp = st._dav_open(cfg, "GET", "obj.bin")
    resp.close()
    assert status == 200
    assert calls[1][1].get("Authorization", "").startswith("Digest")
    # Digest for the old URI must not be replayed at the redirect target.
    assert "Authorization" not in calls[2][1]


# ---- webhooks: empty events = none (L13) ------------------------------------ #
def test_webhook_empty_events_sends_none(app, monkeypatch):
    from fcb import webhooks
    from fcb.db import set_settings

    submitted = []
    monkeypatch.setattr(
        webhooks._executor, "submit", lambda fn: submitted.append(fn)
    )
    with app.app_context():
        set_settings({
            "webhook_enabled": "1", "webhook_url": "https://example.com/hook",
            "webhook_events": "",
        })
        webhooks.emit_webhook_event("share.created", {"kind": "file", "size": 1})
        assert submitted == []
        set_settings({"webhook_events": "share.created"})
        webhooks.emit_webhook_event("share.created", {"kind": "file", "size": 1})
        assert len(submitted) == 1
        webhooks.emit_webhook_event("share.picked", {"kind": "file"})
        assert len(submitted) == 1


# ---- body limits (H3) -------------------------------------------------------- #
def test_body_limits_part_and_json_413(client, app):
    # Chunk part endpoint: ~11MB cap, rejected before parsing.
    r = client.post(
        "/api/upload/part", data=b"x" * (11 * 1024 * 1024 + 1),
        content_type="multipart/form-data",
    )
    assert r.status_code == 413
    assert r.get_json() == {"error": "too_large"}
    # JSON control endpoint: 1MB cap.
    r = client.post(
        "/api/upload/init", data=b'{"x":"' + b"y" * (1024 * 1024) + b'"}',
        content_type="application/json",
    )
    assert r.status_code == 413
    # Small JSON still reaches the route (400 for bad params, not 413).
    r = client.post("/api/upload/init", json={"kind": "nope"})
    assert r.status_code != 413
    # MCP JSON cap is sized for base64 shares (24MB route cap + overhead).
    from fcb import _body_limit_for_request

    with app.test_request_context("/mcp", method="POST"):
        assert _body_limit_for_request() >= 24 * 1024 * 1024
    with app.test_request_context("/api/p2p/room", method="POST"):
        assert _body_limit_for_request() == 1024 * 1024


def test_body_limit_single_shot_follows_config(client, app):
    from fcb.db import set_settings

    with app.app_context():
        set_settings({"max_file_size_mb": "1", "min_free_disk_gb": "0"})
    r = client.post(
        "/api/upload", data=b"x" * (10 * 1024 * 1024),
        content_type="multipart/form-data",
    )
    assert r.status_code == 413


# ---- db: concurrent init_db migration (M14) --------------------------------- #
def test_init_db_concurrent_migration_old_schema(tmp_path):
    import sqlite3

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    conn = sqlite3.connect(data_dir / "items.db")
    conn.execute(
        "CREATE TABLE items (code TEXT PRIMARY KEY, kind TEXT, size INTEGER, "
        "created INTEGER, expires INTEGER, burn INTEGER, downloads INTEGER)"
    )
    conn.execute("CREATE TABLE pickup_fails (ip_hash TEXT, ts INTEGER)")
    conn.commit()
    conn.close()
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    script = (
        "import sys; sys.path.insert(0, %r);"
        "from fcb.config import paths; paths.configure(%r, create=True);"
        "from fcb.db import init_db; init_db()"
    ) % (repo, str(data_dir))
    procs = [
        subprocess.Popen([sys.executable, "-c", script],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for _ in range(6)
    ]
    for p in procs:
        _out, err = p.communicate(timeout=60)
        assert p.returncode == 0, err.decode()


# ---- sweep: multipart activity (L19), orphan pattern (L20) ------------------- #
def test_s3_sweep_multipart_and_orphan_rules(app, monkeypatch):
    from fcb import cleanup
    from fcb.db import db, set_settings

    now = int(time.time())
    with app.app_context():
        set_settings({
            "s3_endpoint": "https://s3.example.com", "s3_bucket": "bkt",
            "s3_access_key": "AK", "s3_secret_key": "SK", "s3_prefix": "",
        })
        with db() as conn:
            conn.execute(
                "INSERT INTO multipart_uploads VALUES ('wjkdg/AAAA22-' || printf('%032d',1) || '.bin', 'up-live', ?, ?)",
                (now - 10 * 3600, now - 60),
            )
    app_key = "BBBB33-" + "a" * 32 + ".bin"
    uploads = [
        # tracked + fresh heartbeat: keep despite 10h age
        {"key": "wjkdg/AAAA22-" + "0" * 31 + "1.bin", "upload_id": "up-live",
         "initiated": now - 10 * 3600},
        # untracked, app key, 2 days old: keep (7-day threshold)
        {"key": app_key, "upload_id": "up-young", "initiated": now - 2 * 86400},
        # untracked, app key, 8 days old: abort
        {"key": app_key, "upload_id": "up-old", "initiated": now - 8 * 86400},
        # untracked, foreign key, 30 days old: never touch
        {"key": "other-app/file.bin", "upload_id": "up-foreign",
         "initiated": now - 30 * 86400},
    ]
    objects = [
        {"key": "CCCC44-" + "b" * 32 + ".bin", "last_modified": now - 48 * 3600},
        {"key": "unrelated/keep.txt", "last_modified": now - 48 * 3600},
        {"key": "DDDD55-" + "c" * 32 + ".bin", "last_modified": now - 3600},
    ]
    deleted = []
    monkeypatch.setattr(cleanup, "_s3_list_multipart", lambda cfg, prefix: uploads)
    monkeypatch.setattr(cleanup, "_s3_list_objects", lambda cfg, prefix: objects)
    monkeypatch.setattr(
        cleanup, "s3_small",
        lambda cfg, method, key, query=None: deleted.append((key, query)),
    )
    with app.app_context():
        stats = cleanup.s3_sweep(now=now)
    assert stats["multipart_aborted"] == 1
    assert (app_key, {"uploadId": "up-old"}) in deleted
    # Empty prefix: only app-shaped orphans older than 24h are deleted.
    assert ("CCCC44-" + "b" * 32 + ".bin", None) in deleted
    assert all("unrelated" not in k for k, _q in deleted)
    assert all("DDDD55" not in k for k, _q in deleted)


# ---- rotate persistence (L21) ------------------------------------------------ #
def test_resume_pending_rotate_repoints_db(app, monkeypatch):
    from fcb import storage as st
    from fcb.db import db, set_settings

    now = int(time.time())
    with app.app_context():
        set_settings({
            "s3_endpoint": "https://s3.example.com", "s3_bucket": "bkt",
            "s3_access_key": "AK", "s3_secret_key": "SK",
        })
        with db() as conn:
            conn.execute(
                "INSERT INTO items (code, kind, size, created, expires, backend, storage_key) "
                "VALUES ('ROT234', 'file', 42, ?, ?, 's3', 'old.bin')", (now, now + 3600),
            )
            conn.execute(
                "INSERT INTO pending_rotates (old_key, new_key, size, no_store, created, last_attempt) "
                "VALUES ('old.bin', 'new.bin', 42, 0, ?, ?)", (now - 3600, now - 3600),
            )
    monkeypatch.setattr(st, "s3_head", lambda cfg, key: (42, "etag"))
    with app.app_context():
        assert st.resume_pending_rotates(now=now) == 1
        with db() as conn:
            row = conn.execute(
                "SELECT storage_key FROM items WHERE code='ROT234'"
            ).fetchone()
            assert row[0] == "new.bin"
            assert conn.execute(
                "SELECT COUNT(*) c FROM pending_rotates"
            ).fetchone()["c"] == 0
            assert conn.execute(
                "SELECT 1 FROM pending_deletes WHERE storage_key='old.bin'"
            ).fetchone() is not None


def test_async_rotate_on_rotated_failure_keeps_new_key(app, monkeypatch):
    from fcb import storage as st

    cfg = {"prefix": "wjkdg", "bucket": "bkt"}
    monkeypatch.setattr(
        st, "_copy_to_fresh_key", lambda cfg, key, size, no_store=False: "new.bin"
    )
    deleted = []
    monkeypatch.setattr(
        st, "s3_small", lambda cfg, method, key, query=None: deleted.append(key)
    )
    targets = []

    class FakeThread:
        def __init__(self, target=None, daemon=None, name=None):
            targets.append(target)

        def start(self):
            pass

    monkeypatch.setattr(st.threading, "Thread", FakeThread)

    def boom(new_key):
        raise RuntimeError("db repoint failed")

    with app.app_context():
        result = st.rotate_key_async(
            cfg, "old.bin", st.SYNC_ROTATE_MAX_BYTES + 1, False, boom
        )
        assert result == "old.bin"
        assert targets and targets[0]() is None  # run the rotate body
    # New key must NOT be deleted; intent persists for cleanup resume.
    assert deleted == []
    from fcb.db import db

    with app.app_context():
        with db() as conn:
            row = conn.execute(
                "SELECT new_key FROM pending_rotates WHERE old_key='old.bin'"
            ).fetchone()
            assert row is not None and row[0] == "new.bin"


# ---- cleanup thread guard (L22) ---------------------------------------------- #
def test_cleanup_thread_not_duplicated_per_data_dir(app, monkeypatch):
    from fcb import cleanup

    started = []

    class FakeThread:
        def __init__(self, target=None, daemon=None, name=None):
            self._alive = False

        def start(self):
            self._alive = True
            started.append(self)

        def is_alive(self):
            return self._alive

    monkeypatch.setattr(cleanup.threading, "Thread", FakeThread)
    cleanup._cleanup_threads.clear()
    t1 = cleanup.start_cleanup_thread()
    t2 = cleanup.start_cleanup_thread()
    assert t1 is t2 and len(started) == 1
    cleanup._cleanup_threads.clear()
