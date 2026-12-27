# -*- coding: utf-8 -*-
"""Storage backend tests: local, randomized keys, S3 SigV4/presign/multipart, WebDAV digest, cleanup lock."""
import os

import pytest
import urllib.parse

from fcb.cleanup import _try_cleanup_lock, run_cleanup_once
from fcb.config import paths
from fcb.storage import (
    _dav_digest_header,
    s3_object_key,
    s3_presign_url,
    s3_signed_headers,
    storage_delete,
    storage_read,
    storage_save,
    storage_stream,
    storage_test,
)


def test_local_storage_randomized_keys_and_range(app, tmp_path):
    src = tmp_path / "src.bin"
    payload = b"hello-filecodebox-storage-test-0123456789"
    src.write_bytes(payload)

    k1 = storage_save("local", "ABCD23", str(src))
    assert k1 != "ABCD23.bin"
    assert k1.startswith("ABCD23-") and k1.endswith(".bin")
    assert storage_read("local", k1) == payload
    assert b"".join(storage_stream("local", k1, start=6, end=16)) == payload[6:17]

    storage_delete("local", k1)
    assert not os.path.exists(os.path.join(paths.blob_dir, os.path.basename(k1)))

    ok, msg = storage_test("local")
    assert ok is True and msg == "ok"


def test_s3_sigv4_presign_and_randomized_keys(app):
    cfg = {
        "endpoint": "https://acct123.r2.cloudflarestorage.com",
        "bucket": "my-bucket",
        "region": "auto",
        "access": "AKIAEXAMPLE",
        "secret": "SECRETEXAMPLEKEY",
        "prefix": "wjkdg",
        "path_style": True,
        "public_domain": "",
    }
    k1 = s3_object_key(cfg, "XYZ234")
    k2 = s3_object_key(cfg, "XYZ234")
    assert k1 != k2  # randomized per object to prevent public bucket enumeration!
    assert k1.startswith("wjkdg/XYZ234-")

    url = s3_presign_url(cfg, "PUT", k1, expires=900)
    parsed = urllib.parse.urlsplit(url)
    qs = urllib.parse.parse_qs(parsed.query)
    assert parsed.netloc == "acct123.r2.cloudflarestorage.com"
    assert qs["X-Amz-Algorithm"] == ["AWS4-HMAC-SHA256"]
    assert qs["X-Amz-Expires"] == ["900"]
    assert len(qs["X-Amz-Signature"][0]) == 64

    hdrs = s3_signed_headers(cfg, "GET", "https://acct123.r2.cloudflarestorage.com/my-bucket/" + k1, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert hdrs["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/")
    assert "x-amz-date" in hdrs

    # Custom public acceleration domain only for explicitly public GETs;
    # default is always a short-lived signed URL.
    cfg_pub = dict(cfg, public_domain="r2.example.com")
    assert s3_presign_url(cfg_pub, "GET", k1, public_ok=True) == f"https://r2.example.com/{k1}"
    assert "X-Amz-Signature" in s3_presign_url(cfg_pub, "GET", k1)


def test_webdav_digest_header_generation():
    cfg = {"username": "alice", "password": "secret"}
    hdr = _dav_digest_header(
        cfg,
        "PUT",
        "/dav/wjkdg/test.bin",
        'Digest realm="Nextcloud", nonce="abc123", qop="auth", opaque="op99"',
    )
    assert hdr.startswith('Digest username="alice", realm="Nextcloud"')
    assert 'qop=auth' in hdr and 'opaque="op99"' in hdr


def test_cleanup_lock_prevents_concurrent_passes(app):
    with _try_cleanup_lock() as first:
        assert first is True
        # Second worker trying to run cleanup while lock is held skips cleanly
        assert run_cleanup_once() is False
    # After lock release, cleanup runs normally
    assert run_cleanup_once() is True


def test_webdav_redirect_scheme_downgrade_refused(monkeypatch):
    from fcb import storage as st

    seen_calls = []

    class FakeResp:
        def __init__(self, status):
            self.status = status

        def read(self, n=-1):
            return b""

        def close(self):
            pass

    def fake_http_open(url, method, headers, body_file=None, body_len=None, timeout=300):
        seen_calls.append((url, dict(headers)))
        if len(seen_calls) == 1:
            return 302, {"location": "http://dav.example.com/files/obj.bin"}, FakeResp(302)
        return 200, {}, FakeResp(200)

    monkeypatch.setattr(st, "_http_open", fake_http_open)
    cfg = {"url": "https://dav.example.com/dav", "username": "alice", "password": "secret", "prefix": ""}
    # https->http downgrade is refused outright (body would go cleartext);
    # the second hop is never dialed.
    with pytest.raises(st.StorageError):
        st._dav_open(cfg, "GET", "obj.bin")
    assert len(seen_calls) == 1
