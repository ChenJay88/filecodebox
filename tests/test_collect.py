# -*- coding: utf-8 -*-
"""Reverse Collect Box tests: write isolation, ext/max limits, owner token, streaming ZIP."""
import io
import zipfile


def test_collect_box_write_isolation_and_streaming_zip(client):
    r = client.post(
        "/api/collect/create",
        json={
            "title": "Week 3 Lab",
            "description": "Submit PDF or TXT",
            "max_files": 2,
            "allowed_exts": [".pdf", ".txt"],
            "expires_in": 3600,
        },
    )
    assert r.status_code == 200
    created = r.get_json()
    code = created["drop_code"]
    token = created["manage_token"]

    # Public info & unified /api/item/<code> expose metadata ONLY (no submissions)
    pub = client.get(f"/api/collect/{code}").get_json()
    assert pub["title"] == "Week 3 Lab" and "submissions" not in pub
    item_pub = client.get(f"/api/item/{code}").get_json()
    assert item_pub["kind"] == "collect_box" and "submissions" not in item_pub

    # Disallowed extension rejected
    bad = client.post(
        f"/api/collect/{code}/submit",
        data={"file": (io.BytesIO(b"exe"), "bad.exe"), "sender_note": "Mallory"},
        content_type="multipart/form-data",
    )
    assert bad.status_code == 403 and bad.get_json()["error"] == "ext_not_allowed"

    # Valid file submission
    s1 = client.post(
        f"/api/collect/{code}/submit",
        data={"file": (io.BytesIO(b"%PDF-1.4 demo content"), "alice.pdf"), "sender_note": "Alice"},
        content_type="multipart/form-data",
    )
    assert s1.status_code == 200
    sub1_id = s1.get_json()["submission_id"]

    # Valid text submission
    s2 = client.post(
        f"/api/collect/{code}/submit",
        data={"text": "Bob report summary", "sender_note": "Bob"},
    )
    assert s2.status_code == 200

    # 3rd submission blocked because max_files=2
    s3 = client.post(f"/api/collect/{code}/submit", data={"text": "Charlie"})
    assert s3.status_code == 403 and s3.get_json()["error"] == "box_full"

    # Management requires valid token
    assert client.get(f"/api/collect/manage/{code}").status_code == 403
    assert client.get(f"/api/collect/manage/{code}", headers={"X-Collect-Token": "wrong"}).status_code == 403

    # Owner views submissions
    mgr = client.get(f"/api/collect/manage/{code}", headers={"X-Collect-Token": token})
    assert mgr.status_code == 200
    subs = mgr.get_json()["submissions"]
    assert len(subs) == 2

    # Individual file download
    dl1 = client.get(
        f"/api/collect/manage/{code}/file/{sub1_id}", headers={"X-Collect-Token": token}
    )
    assert dl1.status_code == 200 and dl1.data == b"%PDF-1.4 demo content"

    # Streaming ZIP download contains BOTH file and text submission!
    zr = client.get(f"/api/collect/manage/{code}/zip", headers={"X-Collect-Token": token})
    assert zr.status_code == 200
    with zipfile.ZipFile(io.BytesIO(zr.data)) as zf:
        names = set(zf.namelist())
        assert "alice.pdf" in names and "note.txt" in names
        assert zf.read("alice.pdf") == b"%PDF-1.4 demo content"
        assert zf.read("note.txt") == b"Bob report summary"

    # Toggle close & delete submission & destroy
    tg = client.post(
        f"/api/collect/manage/{code}/toggle",
        json={"is_closed": True},
        headers={"X-Collect-Token": token},
    )
    assert tg.status_code == 200 and tg.get_json()["is_closed"] is True

    assert (
        client.delete(
            f"/api/collect/manage/{code}/sub/{sub1_id}", headers={"X-Collect-Token": token}
        ).status_code
        == 200
    )
    assert (
        client.delete(f"/api/collect/manage/{code}", headers={"X-Collect-Token": token}).status_code
        == 200
    )
    assert client.get(f"/api/collect/{code}").status_code == 404


def test_collect_text_enforces_allowed_exts_max_size_and_rate_limit(client):
    # Box allowing ONLY .pdf must reject text submissions
    b_pdf = client.post(
        "/api/collect/create",
        json={"title": "PDF Only", "allowed_exts": [".pdf"], "expires_in": 3600},
    ).get_json()
    r_txt = client.post(f"/api/collect/{b_pdf['drop_code']}/submit", data={"text": "sneaky text"})
    assert r_txt.status_code == 403 and r_txt.get_json()["error"] == "ext_not_allowed"

    # Box enforcing max_file_size also enforces size on text submissions
    b_tiny = client.post(
        "/api/collect/create",
        json={"title": "Tiny Text", "allowed_exts": [".txt"], "max_file_size": 10, "expires_in": 3600},
    ).get_json()
    assert client.post(f"/api/collect/{b_tiny['drop_code']}/submit", data={"text": "x" * 20}).status_code == 413
    assert client.post(f"/api/collect/{b_tiny['drop_code']}/submit", data={"text": "hello"}).status_code == 200

    # Per-IP hourly creation cap (30 boxes/hour) prevents flooding
    for i in range(28):
        r = client.post("/api/collect/create", json={"title": f"Box {i}", "expires_in": 3600})
        assert r.status_code == 200
    blocked = client.post("/api/collect/create", json={"title": "Overflow", "expires_in": 3600})
    assert blocked.status_code == 429 and blocked.get_json()["error"] == "rate_limited"
