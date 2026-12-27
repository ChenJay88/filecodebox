# -*- coding: utf-8 -*-
"""WebRTC P2P signaling tests (SQLite WAL multi-worker safe)."""
import json


def _events(client, code, token):
    r = client.post(f"/api/p2p/room/{code}/events-ticket", headers={"X-P2P-Token": token})
    assert r.status_code == 200, r.get_data(as_text=True)
    return client.get(f"/api/p2p/room/{code}/events?once=1&ticket={r.get_json()['ticket']}")


def test_p2p_full_signaling_and_fallback_flow(client):
    # Sender creates room
    r = client.post(
        "/api/p2p/room",
        json={"files": [{"name": "video.mp4", "size": 102400, "type": "video/mp4"}]},
    )
    assert r.status_code == 200
    room = r.get_json()
    code = room["code"]
    s_tok = room["sender_token"]
    assert len(code) == 6 and s_tok

    # Smart pickup lookup identifies P2P room
    info = client.get(f"/api/item/{code}").get_json()
    assert info["kind"] == "p2p" and info["p2p_state"] == "waiting"

    # Receiver joins room
    j = client.post(f"/api/p2p/room/{code}/join")
    assert j.status_code == 200
    r_tok = j.get_json()["receiver_token"]

    # Second receiver cannot hijack paired room
    assert client.post(f"/api/p2p/room/{code}/join").status_code == 409

    # Sender polls SSE (?once=1) and sees peer_joined
    ev_s = _events(client, code, s_tok)
    assert ev_s.status_code == 200
    assert "peer_joined" in ev_s.get_data(as_text=True)

    # Forged token rejected on signal relay
    assert (
        client.post(
            f"/api/p2p/room/{code}/signal",
            json={"type": "offer", "data": {"sdp": "v=0"}},
            headers={"X-P2P-Token": "wrong-token"},
        ).status_code
        == 403
    )

    # Sender relays offer -> Receiver receives it via SSE
    assert (
        client.post(
            f"/api/p2p/room/{code}/signal",
            json={"type": "offer", "data": {"sdp": "v=0-offer"}},
            headers={"X-P2P-Token": s_tok},
        ).status_code
        == 200
    )
    ev_r = _events(client, code, r_tok)
    assert "v=0-offer" in ev_r.get_data(as_text=True)

    # Receiver cannot trigger fallback (sender-only)
    assert (
        client.post(
            f"/api/p2p/room/{code}/fallback",
            json={"fallback_code": "XYZ234"},
            headers={"X-P2P-Token": r_tok},
        ).status_code
        == 403
    )

    # Sender triggers fallback -> Receiver gets fallback signal
    fb = client.post(
        f"/api/p2p/room/{code}/fallback",
        json={"fallback_code": "XYZ234.secret123456"},
        headers={"X-P2P-Token": s_tok},
    )
    assert fb.status_code == 200
    ev_r2 = _events(client, code, r_tok)
    assert "XYZ234.secret123456" in ev_r2.get_data(as_text=True)

    # Close room
    assert (
        client.delete(f"/api/p2p/room/{code}", headers={"X-P2P-Token": s_tok}).status_code == 200
    )
    assert client.get(f"/api/item/{code}").status_code == 404


def test_p2p_per_ip_room_rate_limit(client):
    created = []
    for i in range(20):
        r = client.post(
            "/api/p2p/room",
            json={"files": [{"name": f"f{i}.bin", "size": 128}]},
        )
        assert r.status_code == 200
        created.append(r.get_json())

    # 21st concurrent room from same IP rejected with 429
    blocked = client.post("/api/p2p/room", json={"files": [{"name": "extra.bin", "size": 128}]})
    assert blocked.status_code == 429 and blocked.get_json()["error"] == "rate_limited"

    # Closing one room immediately frees a slot
    first = created[0]
    assert (
        client.delete(
            f"/api/p2p/room/{first['code']}", headers={"X-P2P-Token": first["sender_token"]}
        ).status_code
        == 200
    )
    assert client.post("/api/p2p/room", json={"files": [{"name": "ok.bin", "size": 64}]}).status_code == 200
