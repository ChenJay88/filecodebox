"use strict";
/* WebRTC P2P Direct Transfer + Reverse Collect Box frontend module */
(function () {
  const F = window.FCB;
  if (!F) return;
  const { $, t, ERR_KEYS, fmtSize, fmtTime, postJSON, authFields, authHeaders, saveBlob, safeFileName, swStartDownload, streamFetchDownload, switchMainTab, setCode, doLookup } = F;

  function mapApiErr(res, fallbackKey) {
    const code = (res && res.json && res.json.error) || "";
    if (ERR_KEYS && ERR_KEYS[code]) return t(ERR_KEYS[code]);
    return t(fallbackKey);
  }

  /* =========================================================================
   * 1. WebRTC P2P Direct Transfer (SSE signaling + DataChannel + locker fallback)
   * ========================================================================= */
  const P2P_CHUNK = 64 * 1024;
  const P2P_MEM_MAX = 100 * 1024 * 1024;      // per-file in-memory receive cap
  const P2P_HARD_MAX = 30 * 1024 * 1024 * 1024; // absolute receive cap (declared total)
  let p2pFiles = [];
  let p2pState = null; // { role, code, token, pc, dc, es }
  // L10: a join whose events-ticket/PC setup failed after the server had
  // already paired us. Retrying must reuse this token instead of POSTing
  // join again (which would 409: the receiver slot is ours already).
  let p2pPendingJoin = null;
  let p2pFallbackRef = null; // { roomCode, ref } so a failed fallback POST can retry without re-uploading

  /* M10: ice_servers entries may be plain URL strings or
     {urls, username, credential} objects (authenticated TURN). */
  function normalizeIceServers(list) {
    if (!Array.isArray(list)) return [];
    const out = [];
    for (const e of list) {
      if (typeof e === "string" && e) out.push({ urls: e });
      else if (e && typeof e === "object" && e.urls) {
        const o = { urls: e.urls };
        if (e.username != null) o.username = e.username;
        if (e.credential != null) o.credential = e.credential;
        out.push(o);
      }
    }
    return out;
  }

  function setP2pMode(recv) {
    $("segP2pSend").classList.toggle("active", !recv);
    $("segP2pRecv").classList.toggle("active", recv);
    $("p2pSendView").style.display = recv ? "none" : "";
    $("p2pRecvView").style.display = recv ? "" : "none";
  }
  $("segP2pSend").onclick = () => setP2pMode(false);
  $("segP2pRecv").onclick = () => setP2pMode(true);

  const p2pDrop = $("p2pDrop"), p2pInput = $("p2pFileInput");
  p2pDrop.onclick = () => p2pInput.click();
  p2pInput.onchange = () => { if (p2pInput.files.length) setP2pFiles([...p2pInput.files]); };
  ["dragover", "dragenter"].forEach(ev => p2pDrop.addEventListener(ev, e => { e.preventDefault(); p2pDrop.classList.add("over"); }));
  ["dragleave", "drop"].forEach(ev => p2pDrop.addEventListener(ev, e => { e.preventDefault(); p2pDrop.classList.remove("over"); }));
  p2pDrop.addEventListener("drop", e => { if (e.dataTransfer.files.length) setP2pFiles([...e.dataTransfer.files]); });

  function setP2pFiles(fs) {
    p2pFiles = fs;
    const total = fs.reduce((a, f) => a + f.size, 0);
    $("p2pFileName").textContent = fs.length === 1 ? fs[0].name : fs.map(f => f.name).join(", ");
    $("p2pFileMeta").textContent = (fs.length > 1 ? t("files_count", { n: fs.length }) : "") + fmtSize(total);
    $("p2pPicked").style.display = "";
    $("p2pDropHint").style.display = "none";
  }

  function cleanupP2p(notifyServer) {
    if (!p2pState) return;
    const st = p2pState;
    p2pState = null;
    try { if (st.es) st.es.close(); } catch (_) {}
    try { if (st.dc) st.dc.close(); } catch (_) {}
    try { if (st.pc) st.pc.close(); } catch (_) {}
    if (notifyServer && st.code && st.token) {
      fetch("/api/p2p/room/" + st.code, { method: "DELETE", headers: { "X-P2P-Token": st.token } }).catch(() => {});
    }
    $("btnP2pStart").disabled = false;
    $("btnP2pCancel").style.display = "none";
    $("btnP2pFallback").style.display = "none";
    $("btnP2pFallback").disabled = false;
    $("btnP2pJoin").disabled = false;
  }

  /* Signaling channel with managed reconnect (second audit, item 2).
     The server ends each SSE stream after FCB_SSE_MAX_STREAM_SECONDS
     (default 240s, below gunicorn's timeout) with an `event: reconnect`
     frame. Plain EventSource auto-reconnect would reuse the same URL,
     whose ticket (120s TTL) has expired by then, so reconnecting must
     fetch a FRESH ticket and resume from the last signal id (after=).
     Returns a handle with the EventSource subset callers use
     (onmessage/onerror/readyState/close): transient drops and planned
     rotations are recovered internally and never reach onerror; only
     giving up (ticket rejected / repeated failures) fires onerror with
     readyState CLOSED, preserving the L10 error handling. Terminal
     signals (closed/fallback) stop reconnecting. The initial connect
     still throws on failure so buttons/PC are cleaned up by callers. */
  async function openP2pEvents(code, token) {
    const handle = {
      onmessage: null, onerror: null,
      readyState: EventSource.CONNECTING,
      close() {
        this._closed = true;
        this.readyState = EventSource.CLOSED;
        if (this._timer) { clearTimeout(this._timer); this._timer = null; }
        if (this._es) { try { this._es.close(); } catch (_) {} this._es = null; }
      },
      _closed: false, _terminal: false, _es: null, _timer: null,
      _lastId: 0, _failures: 0
    };

    async function fetchTicket() {
      let lastErr = null;
      for (let attempt = 0; attempt < 3; attempt++) {
        if (attempt) await new Promise(r => setTimeout(r, 500 * attempt));
        try {
          const r = await fetch("/api/p2p/room/" + code + "/events-ticket", {
            method: "POST", headers: { "X-P2P-Token": token }
          });
          const j = await r.json().catch(() => null);
          if (r.ok && j && j.ticket) return j.ticket;
          lastErr = new Error("events ticket failed (HTTP " + r.status + ")");
          if (r.status >= 400 && r.status < 500) break; // token/room problem
        } catch (e) { lastErr = e; }
      }
      throw lastErr || new Error("events ticket failed");
    }

    function giveUp() {
      if (handle._closed) return;
      handle._closed = true;
      handle.readyState = EventSource.CLOSED;
      if (handle._timer) { clearTimeout(handle._timer); handle._timer = null; }
      if (handle._es) { try { handle._es.close(); } catch (_) {} handle._es = null; }
      if (handle.onerror) { try { handle.onerror(new Event("error")); } catch (_) {} }
    }

    function scheduleReconnect(immediate) {
      if (handle._closed || handle._terminal) return;
      if (handle._timer) return;
      handle.readyState = EventSource.CONNECTING;
      const delay = immediate ? 0
        : Math.min(15000, 1000 * Math.pow(2, Math.min(handle._failures, 4)));
      handle._timer = setTimeout(() => {
        handle._timer = null;
        connect(false).catch(() => {});
      }, delay);
    }

    async function connect(isFirst) {
      let ticket;
      try {
        ticket = await fetchTicket();
      } catch (e) {
        if (isFirst) throw e;
        handle._failures++;
        // A rejected ticket (room closed/expired/disabled) will never
        // succeed again; transient network errors get bounded retries.
        if (/HTTP 4\d\d/.test(e.message || "") || handle._failures > 12) giveUp();
        else scheduleReconnect(false);
        return;
      }
      if (handle._closed) return;
      const url = "/api/p2p/room/" + code + "/events?ticket=" +
        encodeURIComponent(ticket) +
        (handle._lastId ? "&after=" + handle._lastId : "");
      const es = new EventSource(url);
      handle._es = es;
      handle.readyState = EventSource.CONNECTING;
      let ready = false;
      const firstReady = isFirst ? new Promise((resolve, reject) => {
        const tm = setTimeout(() => reject(new Error("events connect timeout")), 10000);
        es.addEventListener("ready", () => { clearTimeout(tm); resolve(); }, { once: true });
        es.addEventListener("error", () => {
          if (!ready && es.readyState === EventSource.CLOSED) {
            clearTimeout(tm);
            reject(new Error("events connect failed"));
          }
        });
      }) : null;
      es.addEventListener("ready", () => {
        ready = true;
        handle._failures = 0;
        if (!handle._closed) handle.readyState = EventSource.OPEN;
      });
      es.addEventListener("reconnect", () => {
        // Planned server-side rotation: drop this stream before
        // EventSource auto-reconnects with the expired ticket, then
        // reconnect immediately with a fresh ticket + after=lastId.
        try { es.close(); } catch (_) {}
        if (handle._es === es) handle._es = null;
        scheduleReconnect(true);
      });
      es.onmessage = ev => {
        const id = parseInt(ev.lastEventId, 10);
        if (Number.isFinite(id) && id > handle._lastId) handle._lastId = id;
        try {
          const m = JSON.parse(ev.data);
          if (m && (m.type === "closed" || m.type === "fallback")) {
            handle._terminal = true;
          }
        } catch (_) {}
        if (handle.onmessage) handle.onmessage(ev);
      };
      es.onerror = () => {
        if (handle._closed || handle._es !== es) return;
        // EventSource retries transient drops itself (same URL); only
        // a CLOSED state means it gave up (e.g. expired ticket / 429),
        // which we recover from with a fresh ticket instead of
        // surfacing an error that would tear down the peer connection.
        if (es.readyState === EventSource.CLOSED) {
          handle._es = null;
          if (handle._terminal) { handle.readyState = EventSource.CLOSED; return; }
          if (!isFirst || ready) {
            handle._failures++;
            if (handle._failures > 12) giveUp();
            else scheduleReconnect(false);
          }
        }
      };
      if (firstReady) {
        try {
          await firstReady;
        } catch (e) {
          try { es.close(); } catch (_) {}
          if (handle._es === es) handle._es = null;
          handle._closed = true;
          handle.readyState = EventSource.CLOSED;
          throw e;
        }
      }
    }

    await connect(true);
    return handle;
  }

  async function p2pSendSignal(code, token, type, data) {
    await fetch("/api/p2p/room/" + code + "/signal", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-P2P-Token": token },
      body: JSON.stringify({ type, data })
    });
  }

  $("btnP2pStart").onclick = async () => {
    const msg = $("p2pSendMsg");
    msg.className = "msg"; msg.textContent = "";
    if (!p2pFiles.length) { msg.className = "msg err"; msg.textContent = t("need_file"); return; }
    if (typeof RTCPeerConnection === "undefined") { msg.className = "msg err"; msg.textContent = t("p2p_unsupported"); return; }
    cleanupP2p(true);
    p2pFallbackRef = null;
    $("btnP2pStart").disabled = true;
    let res;
    try {
      res = await postJSON("/api/p2p/room", {
        files: p2pFiles.map(f => ({ name: f.name, size: f.size, type: f.type || "application/octet-stream" })),
        ...authFields()
      });
    } catch (_) {
      $("btnP2pStart").disabled = false;
      msg.className = "msg err"; msg.textContent = t("err_network"); return;
    }
    if (res.status !== 200 || !res.json) {
      $("btnP2pStart").disabled = false;
      msg.className = "msg err"; msg.textContent = mapApiErr(res, "p2p_create_failed"); return;
    }
    const { code, sender_token: token, ice_servers: iceServers } = res.json;
    const p2pUrl = location.origin + "/#p2p/" + code;
    $("p2pOutCode").innerHTML = code.split("").map(c => "<span>" + c + "</span>").join("");
    $("p2pOutLink").value = p2pUrl;
    if (F.renderQr) F.renderQr("p2pQrBox", "p2pQrSvg", p2pUrl);
    $("p2pSendResult").style.display = "block";
    $("btnP2pCancel").style.display = "";
    $("btnP2pFallback").style.display = "";
    msg.className = "msg ok"; msg.textContent = t("p2p_waiting_peer");

    let pc, dc, es;
    try {
      pc = new RTCPeerConnection({ iceServers: normalizeIceServers(iceServers), iceTransportPolicy: res.json.ice_transport_policy === "relay" ? "relay" : "all" });
      dc = pc.createDataChannel("fcb-files", { ordered: true });
      dc.binaryType = "arraybuffer";
      dc.bufferedAmountLowThreshold = 1024 * 1024;
      // Register state before the ticket exchange so a failure can close
      // the room server-side and the user can simply create a new one.
      p2pState = { role: "sender", code, token, pc, dc, es: null };
      es = await openP2pEvents(code, token);
      if (!p2pState || p2pState.pc !== pc) { try { es.close(); } catch (_) {} return; }
      p2pState.es = es;
    } catch (_) {
      cleanupP2p(true);
      $("p2pSendResult").style.display = "none";
      msg.className = "msg err"; msg.textContent = t("p2p_conn_failed");
      return;
    }
    const pendingIce = [];
    let sigChain = Promise.resolve();

    pc.onicecandidate = ev => {
      if (ev.candidate) p2pSendSignal(code, token, "ice", ev.candidate.toJSON()).catch(() => {});
    };
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === "failed" || pc.connectionState === "disconnected") {
        msg.className = "msg err"; msg.textContent = t("p2p_conn_failed");
      }
    };
    es.onerror = () => {
      // EventSource auto-reconnects on transient drops; CLOSED is final.
      // Keep the room (and the locker fallback) usable, just tell the user.
      if (es.readyState === EventSource.CLOSED && p2pState && p2pState.pc === pc) {
        msg.className = "msg err"; msg.textContent = t("p2p_conn_failed");
      }
    };

    function waitForBufferDrain() {
      return new Promise(resolve => {
        let settled = false;
        const done = () => {
          if (settled) return;
          settled = true;
          clearTimeout(tm);
          dc.onbufferedamountlow = null;
          dc.removeEventListener("close", done);
          dc.removeEventListener("error", done);
          resolve();
        };
        const tm = setTimeout(done, 80);
        dc.onbufferedamountlow = done;
        dc.addEventListener("close", done, { once: true });
        dc.addEventListener("error", done, { once: true });
      });
    }

    dc.onopen = async () => {
      msg.className = "msg ok"; msg.textContent = t("p2p_sending", { pct: 0 });
      $("p2pSendProgWrap").style.display = "block";
      const totalBytes = Math.max(1, p2pFiles.reduce((a, f) => a + f.size, 0));
      let sentTotal = 0, lastPaint = 0;
      const speed = F.makeSpeedMeter ? F.makeSpeedMeter() : () => 0;
      try {
        for (let fi = 0; fi < p2pFiles.length; fi++) {
          const f = p2pFiles[fi];
          dc.send(JSON.stringify({ t: "file-start", i: fi, name: f.name, size: f.size, type: f.type || "application/octet-stream" }));
          for (let off = 0; off < f.size; off += P2P_CHUNK) {
            if (dc.readyState !== "open") throw new Error("channel closed");
            while (dc.bufferedAmount > 4 * 1024 * 1024) {
              if (dc.readyState !== "open") throw new Error("channel closed");
              await waitForBufferDrain();
            }
            const buf = await f.slice(off, Math.min(f.size, off + P2P_CHUNK)).arrayBuffer();
            if (dc.readyState !== "open") throw new Error("channel closed");
            dc.send(buf);
            sentTotal += buf.byteLength;
            const now = Date.now();
            if (now - lastPaint >= 120 || sentTotal >= totalBytes) {
              lastPaint = now;
              const pct = Math.min(100, Math.round(sentTotal / totalBytes * 100));
              const bps = speed(sentTotal);
              const spd = bps > 0 && F.fmtSpeed ? " · " + F.fmtSpeed(bps) : "";
              $("p2pSendProgBar").style.width = pct + "%";
              msg.textContent = t("p2p_sending", { pct }) + spd;
            }
          }
          dc.send(JSON.stringify({ t: "file-end", i: fi }));
        }
        dc.send(JSON.stringify({ t: "all-done" }));
        $("p2pSendProgBar").style.width = "100%";
        msg.className = "msg ok"; msg.textContent = t("p2p_sent_done");
      } catch (err) {
        msg.className = "msg err"; msg.textContent = t("p2p_conn_failed");
      }
    };

    es.onmessage = ev => {
      let m; try { m = JSON.parse(ev.data); } catch (_) { return; }
      sigChain = sigChain.then(async () => {
        if (!p2pState || p2pState.pc !== pc) return;
        if (m.type === "peer_joined") {
          msg.className = "msg ok"; msg.textContent = t("p2p_connecting");
          const offer = await pc.createOffer();
          await pc.setLocalDescription(offer);
          await p2pSendSignal(code, token, "offer", offer);
        } else if (m.type === "answer" && m.data) {
          await pc.setRemoteDescription(new RTCSessionDescription(m.data));
          while (pendingIce.length) {
            const c = pendingIce.shift();
            try { await pc.addIceCandidate(new RTCIceCandidate(c)); } catch (_) {}
          }
        } else if (m.type === "ice" && m.data) {
          if (!pc.remoteDescription) pendingIce.push(m.data);
          else { try { await pc.addIceCandidate(new RTCIceCandidate(m.data)); } catch (_) {} }
        } else if (m.type === "done") {
          msg.className = "msg ok"; msg.textContent = t("p2p_sent_done");
          cleanupP2p(false);
        } else if (m.type === "closed") {
          cleanupP2p(false);
        }
      }).catch(() => {});
    };
  };

  $("btnP2pCancel").onclick = () => {
    cleanupP2p(true);
    p2pFallbackRef = null;
    $("p2pSendResult").style.display = "none";
    $("p2pSendProgWrap").style.display = "none";
    $("p2pSendMsg").textContent = "";
  };

  /* Fallback: encrypt & upload P2P files to locker and notify waiting receiver! */
  $("btnP2pFallback").onclick = async () => {
    if (!p2pState || !p2pFiles.length) return;
    const { code: roomCode, token } = p2pState;
    const msg = $("p2pSendMsg");
    $("btnP2pFallback").disabled = true;
    $("p2pSendProgWrap").style.display = "block";
    msg.className = "msg"; msg.textContent = t("encrypting");
    try {
      let done = (p2pFallbackRef && p2pFallbackRef.roomCode === roomCode) ? p2pFallbackRef.done : null;
      if (!done) {
        done = await F.uploadEncryptedFiles(p2pFiles, frac => {
          const pct = Math.round(frac * 100);
          $("p2pSendProgBar").style.width = pct + "%";
          msg.textContent = t("uploading", { pct });
        });
        p2pFallbackRef = { roomCode, done };
      }
      const fbRef = done.code + (done.secret ? "." + done.secret : "");
      const r = await fetch("/api/p2p/room/" + roomCode + "/fallback", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-P2P-Token": token },
        body: JSON.stringify({ fallback_code: fbRef })
      });
      // L10: only claim success (and tear down state) when the server
      // actually accepted the fallback; otherwise keep the room and let
      // the user retry (the uploaded ref is cached above).
      if (!r.ok) throw new Error("fallback HTTP " + r.status);
      p2pFallbackRef = null;
      cleanupP2p(false);
      const fbUrl = location.origin + "/#" + fbRef;
      $("p2pOutCode").innerHTML = done.code.split("").map(c => "<span>" + c + "</span>").join("");
      $("p2pOutLink").value = fbUrl;
      if (F.renderQr) F.renderQr("p2pQrBox", "p2pQrSvg", fbUrl);
      msg.className = "msg ok"; msg.textContent = t("p2p_fallback_done", { code: done.code });
    } catch (e) {
      msg.className = "msg err"; msg.textContent = e.message || t("network_error");
    } finally {
      $("btnP2pFallback").disabled = false;
    }
  };

  /* L11: validate + display the declared manifest and get explicit user
     confirmation before any data channel is answered / file accepted. */
  function p2pManifest(files, totalSize) {
    if (!Array.isArray(files) || !files.length || files.length > 50) return null;
    let sum = 0;
    const clean = [];
    for (const f of files) {
      const size = f && f.size;
      if (!Number.isSafeInteger(size) || size < 0) return null;
      sum += size;
      if (sum > P2P_HARD_MAX) return null;
      clean.push({ name: safeFileName(f.name || "file"), size, type: String(f.type || "application/octet-stream").slice(0, 128) });
    }
    if (typeof totalSize === "number" && totalSize !== sum) return null;
    return { files: clean, total: sum };
  }
  function showP2pManifest(manifest) {
    const box = $("p2pRecvFiles");
    box.innerHTML = "";
    manifest.files.forEach(f => {
      const row = document.createElement("div"); row.className = "file-row";
      const info = document.createElement("div"); info.className = "file-info";
      const nm = document.createElement("div"); nm.className = "file-name"; nm.textContent = f.name;
      const sz = document.createElement("div"); sz.className = "file-size"; sz.textContent = fmtSize(f.size);
      info.appendChild(nm); info.appendChild(sz);
      row.appendChild(info); box.appendChild(row);
    });
  }
  function confirmP2pManifest(manifest) {
    showP2pManifest(manifest);
    const lines = manifest.files.map(f =>
      "• " + f.name.replace(/[\x00-\x1f\x7f]/g, " ") + " (" + fmtSize(f.size) + ")");
    return confirm(t("p2p_confirm_receive") + "\n\n" + lines.join("\n") +
      "\n\n" + fmtSize(manifest.total));
  }

  async function joinP2p(code) {
    code = (code || "").trim().toUpperCase();
    const msg = $("p2pRecvMsg");
    msg.className = "msg"; msg.textContent = "";
    if (!/^[A-Z0-9]{6,10}$/.test(code)) { msg.className = "msg err"; msg.textContent = t("err_bad_code"); return; }
    if (typeof RTCPeerConnection === "undefined") { msg.className = "msg err"; msg.textContent = t("p2p_unsupported"); return; }
    cleanupP2p(false);
    $("btnP2pJoin").disabled = true;
    msg.textContent = t("p2p_connecting");

    let joined = (p2pPendingJoin && p2pPendingJoin.code === code) ? p2pPendingJoin : null;
    if (!joined) {
      $("p2pRecvFiles").innerHTML = "";
      let res;
      try {
        res = await postJSON("/api/p2p/room/" + code + "/join", {});
      } catch (_) {
        $("btnP2pJoin").disabled = false;
        msg.className = "msg err"; msg.textContent = t("err_network"); return;
      }
      if (res.status !== 200 || !res.json) {
        $("btnP2pJoin").disabled = false;
        msg.className = "msg err"; msg.textContent = t(res.status === 409 ? "p2p_room_taken" : "err_not_found");
        return;
      }
      const manifest = p2pManifest(res.json.files, res.json.total_size);
      if (!manifest) {
        // Declared manifest is missing/implausible/over the hard cap:
        // refuse before accepting anything and release the room.
        if (res.json.receiver_token) {
          fetch("/api/p2p/room/" + code, { method: "DELETE", headers: { "X-P2P-Token": res.json.receiver_token } }).catch(() => {});
        }
        $("btnP2pJoin").disabled = false;
        msg.className = "msg err"; msg.textContent = t("p2p_recv_too_large");
        return;
      }
      if (res.json.state === "fallback") {
        $("btnP2pJoin").disabled = false;
        if (!res.json.fallback_code) { msg.className = "msg err"; msg.textContent = t("p2p_conn_failed"); return; }
        if (!confirmP2pManifest(manifest)) {
          msg.className = "msg err"; msg.textContent = t("p2p_declined"); return;
        }
        location.hash = "#" + res.json.fallback_code;
        return;
      }
      if (!confirmP2pManifest(manifest)) {
        // Declined: close the room so the sender is not left hanging.
        fetch("/api/p2p/room/" + code, { method: "DELETE", headers: { "X-P2P-Token": res.json.receiver_token } }).catch(() => {});
        $("btnP2pJoin").disabled = false;
        msg.className = "msg err"; msg.textContent = t("p2p_declined");
        return;
      }
      joined = {
        code, token: res.json.receiver_token, iceServers: res.json.ice_servers,
        icePolicy: res.json.ice_transport_policy, manifest
      };
    } else {
      showP2pManifest(joined.manifest);
    }
    const { token, iceServers, icePolicy, manifest } = joined;
    const grandTotal = manifest.total;

    let pc, es;
    try {
      pc = new RTCPeerConnection({ iceServers: normalizeIceServers(iceServers), iceTransportPolicy: res.json.ice_transport_policy === "relay" ? "relay" : "all" });
      p2pState = { role: "receiver", code, token, pc, dc: null, es: null };
      es = await openP2pEvents(code, token);
      if (!p2pState || p2pState.pc !== pc) { try { es.close(); } catch (_) {} return; }
      p2pState.es = es;
    } catch (_) {
      // L10: keep the pairing for a retry with the same token; the UI
      // must not burn the receiver slot on a transient ticket failure.
      p2pPendingJoin = joined;
      if (p2pState && p2pState.pc === pc) p2pState = null;
      try { if (pc) pc.close(); } catch (_) {}
      $("btnP2pJoin").disabled = false;
      msg.className = "msg err"; msg.textContent = t("p2p_conn_failed");
      return;
    }
    p2pPendingJoin = null;
    const pendingIce = [];
    let sigChain = Promise.resolve();

    pc.onicecandidate = ev => {
      if (ev.candidate) p2pSendSignal(code, token, "ice", ev.candidate.toJSON()).catch(() => {});
    };
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED && p2pState && p2pState.pc === pc) {
        // Allow resuming the same pairing (signals replay from the start).
        p2pPendingJoin = joined;
        cleanupP2p(false);
        msg.className = "msg err"; msg.textContent = t("p2p_conn_failed");
      }
    };

    let curMeta = null, curParts = [], curSwSink = null, curBytes = 0;
    let recvTotal = 0, filesDone = 0, completedAll = false, recvFailed = false;
    pc.ondatachannel = ev => {
      const dc = ev.channel;
      dc.binaryType = "arraybuffer";
      if (p2pState) p2pState.dc = dc;
      $("p2pRecvProgWrap").style.display = "block";
      msg.className = "msg ok"; msg.textContent = t("p2p_receiving", { pct: 0 });
      let recvChain = Promise.resolve();
      let lastRecvPaint = 0;
      const recvSpeed = F.makeSpeedMeter ? F.makeSpeedMeter() : () => 0;

      function sizeError() {
        const e = new Error("p2p size mismatch"); e.p2pSize = true; return e;
      }
      async function handleDcMsg(data) {
        if (recvFailed) return;
        if (typeof data === "string") {
          const ctrl = JSON.parse(data);
          if (ctrl.t === "file-start") {
            // L11: the data-channel declaration must match the manifest
            // the user confirmed; anything else aborts the transfer.
            const declared = manifest.files[ctrl.i];
            // (Name is taken from the manifest, not the channel: server
            // sanitization may differ from the sender's raw name.)
            if (curMeta || !declared || ctrl.size !== declared.size) throw sizeError();
            curMeta = declared; curParts = []; curSwSink = null; curBytes = 0;
            if (declared.size > P2P_MEM_MAX) {
              curSwSink = await swStartDownload(declared.name, declared.size, declared.type);
              if (!curSwSink) throw sizeError(); // never buffer >P2P_MEM_MAX in RAM
            }
          } else if (ctrl.t === "file-end" && curMeta) {
            if (curBytes !== curMeta.size) throw sizeError();
            const fname = curMeta.name, fsize = curMeta.size;
            if (curSwSink) { curSwSink.close(); curSwSink = null; }
            else {
              const blob = new Blob(curParts, { type: curMeta.type || "application/octet-stream" });
              if (blob.size !== fsize) throw sizeError();
              saveBlob(fname, blob);
              $("p2pRecvFiles").appendChild(F.makeFileRow(fname, blob.size, () => saveBlob(fname, blob)));
            }
            curParts = []; curMeta = null; curBytes = 0; filesDone++;
          } else if (ctrl.t === "all-done") {
            if (curMeta || filesDone !== manifest.files.length || recvTotal !== grandTotal) throw sizeError();
            completedAll = true;
            $("p2pRecvProgBar").style.width = "100%";
            msg.className = "msg ok"; msg.textContent = t("p2p_recv_done");
            p2pSendSignal(code, token, "done", {}).catch(() => {});
            cleanupP2p(false);
          }
        } else {
          if (!curMeta) throw sizeError();
          const u8 = new Uint8Array(data);
          // Count actual bytes and abort past the declared size / caps,
          // on both the in-memory and the SW-sink path.
          curBytes += u8.byteLength;
          recvTotal += u8.byteLength;
          if (curBytes > curMeta.size || recvTotal > grandTotal || recvTotal > P2P_HARD_MAX) {
            throw sizeError();
          }
          if (curSwSink) await curSwSink.write(u8);
          else curParts.push(u8);
          const now = Date.now();
          if (now - lastRecvPaint >= 120 || recvTotal >= grandTotal) {
            lastRecvPaint = now;
            const pct = grandTotal ? Math.min(100, Math.round(recvTotal / grandTotal * 100)) : 100;
            const bps = recvSpeed(recvTotal);
            const spd = bps > 0 && F.fmtSpeed ? " · " + F.fmtSpeed(bps) : "";
            $("p2pRecvProgBar").style.width = pct + "%";
            msg.textContent = t("p2p_receiving", { pct }) + spd;
          }
        }
      }

      dc.onmessage = mev => {
        const payload = mev.data;
        recvChain = recvChain.then(() => handleDcMsg(payload)).catch(err => {
          if (recvFailed) return;
          recvFailed = true;
          if (curSwSink) { try { curSwSink.abort("recv_error"); } catch (_) {} curSwSink = null; }
          curParts = []; curMeta = null;
          try { dc.close(); } catch (_) {}
          msg.className = "msg err";
          msg.textContent = t(err && err.p2pSize ? "p2p_recv_too_large" : "p2p_conn_failed");
          cleanupP2p(false);
        });
      };
      const onDrop = () => {
        if (!completedAll && !recvFailed) {
          if (curSwSink) { try { curSwSink.abort("channel_closed"); } catch (_) {} curSwSink = null; }
          msg.className = "msg err"; msg.textContent = t("p2p_conn_failed");
          cleanupP2p(false);
        }
      };
      dc.onclose = onDrop;
      dc.onerror = onDrop;
    };

    es.onmessage = ev => {
      let m; try { m = JSON.parse(ev.data); } catch (_) { return; }
      sigChain = sigChain.then(async () => {
        if (!p2pState || p2pState.pc !== pc) return;
        if (m.type === "offer" && m.data) {
          await pc.setRemoteDescription(new RTCSessionDescription(m.data));
          while (pendingIce.length) {
            const c = pendingIce.shift();
            try { await pc.addIceCandidate(new RTCIceCandidate(c)); } catch (_) {}
          }
          const ans = await pc.createAnswer();
          await pc.setLocalDescription(ans);
          await p2pSendSignal(code, token, "answer", ans);
        } else if (m.type === "ice" && m.data) {
          if (!pc.remoteDescription) pendingIce.push(m.data);
          else { try { await pc.addIceCandidate(new RTCIceCandidate(m.data)); } catch (_) {} }
        } else if (m.type === "fallback" && m.fallback_code) {
          cleanupP2p(false);
          msg.className = "msg ok"; msg.textContent = t("p2p_fallback_redirect");
          location.hash = "#" + m.fallback_code;
        } else if (m.type === "closed") {
          cleanupP2p(false);
        }
      }).catch(() => {});
    };
  }
  $("btnP2pJoin").onclick = () => joinP2p($("p2pInCode").value);

  /* =========================================================================
   * 2. Reverse Collect Box (Create / Drop / Manage + streaming ZIP)
   * ========================================================================= */
  function setCollectMode(m) {
    ["Create", "Drop", "Manage"].forEach(k => {
      const low = k.toLowerCase();
      $("segCol" + k).classList.toggle("active", low === m);
      $("col" + k + "View").style.display = low === m ? "" : "none";
    });
  }
  $("segColCreate").onclick = () => setCollectMode("create");
  $("segColDrop").onclick = () => setCollectMode("drop");
  $("segColManage").onclick = () => setCollectMode("manage");

  function loadRecentBoxes() {
    // Manage tokens are bearer credentials: keep them only for this
    // browser session, never in persistent localStorage. Purge the
    // legacy plaintext store from older versions.
    try { localStorage.removeItem("fcb-collect-boxes"); } catch (_) {}
    let list = [];
    try { list = JSON.parse(sessionStorage.getItem("fcb-collect-boxes") || "[]"); } catch (_) {}
    const nowSec = Math.floor(Date.now() / 1000);
    list = list.filter(b => b && b.code && b.token && (!b.expires_at || b.expires_at > nowSec));
    try { sessionStorage.setItem("fcb-collect-boxes", JSON.stringify(list)); } catch (_) {}
    const wrap = $("colRecentWrap"), box = $("colRecentList");
    if (!list.length) { wrap.style.display = "none"; return; }
    wrap.style.display = ""; box.innerHTML = "";
    list.slice(0, 5).forEach(b => {
      const row = document.createElement("div");
      row.className = "file-row";
      const info = document.createElement("div");
      info.className = "file-info";
      info.innerHTML = "<div class='file-name'></div><div class='file-size'></div>";
      info.querySelector(".file-name").textContent = b.title + " (" + b.code + ")";
      info.querySelector(".file-size").textContent = fmtTime(b.expires_at);
      const btn = document.createElement("button");
      btn.className = "btn teal small"; btn.textContent = t("col_seg_manage");
      btn.onclick = () => openCollectManage(b.code, b.token);
      row.appendChild(info); row.appendChild(btn);
      box.appendChild(row);
    });
    const clearBtn = document.createElement("button");
    clearBtn.className = "btn grey small";
    clearBtn.textContent = t("col_recent_clear");
    clearBtn.onclick = clearRecentBoxes;
    box.appendChild(clearBtn);
  }
  function saveRecentBox(entry) {
    let list = [];
    try { list = JSON.parse(sessionStorage.getItem("fcb-collect-boxes") || "[]"); } catch (_) {}
    list = [entry, ...list.filter(x => x.code !== entry.code)].slice(0, 10);
    try { sessionStorage.setItem("fcb-collect-boxes", JSON.stringify(list)); } catch (_) {}
    loadRecentBoxes();
  }
  function clearRecentBoxes() {
    try { sessionStorage.removeItem("fcb-collect-boxes"); localStorage.removeItem("fcb-collect-boxes"); } catch (_) {}
    loadRecentBoxes();
  }

  let lastCreatedBox = null;
  $("btnColCreate").onclick = async () => {
    const msg = $("colCreateMsg");
    msg.className = "msg"; msg.textContent = "";
    const title = $("colTitle").value.trim();
    if (!title) { msg.className = "msg err"; msg.textContent = t("col_need_title"); return; }
    $("btnColCreate").disabled = true;
    const rawExts = $("colExts").value.trim();
    const res = await postJSON("/api/collect/create", {
      title,
      description: $("colDesc").value.trim(),
      max_files: parseInt($("colMaxFiles").value, 10) || 20,
      expires_in: parseInt($("colExp").value, 10) || 86400,
      allowed_exts: rawExts ? rawExts.split(",").map(s => s.trim()).filter(Boolean) : ["*"],
      ...authFields()
    });
    $("btnColCreate").disabled = false;
    if (res.status !== 200 || !res.json) {
      msg.className = "msg err"; msg.textContent = mapApiErr(res, "col_create_failed"); return;
    }
    const { drop_code: code, manage_token: token, expires_at } = res.json;
    lastCreatedBox = { code, token, title, expires_at };
    saveRecentBox(lastCreatedBox);
    const dropUrl = location.origin + "/#collect/" + code;
    $("colOutCode").innerHTML = code.split("").map(c => "<span>" + c + "</span>").join("");
    $("colOutDropLink").value = dropUrl;
    $("colOutManageLink").value = location.origin + "/#collect-manage/" + code + "." + token;
    if (F.renderQr) F.renderQr("colQrBox", "colQrSvg", dropUrl);
    $("colCreateResult").style.display = "block";
    msg.className = "msg ok"; msg.textContent = t("col_created_ok");
  };
  $("btnColOpenManage").onclick = () => {
    if (lastCreatedBox) openCollectManage(lastCreatedBox.code, lastCreatedBox.token);
  };

  let activeDropCode = "";
  async function lookupCollectBox(code, keepMsg) {
    code = (code || "").trim().toUpperCase();
    const msg = $("colDropMsg");
    if (!keepMsg) { msg.className = "msg"; msg.textContent = ""; }
    $("colDropBoxInfo").style.display = "none";
    if (!/^[A-Z0-9]{6,10}$/.test(code)) { msg.className = "msg err"; msg.textContent = t("err_bad_code"); return false; }
    const r = await fetch("/api/collect/" + code);
    const j = await r.json().catch(() => null);
    if (!r.ok || !j) {
      msg.className = "msg err"; msg.textContent = t(r.status === 410 ? "err_expired" : "err_not_found");
      return false;
    }
    activeDropCode = j.drop_code;
    $("colDropTitle").textContent = j.title;
    $("colDropDesc").textContent = j.description || "";
    $("colDropBadge").textContent = t(j.is_closed ? "col_status_closed" : "col_status_open");
    $("colDropBadge").className = "badge" + (j.is_closed ? " closed" : "");
    const exts = (j.allowed_exts && j.allowed_exts.length) ? j.allowed_exts.join(", ") : "*";
    $("colDropMeta").textContent = t("col_drop_meta", {
      cur: j.submitted_count, max: j.max_files, exts, time: fmtTime(j.expires)
    });
    const canSubmit = !j.is_closed && j.submitted_count < j.max_files;
    $("btnColSubmit").disabled = !canSubmit;
    $("colDropBoxInfo").style.display = "";
    return canSubmit;
  }
  $("btnColLookup").onclick = () => lookupCollectBox($("colDropCodeIn").value, false);

  $("btnColSubmit").onclick = async () => {
    const msg = $("colDropMsg");
    msg.className = "msg"; msg.textContent = "";
    if (!activeDropCode) return;
    const f = $("colSubmitFile").files[0];
    const txt = $("colSubmitText").value.trim();
    if (!f && !txt) { msg.className = "msg err"; msg.textContent = t("col_need_payload"); return; }
    $("btnColSubmit").disabled = true;
    const fd = new FormData();
    const auth = authFields();
    fd.append("cf_turnstile_response", auth.cf_turnstile_response);
    fd.append("upload_ticket", auth.upload_ticket);
    if ($("colSenderNote").value.trim()) fd.append("sender_note", $("colSenderNote").value.trim());
    if (f) fd.append("file", f, f.name);
    else fd.append("text", txt);
    // Upload progress: fetch() cannot report upload progress, so submit
    // via XHR like the send/inbox flows. Bar caps at 99% until the
    // server confirms, then completes at 100%.
    const prog = $("colProgWrap"), bar = $("colProgBar");
    prog.style.display = "block"; bar.style.width = "0%";
    msg.className = "msg"; msg.textContent = t("uploading", { pct: 0 });
    const hideProg = () => setTimeout(() => { prog.style.display = "none"; bar.style.width = "0"; }, 600);
    try {
      const r = await new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.open("POST", "/api/collect/" + activeDropCode + "/submit");
        // H3: headers mirror the form fields for pre-parse validation.
        const ah = authHeaders(auth);
        Object.keys(ah).forEach(k => xhr.setRequestHeader(k, ah[k]));
        const speed = F.makeSpeedMeter ? F.makeSpeedMeter() : () => 0;
        let stallTimer = null;
        const armStall = () => {
          if (stallTimer) clearTimeout(stallTimer);
          stallTimer = setTimeout(() => { try { xhr.abort(); } catch (_) {} reject(new Error("collect submit stalled")); }, F.STALL_MS || 120000);
        };
        const clearStall = () => { if (stallTimer) { clearTimeout(stallTimer); stallTimer = null; } };
        armStall();
        xhr.upload.onprogress = e => {
          armStall();
          if (!e.lengthComputable || !e.total) return;
          const pct = Math.min(99, Math.round(e.loaded / e.total * 100));
          bar.style.width = pct + "%";
          const bps = speed(e.loaded);
          msg.textContent = t("uploading", { pct }) +
            " · " + fmtSize(e.loaded) + " / " + fmtSize(e.total) +
            (bps > 0 && F.fmtSpeed ? " · " + F.fmtSpeed(bps) : "");
        };
        xhr.onload = () => {
          clearStall();
          let j = null; try { j = JSON.parse(xhr.responseText); } catch (_) {}
          resolve({ ok: xhr.status >= 200 && xhr.status < 300, status: xhr.status, json: j });
        };
        xhr.onerror = () => { clearStall(); reject(new Error("network")); };
        xhr.onabort = () => { clearStall(); reject(new Error("aborted")); };
        xhr.send(fd);
      });
      const j = r.json;
      if (j && j.upload_ticket) window._uploadTicket = j.upload_ticket;
      if (!r.ok) {
        hideProg();
        const errCode = (j && j.error) || "";
        msg.className = "msg err";
        msg.textContent = t(
          errCode === "ext_not_allowed" ? "col_err_ext" :
          errCode === "box_closed" ? "col_err_closed" :
          errCode === "box_full" ? "col_err_full" :
          (ERR_KEYS && ERR_KEYS[errCode]) || "col_submit_failed"
        );
        $("btnColSubmit").disabled = errCode === "box_closed" || errCode === "box_full";
      } else {
        bar.style.width = "100%"; hideProg();
        $("colSubmitFile").value = ""; $("colSubmitText").value = "";
        msg.className = "msg ok"; msg.textContent = t("col_submitted_ok");
        await lookupCollectBox(activeDropCode, true);
      }
    } catch (_) {
      hideProg();
      msg.className = "msg err"; msg.textContent = t("err_network");
      $("btnColSubmit").disabled = false;
    }
  };

  let activeMgr = null;
  async function loadCollectManage(code, token) {
    code = (code || "").trim().toUpperCase();
    token = (token || "").trim();
    const msg = $("colMgrMsg");
    msg.className = "msg"; msg.textContent = "";
    $("colMgrContent").style.display = "none";
    if (!code || !token) { msg.className = "msg err"; msg.textContent = t("col_need_creds"); return; }
    const r = await fetch("/api/collect/manage/" + code, { headers: { "X-Collect-Token": token } });
    const j = await r.json().catch(() => null);
    if (!r.ok || !j) {
      msg.className = "msg err"; msg.textContent = t(r.status === 403 ? "col_bad_token" : "err_not_found");
      return;
    }
    activeMgr = { code, token, box: j.box };
    $("colMgrTitle").textContent = j.box.title + " (" + j.box.drop_code + ")";
    $("colMgrStatus").textContent = t(j.box.is_closed ? "col_status_closed" : "col_status_open");
    $("colMgrStatus").className = "badge" + (j.box.is_closed ? " closed" : "");
    $("colMgrMeta").textContent = t("col_mgr_meta", {
      cur: j.box.submitted_count, max: j.box.max_files, size: fmtSize(j.box.total_size), time: fmtTime(j.box.expires)
    });
    const list = $("colMgrList"); list.innerHTML = "";
    $("btnColZip").disabled = !j.submissions.length;
    if (!j.submissions.length) {
      const p = document.createElement("p"); p.className = "note"; p.textContent = t("col_empty_subs");
      list.appendChild(p);
    } else {
      j.submissions.forEach(s => {
        const row = document.createElement("div"); row.className = "file-row";
        const info = document.createElement("div"); info.className = "file-info";
        const nm = document.createElement("div"); nm.className = "file-name";
        nm.textContent = (s.kind === "text" ? "[TEXT] " : "") + (s.filename || "file");
        const meta = document.createElement("div"); meta.className = "file-size";
        meta.textContent = fmtSize(s.size) + " · " + fmtTime(s.created) + (s.sender_note ? " · " + s.sender_note : "");
        info.appendChild(nm); info.appendChild(meta);
        if (s.kind === "text" && s.text_content) {
          const pre = document.createElement("div");
          pre.style.cssText = "font-size:12.5px;margin-top:5px;white-space:pre-wrap;word-break:break-word;opacity:.85";
          pre.textContent = s.text_content.slice(0, 300);
          info.appendChild(pre);
        }
        const dlBtn = document.createElement("button");
        dlBtn.className = "btn teal small"; dlBtn.textContent = t("download_btn");
        dlBtn.onclick = async () => {
          // L26: header-authenticated, so stream via SW/picker sink
          // instead of blob()-ing the whole file into RAM.
          dlBtn.disabled = true;
          try {
            await streamFetchDownload("/api/collect/manage/" + code + "/file/" + s.id, {
              headers: { "X-Collect-Token": token },
              filename: s.filename || "file",
              sizeHint: s.size, exactSize: s.size
            });
          } catch (e) {
            if (!e || e.name !== "AbortError") {
              msg.className = "msg err"; msg.textContent = t("err_network");
            }
          } finally { dlBtn.disabled = false; }
        };
        const delBtn = document.createElement("button");
        delBtn.className = "btn danger small"; delBtn.textContent = t("col_del_item");
        delBtn.onclick = async () => {
          const dr = await fetch("/api/collect/manage/" + code + "/sub/" + s.id, { method: "DELETE", headers: { "X-Collect-Token": token } });
          if (dr.ok) loadCollectManage(code, token);
        };
        row.appendChild(info); row.appendChild(dlBtn); row.appendChild(delBtn);
        list.appendChild(row);
      });
    }
    $("colMgrContent").style.display = "";
  }
  $("btnColMgrLoad").onclick = () => loadCollectManage($("colMgrCode").value, $("colMgrToken").value);
  $("btnColMgrRefresh").onclick = () => { if (activeMgr) loadCollectManage(activeMgr.code, activeMgr.token); };
  $("btnColZip").onclick = async () => {
    if (!activeMgr) return;
    // L26: zip size is only approximately the box total (exact size comes
    // from Content-Length when present); stream large archives.
    const btn = $("btnColZip");
    btn.disabled = true;
    try {
      await streamFetchDownload("/api/collect/manage/" + activeMgr.code + "/zip", {
        headers: { "X-Collect-Token": activeMgr.token },
        filename: "collect-" + activeMgr.code + ".zip",
        sizeHint: activeMgr.box ? activeMgr.box.total_size : null,
        mime: "application/zip"
      });
    } catch (e) {
      if (!e || e.name !== "AbortError") {
        $("colMgrMsg").className = "msg err"; $("colMgrMsg").textContent = t("err_network");
      }
    } finally { btn.disabled = false; }
  };
  $("btnColToggle").onclick = async () => {
    if (!activeMgr) return;
    const tr = await fetch("/api/collect/manage/" + activeMgr.code + "/toggle", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Collect-Token": activeMgr.token },
      body: JSON.stringify({})
    });
    if (tr.ok) loadCollectManage(activeMgr.code, activeMgr.token);
  };
  $("btnColDestroy").onclick = async () => {
    if (!activeMgr || !confirm(t("col_confirm_destroy"))) return;
    const dr = await fetch("/api/collect/manage/" + activeMgr.code, { method: "DELETE", headers: { "X-Collect-Token": activeMgr.token } });
    if (!dr.ok) return;
    $("colMgrContent").style.display = "none";
    $("colMgrMsg").className = "msg ok"; $("colMgrMsg").textContent = t("col_destroyed_ok");
    activeMgr = null;
  };

  function openCollectDrop(code) {
    switchMainTab("collect"); setCollectMode("drop");
    $("colDropCodeIn").value = code;
    lookupCollectBox(code);
  }
  function openCollectManage(code, token) {
    switchMainTab("collect"); setCollectMode("manage");
    $("colMgrCode").value = code; $("colMgrToken").value = token;
    loadCollectManage(code, token);
  }
  function openP2pReceive(code) {
    switchMainTab("p2p"); setP2pMode(true);
    $("p2pInCode").value = code;
    joinP2p(code);
  }

  F.openCollectDrop = openCollectDrop;
  F.openCollectManage = openCollectManage;
  F.openP2pReceive = openP2pReceive;
  F.onLangApplied = loadRecentBoxes;
})();
