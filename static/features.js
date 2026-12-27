"use strict";
/* WebRTC P2P Direct Transfer + Reverse Collect Box frontend module */
(function () {
  const F = window.FCB;
  if (!F) return;
  const { $, t, ERR_KEYS, fmtSize, fmtTime, postJSON, authFields, saveBlob, safeFileName, swStartDownload, switchMainTab, setCode, doLookup } = F;

  function mapApiErr(res, fallbackKey) {
    const code = (res && res.json && res.json.error) || "";
    if (ERR_KEYS && ERR_KEYS[code]) return t(ERR_KEYS[code]);
    return t(fallbackKey);
  }

  /* =========================================================================
   * 1. WebRTC P2P Direct Transfer (SSE signaling + DataChannel + locker fallback)
   * ========================================================================= */
  const P2P_CHUNK = 64 * 1024;
  let p2pFiles = [];
  let p2pState = null; // { role, code, token, pc, dc, es }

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
    $("btnP2pJoin").disabled = false;
  }

  async function openP2pEvents(code, token) {
    // Exchange room token (header) for a 120s ticket: the long-lived
    // token must never appear in a URL (logs/history).
    const r = await fetch("/api/p2p/room/" + code + "/events-ticket", {
      method: "POST", headers: { "X-P2P-Token": token }
    });
    const j = await r.json().catch(() => null);
    if (!r.ok || !j || !j.ticket) throw new Error("events ticket failed");
    return new EventSource("/api/p2p/room/" + code + "/events?ticket=" + encodeURIComponent(j.ticket));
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
    $("btnP2pStart").disabled = true;
    const res = await postJSON("/api/p2p/room", {
      files: p2pFiles.map(f => ({ name: f.name, size: f.size, type: f.type || "application/octet-stream" })),
      ...authFields()
    });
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

    const pc = new RTCPeerConnection({ iceServers: iceServers || [] });
    const dc = pc.createDataChannel("fcb-files", { ordered: true });
    dc.binaryType = "arraybuffer";
    dc.bufferedAmountLowThreshold = 256 * 1024;

    const es = await openP2pEvents(code, token);
    p2pState = { role: "sender", code, token, pc, dc, es };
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
      let sentTotal = 0;
      try {
        for (let fi = 0; fi < p2pFiles.length; fi++) {
          const f = p2pFiles[fi];
          dc.send(JSON.stringify({ t: "file-start", i: fi, name: f.name, size: f.size, type: f.type || "application/octet-stream" }));
          for (let off = 0; off < f.size; off += P2P_CHUNK) {
            if (dc.readyState !== "open") throw new Error("channel closed");
            while (dc.bufferedAmount > 1024 * 1024) {
              if (dc.readyState !== "open") throw new Error("channel closed");
              await waitForBufferDrain();
            }
            const buf = await f.slice(off, Math.min(f.size, off + P2P_CHUNK)).arrayBuffer();
            if (dc.readyState !== "open") throw new Error("channel closed");
            dc.send(buf);
            sentTotal += buf.byteLength;
            const pct = Math.min(100, Math.round(sentTotal / totalBytes * 100));
            $("p2pSendProgBar").style.width = pct + "%";
            msg.textContent = t("p2p_sending", { pct });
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
      const done = await F.uploadEncryptedFiles(p2pFiles, frac => {
        const pct = Math.round(frac * 100);
        $("p2pSendProgBar").style.width = pct + "%";
        msg.textContent = t("uploading", { pct });
      });
      const fbRef = done.code + (done.secret ? "." + done.secret : "");
      await fetch("/api/p2p/room/" + roomCode + "/fallback", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-P2P-Token": token },
        body: JSON.stringify({ fallback_code: fbRef })
      });
      cleanupP2p(false);
      const fbUrl = location.origin + "/#" + fbRef;
      $("p2pOutCode").innerHTML = done.code.split("").map(c => "<span>" + c + "</span>").join("");
      $("p2pOutLink").value = fbUrl;
      if (F.renderQr) F.renderQr("p2pQrBox", "p2pQrSvg", fbUrl);
      msg.className = "msg ok"; msg.textContent = t("p2p_fallback_done", { code: done.code });
    } catch (e) {
      msg.className = "msg err"; msg.textContent = e.message || t("network_error");
    }
    $("btnP2pFallback").disabled = false;
  };

  async function joinP2p(code) {
    code = (code || "").trim().toUpperCase();
    const msg = $("p2pRecvMsg");
    msg.className = "msg"; msg.textContent = "";
    $("p2pRecvFiles").innerHTML = "";
    if (!/^[A-Z0-9]{6}$/.test(code)) { msg.className = "msg err"; msg.textContent = t("err_bad_code"); return; }
    if (typeof RTCPeerConnection === "undefined") { msg.className = "msg err"; msg.textContent = t("p2p_unsupported"); return; }
    cleanupP2p(false);
    $("btnP2pJoin").disabled = true;
    msg.textContent = t("p2p_connecting");
    const res = await postJSON("/api/p2p/room/" + code + "/join", {});
    if (res.status !== 200 || !res.json) {
      $("btnP2pJoin").disabled = false;
      msg.className = "msg err"; msg.textContent = t(res.status === 409 ? "p2p_room_taken" : "err_not_found");
      return;
    }
    if (res.json.state === "fallback" && res.json.fallback_code) {
      $("btnP2pJoin").disabled = false;
      location.hash = "#" + res.json.fallback_code;
      return;
    }
    const { receiver_token: token, ice_servers: iceServers, total_size: totalBytes } = res.json;
    const pc = new RTCPeerConnection({ iceServers: iceServers || [] });
    const es = await openP2pEvents(code, token);
    p2pState = { role: "receiver", code, token, pc, dc: null, es };
    const pendingIce = [];
    let sigChain = Promise.resolve();

    pc.onicecandidate = ev => {
      if (ev.candidate) p2pSendSignal(code, token, "ice", ev.candidate.toJSON()).catch(() => {});
    };

    let curMeta = null, curParts = [], curSwSink = null, recvTotal = 0, completedAll = false;
    const grandTotal = Math.max(1, totalBytes || 1);
    pc.ondatachannel = ev => {
      const dc = ev.channel;
      dc.binaryType = "arraybuffer";
      p2pState.dc = dc;
      $("p2pRecvProgWrap").style.display = "block";
      msg.className = "msg ok"; msg.textContent = t("p2p_receiving", { pct: 0 });
      let recvChain = Promise.resolve();

      async function handleDcMsg(data) {
        if (typeof data === "string") {
          const ctrl = JSON.parse(data);
          if (ctrl.t === "file-start") {
            curMeta = ctrl; curParts = []; curSwSink = null;
            if (ctrl.size > 100 * 1024 * 1024) {
              curSwSink = await swStartDownload(safeFileName(ctrl.name), ctrl.size, ctrl.type);
            }
          } else if (ctrl.t === "file-end" && curMeta) {
            const fname = safeFileName(curMeta.name);
            if (curSwSink) { curSwSink.close(); curSwSink = null; }
            else {
              const blob = new Blob(curParts, { type: curMeta.type || "application/octet-stream" });
              saveBlob(fname, blob);
              $("p2pRecvFiles").appendChild(F.makeFileRow(fname, blob.size, () => saveBlob(fname, blob)));
            }
            curParts = []; curMeta = null;
          } else if (ctrl.t === "all-done") {
            completedAll = true;
            $("p2pRecvProgBar").style.width = "100%";
            msg.className = "msg ok"; msg.textContent = t("p2p_recv_done");
            p2pSendSignal(code, token, "done", {}).catch(() => {});
            cleanupP2p(false);
          }
        } else {
          const u8 = new Uint8Array(data);
          recvTotal += u8.byteLength;
          if (curSwSink) await curSwSink.write(u8);
          else curParts.push(u8);
          const pct = Math.min(100, Math.round(recvTotal / grandTotal * 100));
          $("p2pRecvProgBar").style.width = pct + "%";
          msg.textContent = t("p2p_receiving", { pct });
        }
      }

      dc.onmessage = mev => {
        const payload = mev.data;
        recvChain = recvChain.then(() => handleDcMsg(payload)).catch(() => {
          if (curSwSink) { try { curSwSink.abort("recv_error"); } catch (_) {} curSwSink = null; }
          msg.className = "msg err"; msg.textContent = t("p2p_conn_failed");
        });
      };
      const onDrop = () => {
        if (!completedAll) {
          if (curSwSink) { try { curSwSink.abort("channel_closed"); } catch (_) {} curSwSink = null; }
          msg.className = "msg err"; msg.textContent = t("p2p_conn_failed");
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
    if (!/^[A-Z0-9]{6}$/.test(code)) { msg.className = "msg err"; msg.textContent = t("err_bad_code"); return false; }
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
    try {
      const r = await fetch("/api/collect/" + activeDropCode + "/submit", { method: "POST", body: fd });
      const j = await r.json().catch(() => null);
      if (j && j.upload_ticket) window._uploadTicket = j.upload_ticket;
      if (!r.ok) {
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
        $("colSubmitFile").value = ""; $("colSubmitText").value = "";
        msg.className = "msg ok"; msg.textContent = t("col_submitted_ok");
        await lookupCollectBox(activeDropCode, true);
      }
    } catch (_) {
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
          const dr = await fetch("/api/collect/manage/" + code + "/file/" + s.id,
            { headers: { "X-Collect-Token": token } });
          if (dr.ok) saveBlob(safeFileName(s.filename || "file"), await dr.blob());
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
    const zr = await fetch("/api/collect/manage/" + activeMgr.code + "/zip",
      { headers: { "X-Collect-Token": activeMgr.token } });
    if (zr.ok) saveBlob("collect-" + activeMgr.code + ".zip", await zr.blob());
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
