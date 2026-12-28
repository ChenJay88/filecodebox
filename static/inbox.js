"use strict";
/* Inbox (收件箱): owner keypair ECDH P-256 generated in browser; public key
   on server, private key + manage token only in manage-link fragment.
   Each submission: random AES-256-GCM file key, v3 chunk format, key wrapped
   via ephemeral ECDH. Filename/submitter metadata encrypted with file key. */

/* crypto.subtle requires a secure context (HTTPS or localhost); on LAN
   HTTP it is undefined. Mirror of app.js requireSubtle() (kept local so
   this file never depends on load order), invoked at every inbox crypto
   entry point: create keypair, encrypt bundle, unwrap file key. The
   inline chunk encrypt/decrypt sites only run with keys produced by
   those guarded entries. */
function ibRequireSubtle() {
  if (!window.isSecureContext || !window.crypto || !crypto.subtle) {
    throw userError(t("err_insecure_context"));
  }
  return crypto.subtle;
}

function ibB64u(bytes) {
  let s = "";
  const u8 = new Uint8Array(bytes);
  for (let i = 0; i < u8.length; i += 8192) s += String.fromCharCode.apply(null, u8.subarray(i, i + 8192));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function ibEl(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}
function ibMsg(el, text, ok) { el.className = "msg " + (ok ? "ok" : "err"); el.textContent = text; }
function ibErrText(json, status) {
  const map = { inbox_closed: "ib_err_closed", inbox_expired: "ib_err_expired", inbox_full: "ib_err_full",
    not_found: "ib_err_not_found", forbidden: "ib_err_forbidden" };
  if (json && map[json.error]) return t(map[json.error]);
  if (json && ERR_KEYS[json.error]) return t(ERR_KEYS[json.error]);
  return t("ib_err_generic", { status: status || "?" });
}
function ibMoveTurnstile() {
  const box = $("turnstileBox"), panel = $("panelInbox");
  if (box && panel && box.parentElement !== panel) panel.insertBefore(box, panel.firstChild);
  if (box && !window._uploadTicket && !turnstileToken) box.style.display = "flex";
}

async function ibCreate() {
  const msg = $("ibCreateMsg");
  const name = $("ibName").value.trim();
  if (!name) { ibMsg(msg, t("ib_need_name")); return; }
  const btn = $("ibBtnCreate"); btn.disabled = true;
  try {
    ibRequireSubtle();
    const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey"]);
    const pubRaw = await crypto.subtle.exportKey("raw", kp.publicKey);
    const privJwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
    const r = await postJSON("/api/inbox/create", {
      name, note: $("ibNote").value.trim(),
      expires_in: Number($("ibExp").value), max_file_bytes: Number($("ibMax").value),
      pubkey: ibB64u(pubRaw), ...authFields()
    });
    if (r.status !== 200) { ibMsg(msg, ibErrText(r.json, r.status)); return; }
    const code = r.json.code;
    const frag = ibB64u(new TextEncoder().encode(JSON.stringify({ k: privJwk, t: r.json.token })));
    const base = location.origin + "/inbox/" + code;
    $("ibDropLink").value = base;
    $("ibManageLink").value = base + "/manage#" + frag;
    $("ibCreateForm").style.display = "none";
    $("ibCreated").style.display = "";
    ibMsg(msg, "", true);
  } catch (e) {
    if (e && e.userMsg) ibMsg(msg, e.message);
    else ibMsg(msg, t("ib_err_generic", { status: e.message || "?" }));
  } finally { btn.disabled = false; }
}

function ibHeaderBytes(file, from) {
  return new TextEncoder().encode(JSON.stringify(
    { name: file.name, type: file.type || "application/octet-stream", from }));
}
function ibCtSize(file, header) {
  const total = 4 + header.length + file.size;
  return 12 + total + 16 * v3Chunks(total);
}

async function ibEncryptBundle(file, from, ownerPubB64) {
  ibRequireSubtle();
  const ownerPub = await crypto.subtle.importKey("raw", b64urlDecode(ownerPubB64),
    { name: "ECDH", namedCurve: "P-256" }, false, []);
  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey"]);
  const kek = await crypto.subtle.deriveKey({ name: "ECDH", public: ownerPub }, eph.privateKey,
    { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const fileKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const rawKey = await crypto.subtle.exportKey("raw", fileKey);
  const wrapIv = crypto.getRandomValues(new Uint8Array(12));
  const wrapped = await crypto.subtle.encrypt({ name: "AES-GCM", iv: wrapIv }, kek, rawKey);
  const metaIv = crypto.getRandomValues(new Uint8Array(12));
  const meta = { name: file.name, type: file.type || "application/octet-stream", from, size: file.size };
  const metaCt = await crypto.subtle.encrypt({ name: "AES-GCM", iv: metaIv }, fileKey,
    new TextEncoder().encode(JSON.stringify(meta)));
  const ephPub = await crypto.subtle.exportKey("raw", eph.publicKey);
  return {
    fileKey,
    cryptoFields: {
      wrapped_key: ibB64u(wrapped), eph_pub: ibB64u(ephPub), wrap_iv: ibB64u(wrapIv),
      meta_ct: ibB64u(metaCt), meta_iv: ibB64u(metaIv)
    }
  };
}

async function ibUploadDirect(code, file, header, fileKey, init, onProgress) {
  const total = 4 + header.length + file.size;
  const n = v3Chunks(total);
  const baseIv = crypto.getRandomValues(new Uint8Array(12));
  const ctSize = ibCtSize(file, header);
  const loaded = new Array(n).fill(0);
  const etags = new Array(n).fill("");
  const speed = makeSpeedMeter();
  const report = () => {
    const sum = loaded.reduce((a, b) => a + b, 0);
    onProgress(Math.min(1, sum / ctSize), speed(sum));
  };
  let next = 0, aborted = false;
  async function worker() {
    while (!aborted) {
      const i = next++; if (i >= n) return;
      let body;
      try {
        const plain = await v3PlainChunk(file, header, i);
        const ct = new Uint8Array(await crypto.subtle.encrypt(
          { name: "AES-GCM", iv: v3Iv(baseIv, i) }, fileKey, plain));
        if (i === 0) { body = new Uint8Array(12 + ct.length); body.set(baseIv); body.set(ct, 12); }
        else body = ct;
      } catch (err) { aborted = true; throw err; }
      const blob = new Blob([body]);
      let ok = false, lastErr = null;
      for (let tt = 0; tt < 5 && !ok && !aborted; tt++) {
        try {
          const url = init.multipart ? init.urls[i] : init.url;
          etags[i] = await putDirect(url, blob,
            sent => { loaded[i] = Math.min(sent, body.length); report(); },
            init.multipart ? undefined : init.cache_control);
          loaded[i] = body.length; report(); ok = true;
        } catch (err) {
          lastErr = err; loaded[i] = 0; report();
          if (!aborted) await new Promise(r => setTimeout(r, jitterBackoff(tt)));
        }
      }
      if (!ok) { aborted = true; throw lastErr || new Error("part failed"); }
    }
  }
  try {
    await Promise.all(Array.from({ length: Math.min(V3_PARALLEL, n) }, worker));
  } catch (e) {
    postJSON("/api/inbox/" + code + "/submit/abort", { session_id: init.session_id }).catch(() => {});
    throw e;
  }
  const done = await postJSON("/api/inbox/" + code + "/submit/complete",
    { session_id: init.session_id, etags });
  if (done.status !== 200) { const e = new Error("complete failed"); e.res = done; throw e; }
  return done.json;
}

async function ibUploadSpool(code, file, header, fileKey, cryptoFields, onProgress) {
  const total = 4 + header.length + file.size;
  const n = v3Chunks(total);
  const baseIv = crypto.getRandomValues(new Uint8Array(12));
  const parts = [];
  for (let i = 0; i < n; i++) {
    const plain = await v3PlainChunk(file, header, i);
    const ct = new Uint8Array(await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: v3Iv(baseIv, i) }, fileKey, plain));
    if (i === 0) { const b = new Uint8Array(12 + ct.length); b.set(baseIv); b.set(ct, 12); parts.push(b); }
    else parts.push(ct);
    onProgress(0.5 * (i + 1) / n);
  }
  const fd = new FormData();
  fd.append("file", new Blob(parts), "cipher.bin");
  Object.entries(cryptoFields).forEach(([k, v]) => fd.append(k, v));
  const auth = authFields();
  fd.append("cf_turnstile_response", auth.cf_turnstile_response);
  fd.append("upload_ticket", auth.upload_ticket);
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/inbox/" + code + "/submit");
    xhr.timeout = 180000;
    // H3: headers mirror the form fields for pre-parse validation.
    const ah = authHeaders(auth);
    Object.keys(ah).forEach(k => xhr.setRequestHeader(k, ah[k]));
    const speed = makeSpeedMeter();
    let stallTimer = null;
    const armStall = () => {
      if (stallTimer) clearTimeout(stallTimer);
      stallTimer = setTimeout(() => { try { xhr.abort(); } catch (_) {} reject(new Error("upload stalled")); }, STALL_MS);
    };
    const clearStall = () => { if (stallTimer) { clearTimeout(stallTimer); stallTimer = null; } };
    armStall();
    xhr.upload.onprogress = e => {
      armStall();
      if (e.lengthComputable) onProgress(0.5 + 0.5 * e.loaded / e.total, speed(e.loaded));
    };
    xhr.onload = () => {
      clearStall();
      let j = null; try { j = JSON.parse(xhr.responseText); } catch (_) {}
      if (j && j.upload_ticket) window._uploadTicket = j.upload_ticket;
      if (xhr.status === 200) resolve(j);
      else { const e = new Error("spool HTTP " + xhr.status); e.res = { status: xhr.status, json: j }; reject(e); }
    };
    xhr.onerror = () => { clearStall(); reject(new Error("network")); };
    xhr.ontimeout = () => { clearStall(); reject(new Error("timeout")); };
    xhr.send(fd);
  });
}

let ibSubmitFile = null;
async function ibSubmit(code, info) {
  const msg = $("ibSubmitMsg");
  const from = $("ibFrom").value.trim();
  if (!from) { ibMsg(msg, t("ib_need_from")); return; }
  if (!ibSubmitFile) { ibMsg(msg, t("need_file")); return; }
  if (ibSubmitFile.size > info.max_file_bytes) {
    ibMsg(msg, t("ib_file_too_big", { size: fmtSize(info.max_file_bytes) })); return;
  }
  const btn = $("ibBtnSubmit"); btn.disabled = true;
  const prog = $("ibProgWrap"), bar = $("ibProgBar");
  prog.style.display = "block"; bar.style.width = "0%";
  const onProgress = (f, bps) => {
    const pct = Math.round(Math.min(1, f) * 100);
    bar.style.width = pct + "%";
    if (bps > 0) { msg.className = "msg"; msg.textContent = t("uploading", { pct }) + " · " + fmtSpeed(bps); }
  };
  try {
    const header = ibHeaderBytes(ibSubmitFile, from);
    const { fileKey, cryptoFields } = await ibEncryptBundle(ibSubmitFile, from, info.pubkey);
    const size = ibCtSize(ibSubmitFile, header);
    const init = await postJSON("/api/inbox/" + code + "/submit/init",
      { size, ...cryptoFields, ...authFields() });
    if (init.status !== 200) { ibMsg(msg, ibErrText(init.json, init.status)); return; }
    if (init.json && init.json.direct) {
      await ibUploadDirect(code, ibSubmitFile, header, fileKey, init.json, onProgress);
    } else {
      await ibUploadSpool(code, ibSubmitFile, header, fileKey, cryptoFields, onProgress);
    }
    onProgress(1);
    ibMsg(msg, t("ib_submit_ok"), true);
    ibSubmitFile = null; $("ibFileInput").value = "";
    $("ibDropHint").style.display = ""; $("ibFilePicked").style.display = "none";
  } catch (e) {
    if (e && e.userMsg) ibMsg(msg, e.message);
    else if (e.res) ibMsg(msg, ibErrText(e.res.json, e.res.status));
    else ibMsg(msg, t("ib_submit_fail", { msg: e.message || "?" }));
  } finally { btn.disabled = false; setTimeout(() => { prog.style.display = "none"; }, 600); }
}

async function ibUnwrapFileKey(privJwk, f) {
  ibRequireSubtle();
  const priv = await crypto.subtle.importKey("jwk", privJwk,
    { name: "ECDH", namedCurve: "P-256" }, false, ["deriveKey"]);
  const ephPub = await crypto.subtle.importKey("raw", b64urlDecode(f.eph_pub),
    { name: "ECDH", namedCurve: "P-256" }, false, []);
  const kek = await crypto.subtle.deriveKey({ name: "ECDH", public: ephPub }, priv,
    { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const rawKey = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64urlDecode(f.wrap_iv) }, kek, b64urlDecode(f.wrapped_key));
  return crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

/* L26: open a streaming sink for large decrypted downloads (SW sink,
   else showSaveFilePicker). Returns null for small files / when no sink
   exists, meaning the caller buffers parts and saveBlob()s them. */
async function ibOpenSink(name, size, type) {
  if (!(size >= 50 * 1024 * 1024)) return null;
  const swSink = await swStartDownload(safeFileName(name), size, type);
  if (swSink) return swSink;
  if (window.showSaveFilePicker) {
    try {
      const handle = await showSaveFilePicker(savePickerOpts(name, type));
      const writable = await handle.createWritable();
      return {
        write: u8 => writable.write(u8),
        close: () => writable.close(),
        abort: () => writable.abort().catch(() => {})
      };
    } catch (e) {
      if (e && e.name === "AbortError") throw e;
    }
  }
  return null;
}

async function ibManageDownload(code, token, privJwk, f, meta, btn, opts) {
  opts = opts || {};
  btn.disabled = true;
  const orig = btn.textContent;
  try {
    const fileKey = await ibUnwrapFileKey(privJwk, f);
    const r = await fetch("/api/inbox/" + code + "/files/" + f.id + "/url",
      { headers: { "X-Inbox-Token": token } });
    const j = await r.json().catch(() => null);
    if (r.status !== 200) throw new Error(ibErrText(j, r.status));
    const onProgress = (frac, bps) => {
      if (opts.onProgress) { opts.onProgress(frac, bps); return; }
      const pct = Math.round(frac * 100);
      btn.textContent = pct + "%";
      if (bps > 0) { const mEl = $("ibManageMsg"); mEl.className = "msg"; mEl.textContent = t("fetching", { pct }) + " · " + fmtSpeed(bps); }
    };
    if (j.direct) {
      const peek = await v3PeekFile(j.url, j.fallback_url || null, f.size, fileKey);
      // Authenticated meta.size must match the decrypted size: inbox
      // chunks carry no AAD/final marker, so this is the truncation check.
      if (peek.plainSize !== meta.size) throw new Error("size mismatch");
      if (opts.toBlob) {
        const out = await v3StreamDownload(peek, fileKey, null, onProgress);
        btn.disabled = false; return out.blob;
      } else if (peek.plainSize >= 50 * 1024 * 1024) {
        const swSink = await swStartDownload(safeFileName(meta.name), peek.plainSize, meta.type);
        if (swSink) {
          await v3StreamToSW(peek, fileKey, swSink, onProgress);
        } else if (window.showSaveFilePicker) {
          let handle = null;
          try { handle = await showSaveFilePicker(savePickerOpts(meta.name, meta.type)); }
          catch (e) { if (e && e.name === "AbortError") throw e; }
          const out = await v3StreamDownload(peek, fileKey, handle, onProgress);
          if (out.blob) saveBlob(meta.name, out.blob);
        } else {
          const out = await v3StreamDownload(peek, fileKey, null, onProgress);
          if (out.blob) saveBlob(meta.name, out.blob);
        }
      } else {
        const out = await v3StreamDownload(peek, fileKey, null, onProgress);
        if (out.blob) saveBlob(meta.name, out.blob);
      }
    } else {
      // Server-streamed ciphertext: decrypt chunk-by-chunk as bytes
      // arrive and write plaintext to the sink; never arrayBuffer() the
      // whole file (except as a last resort when ReadableStream is
      // unavailable). Received bytes are capped at the declared ct size.
      const resp = await fetch("/api/inbox/" + code + "/files/" + f.id,
        { headers: { "X-Inbox-Token": token } });
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      let sink = null;
      try { if (!opts.toBlob) sink = await ibOpenSink(meta.name, meta.size, meta.type); }
      catch (e) { if (resp.body && resp.body.cancel) { try { await resp.body.cancel(); } catch (_) {} } throw e; }
      const parts = sink ? null : [];
      const n = Math.max(1, Math.ceil(f.size / (V3_CHUNK + 16)));
      const ctLen = i => {
        const start = i === 0 ? 12 : 12 + (V3_CHUNK - 12 + 16) + (i - 1) * (V3_CHUNK + 16);
        return Math.min(f.size, start + (i === 0 ? V3_CHUNK - 12 + 16 : V3_CHUNK + 16)) - start;
      };
      try {
        let baseIv = null, received = 0, plainTotal = 0;
        const emitPlain = async (i, ct) => {
          const plain = new Uint8Array(await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: v3Iv(baseIv, i) }, fileKey, ct));
          const out = i === 0
            ? plain.slice(4 + new DataView(plain.buffer, plain.byteOffset).getUint32(0, false))
            : plain;
          plainTotal += out.byteLength;
          if (sink) await sink.write(out); else parts.push(out);
          onProgress(Math.min(1, received / Math.max(1, f.size)));
        };
        if (resp.body && resp.body.getReader) {
          const reader = resp.body.getReader();
          const queue = []; let qBytes = 0, qOff = 0, eof = false;
          const fill = async need => {
            while (qBytes < need && !eof) {
              const { done, value } = await reader.read();
              if (done) { eof = true; break; }
              received += value.byteLength;
              if (received > f.size) { try { await reader.cancel(); } catch (_) {} throw new Error("size mismatch"); }
              queue.push(value); qBytes += value.byteLength;
            }
            return qBytes >= need;
          };
          const take = need => {
            const out = new Uint8Array(need); let off = 0;
            while (off < need) {
              const head = queue[0];
              const use = Math.min(head.byteLength - qOff, need - off);
              out.set(head.subarray(qOff, qOff + use), off);
              off += use; qOff += use; qBytes -= use;
              if (qOff === head.byteLength) { queue.shift(); qOff = 0; }
            }
            return out;
          };
          if (!(await fill(12))) throw new Error("truncated download");
          baseIv = take(12);
          for (let i = 0; i < n; i++) {
            if (!(await fill(ctLen(i)))) throw new Error("truncated download");
            await emitPlain(i, take(ctLen(i)));
          }
          await fill(1); // drain to EOF; any trailing byte trips the cap in fill()
          if (received !== f.size || qBytes > 0) throw new Error("size mismatch");
        } else {
          const raw = new Uint8Array(await resp.arrayBuffer());
          if (raw.length !== f.size) throw new Error("size mismatch");
          received = raw.length;
          baseIv = raw.slice(0, 12);
          let off = 12;
          for (let i = 0; i < n; i++) {
            await emitPlain(i, raw.subarray(off, off + ctLen(i)));
            off += ctLen(i);
          }
        }
        if (plainTotal !== meta.size) throw new Error("size mismatch");
        if (sink) await sink.close();
        else if (opts.toBlob) { btn.disabled = false; return new Blob(parts, { type: meta.type || "application/octet-stream" }); }
        else saveBlob(meta.name, new Blob(parts, { type: meta.type || "application/octet-stream" }));
      } catch (e) {
        if (sink) { try { sink.abort("download_error"); } catch (_) {} }
        throw e;
      }
    }
    if (!opts.toBlob) {
      btn.textContent = t("saved_btn");
      setTimeout(() => { btn.textContent = orig; btn.disabled = false; }, 2000);
    } else btn.disabled = false;
  } catch (e) {
    btn.textContent = orig; btn.disabled = false;
    if (opts.toBlob) throw e;
    if (e && e.userMsg) ibMsg($("ibManageMsg"), e.message);
    else if (!e || e.name !== "AbortError") {
      ibMsg($("ibManageMsg"), t("ib_download_fail", { msg: e.message || "?" }));
    }
  }
}

/* ---- Download-all: decrypt each file in-browser, bundle store-only ZIP ----
   Inbox files are E2EE, so the server cannot zip plaintext; bundling must
   happen here after decryption. Store-only (no compression) keeps it fast
   and dependency-free; names are deduped and UTF-8 flagged. */
const IB_CRC_TABLE = (() => {
  const tb = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; tb[n] = c >>> 0; }
  return tb;
})();
function ibCrc32(u8) {
  let c = 0xFFFFFFFF;
  for (let i = 0; i < u8.length; i++) c = IB_CRC_TABLE[(c ^ u8[i]) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}
async function ibBuildZip(entries) {
  // entries: [{name, blob}] -> Blob (store-only, ZIP64 when needed)
  const enc = new TextEncoder();
  const parts = [], central = [];
  const used = new Set();
  let offset = 0;
  const now = new Date();
  const dosTime = ((now.getHours() << 11) | (now.getMinutes() << 5) | (now.getSeconds() >> 1)) & 0xFFFF;
  const dosDate = (((Math.max(1980, now.getFullYear()) - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate()) & 0xFFFF;
  for (const e of entries) {
    let name = safeFileName(e.name || "file");
    if (used.has(name)) {
      const dot = name.lastIndexOf(".");
      const stem = dot > 0 ? name.slice(0, dot) : name, ext = dot > 0 ? name.slice(dot) : "";
      let i = 1; while (used.has(stem + " (" + i + ")" + ext)) i++;
      name = stem + " (" + i + ")" + ext;
    }
    used.add(name);
    const nameBytes = enc.encode(name);
    const data = new Uint8Array(await e.blob.arrayBuffer());
    const crc = ibCrc32(data);
    const big = data.length >= 0xFFFFFFFF || offset >= 0xFFFFFFFF;
    const extra = big ? 20 : 0;
    const lh = new DataView(new ArrayBuffer(30 + extra));
    lh.setUint32(0, 0x04034b50, true);
    lh.setUint16(4, big ? 45 : 20, true);
    lh.setUint16(6, 0x0800, true); // UTF-8 filename
    lh.setUint16(8, 0, true);      // store
    lh.setUint16(10, dosTime, true); lh.setUint16(12, dosDate, true);
    lh.setUint32(14, crc, true);
    lh.setUint32(18, big ? 0xFFFFFFFF : data.length, true);
    lh.setUint32(22, big ? 0xFFFFFFFF : data.length, true);
    lh.setUint16(26, nameBytes.length, true);
    lh.setUint16(28, extra, true);
    if (big) {
      lh.setUint16(30, 0x0001, true); lh.setUint16(32, 16, true);
      lh.setBigUint64(34, BigInt(data.length), true);
      lh.setBigUint64(42, BigInt(data.length), true);
    }
    parts.push(new Uint8Array(lh.buffer), nameBytes, data);
    const ch = new DataView(new ArrayBuffer(46 + extra + (offset >= 0xFFFFFFFF ? 8 : 0)));
    ch.setUint32(0, 0x02014b50, true);
    ch.setUint16(4, big ? 45 : 20, true); ch.setUint16(6, big ? 45 : 20, true);
    ch.setUint16(8, 0x0800, true); ch.setUint16(10, 0, true);
    ch.setUint16(12, dosTime, true); ch.setUint16(14, dosDate, true);
    ch.setUint32(16, crc, true);
    ch.setUint32(20, big ? 0xFFFFFFFF : data.length, true);
    ch.setUint32(24, big ? 0xFFFFFFFF : data.length, true);
    ch.setUint16(28, nameBytes.length, true);
    ch.setUint16(30, ch.byteLength - 46, true);
    ch.setUint32(42, offset >= 0xFFFFFFFF ? 0xFFFFFFFF : offset, true);
    if (ch.byteLength > 46) {
      ch.setUint16(46, 0x0001, true);
      ch.setUint16(48, ch.byteLength - 50, true);
      let p = 50;
      if (data.length >= 0xFFFFFFFF) { ch.setBigUint64(p, BigInt(data.length), true); p += 8; ch.setBigUint64(p, BigInt(data.length), true); p += 8; }
      if (offset >= 0xFFFFFFFF) ch.setBigUint64(p, BigInt(offset), true);
    }
    central.push(new Uint8Array(ch.buffer), nameBytes);
    offset += 30 + extra + nameBytes.length + data.length;
  }
  const cdSize = central.reduce((a, b) => a + b.length, 0);
  const zip64 = offset >= 0xFFFFFFFF || cdSize >= 0xFFFFFFFF || entries.length >= 0xFFFF;
  if (zip64) {
    const z = new DataView(new ArrayBuffer(56));
    z.setUint32(0, 0x06064b50, true); z.setBigUint64(4, 44n, true);
    z.setUint16(12, 45, true); z.setUint16(14, 45, true);
    z.setBigUint64(24, BigInt(entries.length), true);
    z.setBigUint64(32, BigInt(entries.length), true);
    z.setBigUint64(40, BigInt(cdSize), true);
    z.setBigUint64(48, BigInt(offset), true);
    const loc = new DataView(new ArrayBuffer(20));
    loc.setUint32(0, 0x07064b50, true);
    loc.setBigUint64(8, BigInt(offset + cdSize), true);
    loc.setUint32(16, 1, true);
    parts.push(...central, new Uint8Array(z.buffer), new Uint8Array(loc.buffer));
  } else parts.push(...central);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true);
  end.setUint16(8, zip64 ? 0xFFFF : entries.length, true);
  end.setUint16(10, zip64 ? 0xFFFF : entries.length, true);
  end.setUint32(12, zip64 ? 0xFFFFFFFF : cdSize, true);
  end.setUint32(16, zip64 ? 0xFFFFFFFF : offset, true);
  parts.push(new Uint8Array(end.buffer));
  return new Blob(parts, { type: "application/zip" });
}

async function ibDownloadAll(code, cred, entries, btn) {
  const msg = $("ibManageMsg");
  const prog = $("ibAllProgWrap"), bar = $("ibAllProgBar");
  const total = entries.reduce((a, e) => a + (e.meta.size || 0), 0);
  btn.disabled = true;
  prog.style.display = "block"; bar.style.width = "0%";
  const got = [], failed = [];
  let doneBytes = 0;
  try {
    for (let i = 0; i < entries.length; i++) {
      const { f, meta } = entries[i];
      try {
        const blob = await ibManageDownload(code, cred.t, cred.k, f, meta, btn, {
          toBlob: true,
          onProgress: frac => {
            const cur = doneBytes + frac * (meta.size || 0);
            const pct = total ? Math.min(99, Math.round(cur / total * 100)) : 0;
            bar.style.width = pct + "%";
            msg.className = "msg";
            msg.textContent = t("ib_download_all_progress", { i: i + 1, n: entries.length, pct });
          }
        });
        got.push({ name: meta.name, blob });
      } catch (e) {
        if (e && e.name === "AbortError") throw e;
        failed.push(meta.name);
      }
      doneBytes += meta.size || 0;
    }
    if (!got.length) { ibMsg(msg, t("ib_download_all_fail")); return; }
    const zip = await ibBuildZip(got);
    bar.style.width = "100%";
    saveBlob("inbox-" + code + ".zip", zip);
    if (failed.length) ibMsg(msg, t("ib_download_all_partial", { ok: got.length, fail: failed.join(", ") }));
    else ibMsg(msg, t("ib_download_all_done", { n: got.length }), true);
  } catch (e) {
    if (!e || e.name !== "AbortError") ibMsg(msg, t("ib_download_fail", { msg: (e && e.message) || "?" }));
  } finally {
    btn.disabled = false;
    setTimeout(() => { prog.style.display = "none"; bar.style.width = "0"; }, 600);
  }
}

async function ibRenderManage(code, frag) {
  const wrap = $("ibManageView");
  wrap.style.display = "";
  let cred = null;
  try { cred = JSON.parse(new TextDecoder().decode(b64urlDecode(frag))); } catch (_) {}
  if (!cred || !cred.k || !cred.t) { ibMsg($("ibManageMsg"), t("ib_bad_manage_link")); return; }
  const r = await fetch("/api/inbox/" + code + "/manage", { headers: { "X-Inbox-Token": cred.t } });
  const j = await r.json().catch(() => null);
  if (r.status !== 200) { ibMsg($("ibManageMsg"), ibErrText(j, r.status)); return; }
  $("ibManageTitle").textContent = j.name;
  $("ibManageMeta").textContent = t("ib_manage_meta", {
    n: j.files.length, time: fmtTime(j.expires),
    state: j.expired ? t("ib_state_expired") : (j.closed ? t("ib_state_closed") : t("ib_state_open"))
  });
  const list = $("ibFileList"); list.innerHTML = "";
  if (!j.files.length) list.appendChild(ibEl("p", "note", t("ib_no_files")));
  const allBtn = $("ibBtnDownloadAll");
  const readyEntries = [];
  allBtn.style.display = j.files.length > 1 ? "" : "none";
  allBtn.disabled = true;
  allBtn.onclick = () => ibDownloadAll(code, cred, readyEntries.slice(), allBtn);
  for (const f of j.files) {
    const row = ibEl("div", "file-row");
    const info = ibEl("div", "file-info");
    const nameEl = ibEl("div", "file-name", "…");
    const metaEl = ibEl("div", "file-size", fmtTime(f.created));
    info.appendChild(nameEl); info.appendChild(metaEl);
    const btn = ibEl("button", "btn download-btn", t("download_btn"));
    btn.disabled = true;
    row.appendChild(info); row.appendChild(btn);
    list.appendChild(row);
    (async () => {
      try {
        const fileKey = await ibUnwrapFileKey(cred.k, f);
        const metaPlain = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: b64urlDecode(f.meta_iv) }, fileKey, b64urlDecode(f.meta_ct));
        const meta = JSON.parse(new TextDecoder().decode(metaPlain));
        nameEl.textContent = meta.name;
        metaEl.textContent = meta.from + " · " + fmtSize(meta.size) + " · " + fmtTime(f.created);
        btn.disabled = false;
        btn.onclick = () => ibManageDownload(code, cred.t, cred.k, f, meta, btn);
        readyEntries.push({ f, meta });
        if (readyEntries.length) allBtn.disabled = false;
      } catch (e) {
        nameEl.textContent = t("ib_meta_fail");
        if (e && e.userMsg) ibMsg($("ibManageMsg"), e.message);
      }
    })();
  }
  const closeBtn = $("ibBtnClose");
  closeBtn.style.display = (j.closed || j.expired) ? "none" : "";
  closeBtn.onclick = async () => {
    if (!confirm(t("ib_close_confirm"))) return;
    const rr = await fetch("/api/inbox/" + code + "/close",
      { method: "POST", headers: { "X-Inbox-Token": cred.t } });
    if (rr.ok) ibRenderManage(code, frag);
    else ibMsg($("ibManageMsg"), ibErrText(await rr.json().catch(() => null), rr.status));
  };
}

async function ibRenderSubmit(code) {
  const wrap = $("ibSubmitView");
  wrap.style.display = "";
  const r = await fetch("/api/inbox/" + code);
  const j = await r.json().catch(() => null);
  if (r.status !== 200) { ibMsg($("ibSubmitMsg"), ibErrText(j, r.status)); $("ibSubmitForm").style.display = "none"; return; }
  $("ibSubmitTitle").textContent = j.name;
  $("ibSubmitNote").textContent = j.note || "";
  $("ibSubmitMeta").textContent = t("ib_submit_meta",
    { size: fmtSize(j.max_file_bytes), time: fmtTime(j.expires) });
  if (j.expired || j.closed) {
    $("ibSubmitForm").style.display = "none";
    ibMsg($("ibSubmitMsg"), t(j.expired ? "ib_err_expired" : "ib_err_closed"));
    return;
  }
  ibMoveTurnstile();
  $("ibBtnSubmit").onclick = () => ibSubmit(code, j);
}

function ibInit() {
  const m = location.pathname.match(/^\/inbox\/([A-Za-z0-9]{6,10})(\/manage)?\/?$/);
  if (m) {
    switchMainTab("inbox");
    $("ibCreateView").style.display = "none";
    if (m[2]) {
      const frag = location.hash.slice(1);
      history.replaceState(null, "", location.pathname + location.search);
      ibRenderManage(m[1].toUpperCase(), frag);
    }
    else ibRenderSubmit(m[1].toUpperCase());
  }
  $("ibBtnCreate").onclick = ibCreate;
  $("ibBtnAgain").onclick = () => {
    $("ibCreated").style.display = "none";
    $("ibCreateForm").style.display = "";
    ibMoveTurnstile();
  };
  const drop = $("ibDrop"), input = $("ibFileInput");
  drop.onclick = e => { if (e.target.id !== "ibFileRemove") input.click(); };
  const pick = fs => {
    if (!fs.length) return;
    ibSubmitFile = fs[0];
    $("ibFileName").textContent = ibSubmitFile.name;
    $("ibFileMeta").textContent = fmtSize(ibSubmitFile.size);
    $("ibDropHint").style.display = "none";
    $("ibFilePicked").style.display = "";
  };
  input.onchange = () => pick([...input.files]);
  ["dragover", "dragenter"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", e => pick([...e.dataTransfer.files]));
  $("ibFileRemove").onclick = e => {
    e.stopPropagation(); ibSubmitFile = null; input.value = "";
    $("ibDropHint").style.display = ""; $("ibFilePicked").style.display = "none";
  };
}
document.addEventListener("DOMContentLoaded", ibInit);
