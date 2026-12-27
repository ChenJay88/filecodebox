"use strict";
const $ = id => document.getElementById(id);
const I18N_VER = "14";
const SUPPORTED_LANGS = ["zh-CN", "zh-TW", "en", "ja", "ko"];
const MAX_FILE = 10 * 1024 * 1024 * 1024; // fallback until /api/config answers; matches backend default
let maxFileBytes = MAX_FILE, maxTextChars = 200000, maxSingleBytes = 10 * 1024 * 1024 * 1024, maxFiles = 30;

/* ---------- i18n (loaded from standalone /static/i18n/*.json packs) ---------- */
const I18N = {};
function detectLang() {
  const saved = localStorage.getItem("wjkdg-lang");
  if (saved && SUPPORTED_LANGS.includes(saved)) return saved;
  const n = (navigator.language || "zh-CN").toLowerCase();
  if (n.startsWith("zh-tw") || n.startsWith("zh-hk") || n.startsWith("zh-mo")) return "zh-TW";
  if (n.startsWith("zh")) return "zh-CN";
  if (n.startsWith("ja")) return "ja";
  if (n.startsWith("ko")) return "ko";
  return "en";
}
let lang = detectLang();
async function loadDict(code) {
  if (I18N[code]) return I18N[code];
  try {
    const r = await fetch("/static/i18n/" + code + ".json?v=" + I18N_VER);
    if (r.ok) {
      I18N[code] = await r.json();
      return I18N[code];
    }
  } catch (e) {}
  return null;
}
function t(key, vars) {
  let s = (I18N[lang] && I18N[lang][key]) || (I18N["en"] && I18N["en"][key]) || (I18N["zh-CN"] && I18N["zh-CN"][key]) || key;
  if (vars) for (const k in vars) s = s.split("{" + k + "}").join(String(vars[k]));
  return s;
}
let lastResult = null, lastSendStatusKey = null, lastPickStatus = null;
function fmtLimit(bytes) {
  const mb = Math.round(bytes / 1048576);
  if (mb >= 1024) {
    const gb = mb / 1024;
    return (Number.isInteger(gb) ? gb : Number(gb.toFixed(2))) + " GB";
  }
  return mb + " MB";
}
function renderSizeHint() {
  $("sizeHint").textContent = t("size_hint", { count: maxFiles, single: fmtLimit(maxSingleBytes), size: fmtLimit(maxFileBytes) });
}
function renderOutNote() {
  if (!lastResult) return;
  $("outNote").textContent = t("out_note", {
    time: fmtTime(lastResult.expires_at),
    tail: lastResult.burn ? t("out_note_burn") : t("out_note_multi")
  });
  const okEl = $("okLineText");
  const noteEl = $("resultNote");
  const codeWrap = $("outCodeWrap");
  if (okEl) okEl.textContent = t(lastResult.strong ? "ok_line_strong" : "ok_line");
  if (noteEl) noteEl.textContent = t(lastResult.strong ? "result_note_strong" : "result_note");
  if (codeWrap) codeWrap.style.display = lastResult.strong ? "none" : "";
}
function renderFileMeta() {
  if (!pickedFiles.length) return;
  const total = pickedFiles.reduce((a, f) => a + f.size, 0);
  $("fileMeta").textContent = (pickedFiles.length > 1 ? t("files_count", { n: pickedFiles.length }) : "") + fmtSize(total);
}
function applyLang() {
  document.documentElement.lang = lang;
  document.title = t("title");
  document.querySelectorAll("[data-i18n]").forEach(el => { el.textContent = t(el.getAttribute("data-i18n")); });
  document.querySelectorAll("[data-i18n-html]").forEach(el => { el.innerHTML = t(el.getAttribute("data-i18n-html")); });
  document.querySelectorAll("[data-i18n-ph]").forEach(el => { el.placeholder = t(el.getAttribute("data-i18n-ph")); });
  document.querySelectorAll("[data-i18n-title]").forEach(el => { el.title = t(el.getAttribute("data-i18n-title")); });
  $("langSel").value = lang;
  renderSizeHint();
  renderFileMeta();
  renderOutNote();
  if (pickMeta) renderPickInfo();
  if (lastSendStatusKey && $("sendResult").style.display !== "none") {
    $("sendMsg").className = "msg ok";
    $("sendMsg").textContent = t(lastSendStatusKey);
  }
  if (lastPickStatus) {
    $("pickMsg").className = "msg " + (lastPickStatus.err ? "err" : "ok");
    $("pickMsg").textContent = t(lastPickStatus.key, lastPickStatus.vars);
  }
  const wxBar = $("wechatBanner");
  if (wxBar) wxBar.textContent = t("wechat_banner");
}
$("langSel").addEventListener("change", async () => {
  lang = $("langSel").value;
  localStorage.setItem("wjkdg-lang", lang);
  await loadDict(lang);
  applyLang();
});

/* ---------- crypto helpers ---------- */
const CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
function genCode() {
  let out = "";
  while (out.length < 6) {
    const a = new Uint8Array(12);
    crypto.getRandomValues(a);
    for (const b of a) { if (b < 248 && out.length < 6) out += CODE_ALPHABET[b % CODE_ALPHABET.length]; }
  }
  return out;
}
function genSecret() {
  const A = "ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";
  let o = "";
  while (o.length < 12) {
    for (const b of crypto.getRandomValues(new Uint8Array(24))) {
      if (b < 220 && o.length < 12) o += A[b % 55];
    }
  }
  return o;
}
async function deriveKeyFromCode(code) {
  const enc = new TextEncoder();
  const base = await crypto.subtle.importKey("raw", enc.encode(code), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: enc.encode("wjkdg.com:" + code), iterations: 600000, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function deriveKeyArgon2(code) {
  const res = await argon2.hash({
    pass: code, salt: "wjkdg.com:" + code,
    time: 3, mem: 65536, hashLen: 32, parallelism: 1,
    type: argon2.ArgonType.Argon2id
  });
  return crypto.subtle.importKey("raw", res.hash, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}
async function encryptWithKey(key, plain) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain));
  const blob = new Uint8Array(iv.length + ct.length);
  blob.set(iv); blob.set(ct, iv.length);
  return blob;
}
async function decryptWithKey(key, blob) {
  const iv = blob.slice(0, 12);
  const ct = blob.slice(12);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct));
}
function b64urlDecode(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function decryptBytes(blob, keyB64) {
  const raw = b64urlDecode(keyB64);
  const key = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["decrypt"]);
  return decryptWithKey(key, blob);
}
function packFile(headerObj, fileBytes) {
  const header = new TextEncoder().encode(JSON.stringify(headerObj));
  const out = new Uint8Array(4 + header.length + fileBytes.length);
  new DataView(out.buffer).setUint32(0, header.length, false);
  out.set(header, 4);
  out.set(fileBytes, 4 + header.length);
  return out;
}
function unpackFile(plain) {
  const n = new DataView(plain.buffer, plain.byteOffset).getUint32(0, false);
  const header = JSON.parse(new TextDecoder().decode(plain.slice(4, 4 + n)));
  return { header, bytes: plain.slice(4 + n) };
}
function userError(msg) {
  const e = new Error(msg);
  e.userMsg = true;
  return e;
}

function fmtSize(n) {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(2) + " MB";
  return (n / 1024 / 1024 / 1024).toFixed(2) + " GB";
}
function fmtTime(ts) {
  const d = new Date(ts * 1000);
  return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0") +
    " " + String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0");
}
const ERR_KEYS = {
  too_large: "err_too_large",
  uploads_disabled: "err_uploads_disabled",
  storage_full: "err_storage_full",
  disk_full: "err_disk_full",
  rate_limited: "err_rate_limited", ip_bytes_limited: "err_ip_bytes", captcha_required: "err_captcha", captcha_failed: "err_captcha",
  storage_error: "err_storage_error",
  bad_code: "err_bad_code"
};

/* tabs */
function showTab(which) {
  const tab = which === true ? "pick" : which === false ? "send" : which;
  $("tabSend").classList.toggle("active", tab === "send");
  $("tabPick").classList.toggle("active", tab === "pick");
  $("tabInbox").classList.toggle("active", tab === "inbox");
  $("panelSend").style.display = tab === "send" ? "" : "none";
  $("panelPick").style.display = tab === "pick" ? "" : "none";
  $("panelInbox").style.display = tab === "inbox" ? "" : "none";
  if (tab === "inbox" && typeof ibMoveTurnstile === "function") ibMoveTurnstile();
}
$("tabSend").onclick = () => showTab("send");
$("tabPick").onclick = () => showTab("pick");
$("tabInbox").onclick = () => showTab("inbox");
$("btnReplySend").onclick = () => { history.replaceState(null, "", location.pathname); showTab(false); window.scrollTo({ top: 0, behavior: "smooth" }); };

/* send mode */
let mode = "file";
$("segFile").onclick = () => { mode = "file"; $("segFile").classList.add("active"); $("segText").classList.remove("active"); $("fileBox").style.display = ""; $("textBox").style.display = "none"; };
$("segText").onclick = () => { mode = "text"; $("segText").classList.add("active"); $("segFile").classList.remove("active"); $("textBox").style.display = ""; $("fileBox").style.display = "none"; };

/* file picking */
let pickedFiles = [];
const drop = $("drop"), fileInput = $("fileInput");
drop.onclick = e => { if (e.target.id !== "fileRemove") fileInput.click(); };
fileInput.onchange = () => { if (fileInput.files.length) setFiles([...fileInput.files]); };
["dragover", "dragenter"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove("over"); }));
drop.addEventListener("drop", e => { if (e.dataTransfer.files.length) setFiles([...e.dataTransfer.files]); });
$("fileRemove").onclick = e => { e.stopPropagation(); clearFile(); };
function setFiles(fs) {
  pickedFiles = fs;
  $("fileName").textContent = fs.length === 1 ? fs[0].name : fs.map(f => f.name).join("、");
  renderFileMeta();
  $("filePicked").style.display = "";
  $("dropHint").style.display = "none";
}
function clearFile() {
  pickedFiles = []; fileInput.value = "";
  $("filePicked").style.display = "none";
  $("dropHint").style.display = "";
}

/* bundle multiple files into one stored (uncompressed) ZIP in-browser */
const CRC_TABLE = (() => { const tb = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; tb[n] = c >>> 0; } return tb; })();
function crc32(bytes) { let c = 0xFFFFFFFF; for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; }
async function zipFiles(fs) {
  const enc = new TextEncoder(), parts = [], central = [];
  let offset = 0; const seen = {};
  for (const f of fs) {
    let name = f.name || "file";
    if (seen[name]) { const i = name.lastIndexOf("."); name = i > 0 ? name.slice(0, i) + " (" + seen[name] + ")" + name.slice(i) : name + " (" + seen[name] + ")"; }
    seen[f.name] = (seen[f.name] || 0) + 1;
    const nameB = enc.encode(name), data = new Uint8Array(await f.arrayBuffer()), crc = crc32(data);
    const lh = new DataView(new ArrayBuffer(30));
    lh.setUint32(0, 0x04034b50, true); lh.setUint16(4, 20, true); lh.setUint16(6, 0x0800, true);
    lh.setUint32(14, crc, true); lh.setUint32(18, data.length, true); lh.setUint32(22, data.length, true);
    lh.setUint16(26, nameB.length, true);
    parts.push(new Uint8Array(lh.buffer), nameB, data);
    const ch = new DataView(new ArrayBuffer(46));
    ch.setUint32(0, 0x02014b50, true); ch.setUint16(4, 20, true); ch.setUint16(6, 20, true); ch.setUint16(8, 0x0800, true);
    ch.setUint32(16, crc, true); ch.setUint32(20, data.length, true); ch.setUint32(24, data.length, true);
    ch.setUint16(28, nameB.length, true); ch.setUint32(42, offset, true);
    central.push(new Uint8Array(ch.buffer), nameB);
    offset += 30 + nameB.length + data.length;
  }
  const cdSize = central.reduce((a, b) => a + b.length, 0);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true); end.setUint16(8, fs.length, true); end.setUint16(10, fs.length, true);
  end.setUint32(12, cdSize, true); end.setUint32(16, offset, true);
  const all = [...parts, ...central, new Uint8Array(end.buffer)];
  const out = new Uint8Array(all.reduce((a, b) => a + b.length, 0));
  let pos = 0; for (const b of all) { out.set(b, pos); pos += b.length; }
  return out;
}

/* copy buttons with fallback and error feedback */
let pendingAutoCopyCleanup = null;
function clearPendingAutoCopy() {
  if (pendingAutoCopyCleanup) { pendingAutoCopyCleanup(); pendingAutoCopyCleanup = null; }
}
async function copyTextSafe(text, el) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    try { await navigator.clipboard.writeText(text); return true; } catch (e) {}
  }
  if (el && el.select) {
    try { el.focus(); el.select(); if (document.execCommand("copy")) return true; } catch (e) {}
  }
  // Off-screen textarea fallback for execCommand when no input element was passed
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.cssText = "position:fixed;left:-9999px;top:0;opacity:0";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    if (ok) return true;
  } catch (e) {}
  return false;
}
function scheduleAutoCopy(text, okKey) {
  clearPendingAutoCopy();
  let done = false;
  async function tryNow() {
    if (done) return;
    const ok = await copyTextSafe(text);
    if (!ok || done) return;
    done = true;
    clearPendingAutoCopy();
    if ($("sendResult").style.display !== "none") {
      $("sendMsg").className = "msg ok";
      lastSendStatusKey = okKey;
      $("sendMsg").textContent = t(okKey);
    }
  }
  const onFocus = () => { setTimeout(tryNow, 50); };
  const onPointer = e => {
    if (e.target && e.target.closest && e.target.closest("[data-copy], #btnAgain, #btnReset")) {
      clearPendingAutoCopy();
      return;
    }
    tryNow();
  };
  window.addEventListener("focus", onFocus);
  document.addEventListener("pointerdown", onPointer, true);
  pendingAutoCopyCleanup = () => {
    done = true;
    window.removeEventListener("focus", onFocus);
    document.removeEventListener("pointerdown", onPointer, true);
  };
}
document.querySelectorAll("[data-copy]").forEach(btn => {
  btn.onclick = async () => {
    clearPendingAutoCopy();
    const id = btn.getAttribute("data-copy");
    const el = $(id);
    if (el.select) el.select();
    const ok = await copyTextSafe(el.value, el);
    const labelKey = id === "outLink" ? "copy_link" : "copy_text";
    if (ok) {
      btn.textContent = t("copied");
      setTimeout(() => { btn.textContent = t(labelKey); }, 1200);
    } else {
      const msgEl = id === "outLink" ? $("sendMsg") : $("pickMsg");
      msgEl.className = "msg err";
      msgEl.textContent = t("copy_failed");
    }
  };
});

/* ---------- Turnstile & upload ticket lifecycle ---------- */
let turnstileToken = "";
let turnstileWidgetId = null;
function resetTurnstile() {
  turnstileToken = "";
  if (window.turnstile && turnstileWidgetId !== null) {
    try { turnstile.reset(turnstileWidgetId); } catch (e) {}
    $("turnstileBox").style.display = "flex";
  }
}
function authFields() {
  if (window._uploadTicket) {
    return { cf_turnstile_response: "", upload_ticket: window._uploadTicket };
  }
  return { cf_turnstile_response: turnstileToken, upload_ticket: "" };
}
function setupTurnstile(siteKey, appearance) {
  if (!siteKey) return;
  const box = $("turnstileBox"); box.style.display = "flex";
  const sc = document.createElement("script");
  sc.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
  sc.onload = () => {
    turnstileWidgetId = turnstile.render(box, {
      sitekey: siteKey,
      appearance: appearance || "interaction-only",
      callback: tok => { turnstileToken = tok; box.style.display = "none"; },
      "expired-callback": () => { turnstileToken = ""; box.style.display = "flex"; },
      "error-callback": () => { turnstileToken = ""; box.style.display = "flex"; }
    });
  };
  document.head.appendChild(sc);
}

/* ---------- chunked parallel upload ---------- */
const CHUNK_SIZE = 4 * 1024 * 1024, UP_PARALLEL = 4;

function postJSON(url, obj) {
  return fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(obj) })
    .then(async r => {
      const j = await r.json().catch(() => null);
      if (j && j.upload_ticket) {
        window._uploadTicket = j.upload_ticket;
        // Turnstile token was exchanged for a reusable ticket; clear the spent token.
        turnstileToken = "";
      }
      if (r.status === 403 && j && (j.error === "captcha_required" || j.error === "captcha_failed")) {
        window._uploadTicket = "";
        resetTurnstile();
      }
      return { status: r.status, json: j };
    });
}

function sendPart(uploadId, index, slice, onPartProgress) {
  return new Promise((resolve, reject) => {
    const fd = new FormData();
    fd.append("upload_id", uploadId);
    fd.append("index", String(index));
    fd.append("chunk", slice, "part.bin");
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/upload/part");
    xhr.upload.onprogress = e => { if (e.lengthComputable) onPartProgress(e.loaded); };
    xhr.onload = () => {
      if (xhr.status === 200) resolve();
      else reject(new Error("part HTTP " + xhr.status));
    };
    xhr.onerror = () => reject(new Error("part network error"));
    xhr.send(fd);
  });
}

function putDirect(url, slice, onPartProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("PUT", url); xhr.timeout = 180000;
    xhr.upload.onprogress = e => { if (e.lengthComputable) onPartProgress(e.loaded); };
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(xhr.getResponseHeader("ETag") || xhr.getResponseHeader("etag") || "");
      } else {
        reject(new Error("direct PUT HTTP " + xhr.status));
      }
    };
    xhr.onerror = () => reject(new Error("direct PUT network/CORS error"));
    xhr.ontimeout = () => reject(new Error("direct PUT timeout"));
    xhr.send(slice);
  });
}

async function directOrChunkedUpload(blobBytes, kind, code, onProgress) {
  const total = blobBytes.length;
  let sessionId = null;
  try {
    const init = await postJSON("/api/upload/direct/init", {
      kind, code, kdf: window._sendKdf || 2,
      expires_in: $("selExp").value,
      ...authFields(),
      burn: $("chkBurn").checked,
      total_size: total
    });
    if (init.status !== 200) { const e = new Error("init failed"); e.res = init; throw e; }
    if (init.json && init.json.direct) {
      sessionId = init.json.session_id;
      if (!init.json.multipart) {
        await putDirect(init.json.url, new Blob([blobBytes], { type: "application/octet-stream" }), n => onProgress(n / total));
        onProgress(1);
        const done = await postJSON("/api/upload/direct/complete", { session_id: sessionId });
        if (done.status !== 200) { const e = new Error("complete failed"); e.res = done; throw e; }
        return done.json;
      } else {
        const urls = init.json.urls;
        const partSize = init.json.part_size;
        const n = urls.length;
        const loaded = new Array(n).fill(0);
        const etags = new Array(n).fill("");
        const report = () => onProgress(Math.min(1, loaded.reduce((a, b) => a + b, 0) / total));
        let next = 0, aborted = false;
        async function worker() {
          while (!aborted) {
            const i = next++;
            if (i >= n) return;
            const start = i * partSize;
            const slice = new Blob([blobBytes.subarray(start, Math.min(total, start + partSize))], { type: "application/octet-stream" });
            let ok = false, lastErr = null;
            for (let tt = 0; tt < 3 && !ok && !aborted; tt++) {
              try {
                etags[i] = await putDirect(urls[i], slice, bytes => { loaded[i] = Math.min(bytes, slice.size); report(); });
                loaded[i] = slice.size; report(); ok = true;
              } catch (err) { lastErr = err; loaded[i] = 0; report(); }
            }
            if (!ok) { aborted = true; throw lastErr || new Error("direct part failed"); }
          }
        }
        await Promise.all(Array.from({ length: Math.min(UP_PARALLEL, n) }, worker));
        const done = await postJSON("/api/upload/direct/complete", { session_id: sessionId, etags });
        if (done.status !== 200) { const e = new Error("complete failed"); e.res = done; throw e; }
        return done.json;
      }
    }
  } catch (err) {
    if (err && err.res) throw err;
    if (sessionId) postJSON("/api/upload/direct/abort", { session_id: sessionId }).catch(() => {});
    onProgress(0);
  }
  return chunkedUpload(blobBytes, kind, code, onProgress);
}

async function chunkedUpload(blobBytes, kind, code, onProgress) {
  const total = blobBytes.length;
  const chunks = Math.max(1, Math.ceil(total / CHUNK_SIZE));
  const init = await postJSON("/api/upload/init", {
    kind, code, kdf: window._sendKdf || 2,
    expires_in: $("selExp").value,
    ...authFields(),
    burn: $("chkBurn").checked,
    total_size: total, chunks
  });
  if (init.status !== 200) { const e = new Error("init failed"); e.res = init; throw e; }
  const uploadId = init.json.upload_id;
  const loaded = new Array(chunks).fill(0);
  const report = () => onProgress(Math.min(1, loaded.reduce((a, b) => a + b, 0) / total));
  let next = 0, aborted = false;
  async function worker() {
    while (!aborted) {
      const i = next++;
      if (i >= chunks) return;
      const start = i * CHUNK_SIZE;
      const slice = new Blob([blobBytes.subarray(start, Math.min(total, start + CHUNK_SIZE))], { type: "application/octet-stream" });
      let ok = false, lastErr = null;
      for (let tt = 0; tt < 3 && !ok && !aborted; tt++) {
        try {
          await sendPart(uploadId, i, slice, n => { loaded[i] = Math.min(n, slice.size); report(); });
          loaded[i] = slice.size; report(); ok = true;
        } catch (err) { lastErr = err; loaded[i] = 0; report(); }
      }
      if (!ok) {
        aborted = true;
        postJSON("/api/upload/abort", { upload_id: uploadId }).catch(() => {});
        throw lastErr || new Error("chunk upload failed");
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(UP_PARALLEL, chunks) }, worker));
  const done = await postJSON("/api/upload/complete", { upload_id: uploadId });
  if (done.status !== 200) { const e = new Error("complete failed"); e.res = done; throw e; }
  return done.json;
}

/* ---------- v3 per-file direct R2, chunk-encrypted streaming ---------- */
const V3_CHUNK = 8 * 1024 * 1024, V3_PARALLEL = 4;
function v3PlainSize(f) {
  const header = new TextEncoder().encode(JSON.stringify({ name: f.name, type: f.type || "application/octet-stream" }));
  return { header, total: 4 + header.length + f.size };
}
function v3Chunks(total) { return total <= V3_CHUNK - 12 ? 1 : 1 + Math.ceil((total - (V3_CHUNK - 12)) / V3_CHUNK); }
function v3CtSize(f) {
  const { total } = v3PlainSize(f);
  return 12 + total + 16 * v3Chunks(total);
}
function v3Iv(baseIv, i) {
  const iv = new Uint8Array(baseIv);
  const dv = new DataView(iv.buffer);
  dv.setUint32(8, (dv.getUint32(8, false) ^ i) >>> 0, false);
  return iv;
}
async function v3PlainChunk(f, header, i) {
  const start = i === 0 ? 0 : (V3_CHUNK - 12) + (i - 1) * V3_CHUNK;
  const end = Math.min(4 + header.length + f.size, start + (i === 0 ? V3_CHUNK - 12 : V3_CHUNK));
  const headPack = new Uint8Array(4 + header.length);
  new DataView(headPack.buffer).setUint32(0, header.length, false);
  headPack.set(header, 4);
  const parts = [];
  if (start < headPack.length) parts.push(headPack.subarray(start, Math.min(end, headPack.length)));
  const fs = Math.max(start, headPack.length) - headPack.length;
  const fe = end - headPack.length;
  if (fe > fs) {
    try {
      parts.push(new Uint8Array(await f.slice(fs, fe).arrayBuffer()));
    } catch (err) {
      throw userError(t("read_fail", { msg: err.message || String(err) }));
    }
  }
  const out = new Uint8Array(end - start);
  let off = 0; parts.forEach(x => { out.set(x, off); off += x.length; });
  return out;
}
async function v3Upload(files, code, key, onProgress) {
  const sizes = files.map(v3CtSize);
  const totalCt = sizes.reduce((a, b) => a + b, 0);
  const init = await postJSON("/api/upload/direct3/init", {
    code, kdf: window._sendKdf || 2, expires_in: $("selExp").value,
    ...authFields(),
    burn: $("chkBurn").checked, sizes
  });
  if (init.status !== 200 || !init.json || !init.json.direct) {
    const e = new Error("direct3 init failed");
    if (init.status !== 200) e.res = init;
    throw e;
  }
  const sessionId = init.json.session_id;
  const tasks = [];
  files.forEach((f, fi) => {
    const { header, total } = v3PlainSize(f);
    const n = v3Chunks(total);
    const baseIv = crypto.getRandomValues(new Uint8Array(12));
    for (let i = 0; i < n; i++) tasks.push({ f, fi, header, i, n, baseIv });
  });
  const loaded = new Array(tasks.length).fill(0);
  const etags = init.json.files.map(() => []);
  const report = () => onProgress(Math.min(1, loaded.reduce((a, b) => a + b, 0) / totalCt));
  let next = 0, aborted = false;
  async function worker() {
    while (!aborted) {
      const ti = next++; if (ti >= tasks.length) return;
      const tk = tasks[ti];
      const info = init.json.files[tk.fi];
      let ok = false, lastErr = null;
      for (let tt = 0; tt < 4 && !ok && !aborted; tt++) {
        try {
          const plain = await v3PlainChunk(tk.f, tk.header, tk.i);
          const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: v3Iv(tk.baseIv, tk.i) }, key, plain));
          let body;
          if (tk.i === 0) { body = new Uint8Array(12 + ct.length); body.set(tk.baseIv); body.set(ct, 12); }
          else body = ct;
          if (!info.multipart) {
            await putDirect(info.url, new Blob([body]), n => { loaded[ti] = Math.min(n, body.length); report(); });
          } else {
            etags[tk.fi][tk.i] = await putDirect(info.urls[tk.i], new Blob([body]), n => { loaded[ti] = Math.min(n, body.length); report(); });
          }
          loaded[ti] = body.length; report(); ok = true;
        } catch (err) {
          if (err && err.userMsg) { aborted = true; throw err; }
          lastErr = err;
          loaded[ti] = 0; report();
          if (!aborted) await new Promise(r => setTimeout(r, 800 * (tt + 1)));
        }
      }
      if (!ok) { aborted = true; throw lastErr || new Error("v3 part failed"); }
    }
  }
  try {
    await Promise.all(Array.from({ length: Math.min(V3_PARALLEL, tasks.length) }, worker));
  } catch (e) {
    aborted = true;
    postJSON("/api/upload/direct3/abort", { session_id: sessionId }).catch(() => {});
    throw e;
  }
  const done = await postJSON("/api/upload/direct3/complete", { session_id: sessionId, etags });
  if (done.status !== 200) { const e = new Error("direct3 complete failed"); e.res = done; throw e; }
  return done.json;
}
/* Download one encrypted chunk as parallel 2MB sub-ranges with resume.
   Measured 2026-12-24: the accel domain serves Range fine and parallel
   sub-ranges multiply throughput, while the direct-storage fallback drops
   connections after a few hundred KB. So: prefer the accel URL for every
   sub-range, use the fallback only per sub-range after repeated accel
   failures (never sticky for the whole file), and on a dropped connection
   resume from the bytes already received instead of restarting 8MB. */
const V3_SUB = 2 * 1024 * 1024;
let v3StreamSlots = 16;
const v3StreamWaiters = [];
async function v3AcquireStream() {
  if (v3StreamSlots > 0) { v3StreamSlots--; return; }
  await new Promise(res => v3StreamWaiters.push(res));
}
function v3ReleaseStream() {
  const w = v3StreamWaiters.shift();
  if (w) w(); else v3StreamSlots++;
}
async function v3FetchSub(url, fallbackUrl, out, outOff, absStart, length, report) {
  let got = 0, lastErr = null, accelFails = 0;
  for (let tt = 0; tt < 10 && got < length; tt++) {
    const useFb = !!(fallbackUrl && accelFails >= 2 && tt % 2 === 0);
    const target = useFb ? fallbackUrl : url;
    const ac = typeof AbortController !== "undefined" ? new AbortController() : null;
    await v3AcquireStream();
    try {
      const r = await fetch(target, {
        headers: { Range: "bytes=" + (absStart + got) + "-" + (absStart + length - 1) },
        signal: ac ? ac.signal : undefined
      });
      if (r.status === 206 || (r.status === 200 && absStart + got === 0)) {
        if (r.body && r.body.getReader) {
          const reader = r.body.getReader();
          try {
            while (got < length) {
              const { done, value } = await reader.read();
              if (done) break;
              const take = Math.min(value.length, length - got);
              out.set(value.subarray(0, take), outOff + got);
              got += take;
              report(got);
            }
          } finally {
            try { await reader.cancel(); } catch (_) {}
          }
        } else {
          const buf = new Uint8Array(await r.arrayBuffer());
          const take = Math.min(buf.length, length - got);
          out.set(buf.subarray(0, take), outOff + got);
          got += take;
          report(got);
        }
        if (got >= length) return;
        throw new Error("short range " + got + "/" + length);
      }
      if (ac) try { ac.abort(); } catch (_) {}
      if (r.body && r.body.cancel) { try { await r.body.cancel(); } catch (_) {} }
      throw new Error("range HTTP " + r.status);
    } catch (err) {
      lastErr = err;
      if (!useFb) accelFails++;
      if (ac) try { ac.abort(); } catch (_) {}
    } finally {
      v3ReleaseStream();
    }
    if (got < length) await new Promise(r => setTimeout(r, 200 * Math.min(tt + 1, 4)));
  }
  if (got < length) throw lastErr || new Error("v3 sub-range failed");
}
async function v3FetchRange(url, fallbackUrl, start, end, ctSize, onChunkBytes, state) {
  const need = end - start + 1;
  const out = new Uint8Array(need);
  const pieces = [];
  for (let off = 0; off < need; off += V3_SUB) {
    pieces.push({ off, len: Math.min(V3_SUB, need - off), got: 0 });
  }
  const report = () => {
    if (onChunkBytes) onChunkBytes(pieces.reduce((a, p) => a + p.got, 0));
  };
  await Promise.all(pieces.map(async p => {
    await v3FetchSub(url, fallbackUrl, out, p.off, start + p.off, p.len, got => {
      p.got = got;
      report();
    });
    p.got = p.len;
    report();
  }));
  if (onChunkBytes) onChunkBytes(need);
  return out;
}
async function v3PeekFile(url, fallbackUrl, ctSize, key) {
  const n = Math.max(1, Math.ceil(ctSize / (V3_CHUNK + 16)));
  const end0 = Math.min(ctSize - 1, V3_CHUNK + 15);
  const raw0 = await v3FetchRange(url, fallbackUrl, 0, end0, ctSize);
  if (raw0.length < 28) throw new Error("corrupt chunk 0");
  const baseIv = raw0.slice(0, 12);
  const ct0 = raw0.subarray(12);
  let first;
  try {
    first = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: v3Iv(baseIv, 0) }, key, ct0));
  } catch (e) {
    throw userError(t("decrypt_failed"));
  }
  const hlen = new DataView(first.buffer, first.byteOffset).getUint32(0, false);
  const header = JSON.parse(new TextDecoder().decode(first.slice(4, 4 + hlen)));
  const headLen = 4 + hlen;
  const plainSize = Math.max(0, ctSize - 12 - 16 * n - headLen);
  return { url, fallbackUrl, ctSize, n, baseIv, first, header, headLen, plainSize };
}
/* ---------- Service Worker native streaming download (zero RAM OOM, zero folder-picker errors) ---------- */
let swRegPromise = null;
async function ensureSW() {
  if (!("serviceWorker" in navigator)) return null;
  try {
    if (!swRegPromise) {
      swRegPromise = navigator.serviceWorker.register("/sw.js?v=1", { scope: "/" }).catch(() => null);
    }
    const reg = await swRegPromise;
    if (!reg) return null;
    if (navigator.serviceWorker.controller) return navigator.serviceWorker.controller;
    // Wait briefly for clients.claim() on first visit
    await new Promise(resolve => {
      const timer = setTimeout(resolve, 2500);
      const onCtrl = () => { clearTimeout(timer); navigator.serviceWorker.removeEventListener("controllerchange", onCtrl); resolve(); };
      navigator.serviceWorker.addEventListener("controllerchange", onCtrl);
      if (navigator.serviceWorker.controller) onCtrl();
    });
    return navigator.serviceWorker.controller || null;
  } catch (e) {
    return null;
  }
}
async function swStartDownload(filename, size, mime) {
  const sw = await ensureSW();
  if (!sw) return null;
  const id = Array.from(crypto.getRandomValues(new Uint8Array(12)), b => b.toString(16).padStart(2, "0")).join("");
  const mc = new MessageChannel();
  let cancelled = false;
  let outstanding = 0;
  let pullWaiters = [];
  let readyResolve = null;
  const readyPromise = new Promise((res, rej) => {
    readyResolve = res;
    setTimeout(() => rej(new Error("SW timeout")), 2500);
  });

  function wakeWaiters(err) {
    const ws = pullWaiters;
    pullWaiters = [];
    ws.forEach(w => err ? w.rej(err) : w.res());
  }

  mc.port1.onmessage = ev => {
    const m = ev.data;
    if (!m) return;
    if (m.type === "ready" && readyResolve) {
      const r = readyResolve; readyResolve = null; r();
    } else if (m.type === "pull") {
      outstanding = Math.max(0, outstanding - 1);
      if (outstanding < 2) wakeWaiters(null);
    } else if (m.type === "cancel") {
      cancelled = true;
      const err = new Error("Download cancelled");
      err.name = "AbortError";
      wakeWaiters(err);
    }
  };

  sw.postMessage({ type: "register", id, filename, size, mime: mime || "application/octet-stream" }, [mc.port2]);
  try {
    await readyPromise;
  } catch (e) {
    try { mc.port1.close(); } catch (_) {}
    return null;
  }

  const iframe = document.createElement("iframe");
  iframe.style.display = "none";
  iframe.src = "/_dl/" + id + "/" + encodeURIComponent(filename);
  document.body.appendChild(iframe);

  const keepalive = setInterval(() => {
    if (!cancelled) { try { mc.port1.postMessage({ type: "ping" }); } catch (_) {} }
  }, 10000);

  return {
    isCancelled: () => cancelled,
    async write(u8) {
      if (cancelled) { const e = new Error("Download cancelled"); e.name = "AbortError"; throw e; }
      const copy = (u8.byteOffset === 0 && u8.byteLength === u8.buffer.byteLength) ? u8 : u8.slice();
      outstanding++;
      mc.port1.postMessage({ type: "chunk", data: copy.buffer }, [copy.buffer]);
      if (outstanding >= 2 && !cancelled) {
        await new Promise((res, rej) => pullWaiters.push({ res, rej }));
      }
    },
    close() {
      clearInterval(keepalive);
      try { mc.port1.postMessage({ type: "end" }); } catch (_) {}
      try { mc.port1.close(); } catch (_) {}
      setTimeout(() => { try { iframe.remove(); } catch (_) {} }, 5000);
    },
    abort(reason) {
      cancelled = true;
      clearInterval(keepalive);
      try { mc.port1.postMessage({ type: "abort", reason: reason || "error" }); } catch (_) {}
      try { mc.port1.close(); } catch (_) {}
      setTimeout(() => { try { iframe.remove(); } catch (_) {} }, 1000);
    }
  };
}
async function v3StreamToSW(peek, key, swSink, onProgress) {
  const { url, fallbackUrl, ctSize, n, baseIv, first, header, headLen } = peek;
  const rangeState = { useFallback: false };
  let pushedBytes = first.length + 28;
  let readyBytes = 0;
  const inFlight = new Map();
  let maxFrac = 0, lastPaint = 0;
  function reportProgress(force) {
    const now = Date.now();
    if (!force && now - lastPaint < 120) return;
    lastPaint = now;
    let cur = pushedBytes + readyBytes;
    inFlight.forEach(v => { cur += v; });
    const frac = Math.min(0.999, Math.max(maxFrac, cur / ctSize));
    maxFrac = frac;
    onProgress(frac);
  }
  // Slice chunk 0 so peek.first stays reusable if user retries
  await swSink.write(first.slice(headLen));
  reportProgress(true);
  if (n <= 1) {
    swSink.close();
    onProgress(1);
    return { header, streamed: true, size: peek.plainSize };
  }

  const WINDOW = 6;
  const ready = new Map();
  let nextFetch = 1, nextPush = 1, aborted = false, fatalErr = null;
  let windowWaiters = [];
  let pumpRunning = false;
  let pumpPromise = Promise.resolve();

  function wakeWindow() {
    const ws = windowWaiters;
    windowWaiters = [];
    ws.forEach(fn => fn());
  }

  function triggerPump() {
    if (pumpRunning || aborted) return pumpPromise;
    pumpRunning = true;
    pumpPromise = (async () => {
      try {
        while (!aborted && ready.has(nextPush)) {
          const chunk = ready.get(nextPush);
          ready.delete(nextPush);
          const cLen = chunk.length + 16;
          readyBytes = Math.max(0, readyBytes - cLen);
          pushedBytes += cLen;
          nextPush++;
          wakeWindow();
          await swSink.write(chunk);
          reportProgress(false);
        }
      } catch (e) {
        aborted = true;
        fatalErr = e;
        wakeWindow();
      } finally {
        pumpRunning = false;
        if (!aborted && ready.has(nextPush)) triggerPump();
      }
    })();
    return pumpPromise;
  }

  async function worker() {
    while (!aborted) {
      if (swSink.isCancelled()) {
        aborted = true;
        const e = new Error("Download cancelled"); e.name = "AbortError";
        fatalErr = e; wakeWindow(); return;
      }
      if (nextFetch >= n) return;
      if (nextFetch >= nextPush + WINDOW) {
        await new Promise(res => windowWaiters.push(res));
        continue;
      }
      const i = nextFetch++;
      if (i >= n) return;
      const start = 12 + (V3_CHUNK - 12 + 16) + (i - 1) * (V3_CHUNK + 16);
      const end = Math.min(ctSize - 1, start + (V3_CHUNK + 16) - 1);
      const ct = await v3FetchRange(url, fallbackUrl, start, end, ctSize, loaded => {
        inFlight.set(i, loaded);
        reportProgress(false);
      }, rangeState);
      inFlight.delete(i);
      if (aborted) return;
      let plain;
      try {
        plain = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: v3Iv(baseIv, i) }, key, ct));
      } catch (e) {
        throw new Error("chunk " + i + " decrypt failed (" + (e.name || "OperationError") + ")");
      }
      if (aborted) return;
      ready.set(i, plain);
      readyBytes += plain.length + 16;
      reportProgress(false);
      triggerPump();
    }
  }

  try {
    await Promise.all(Array.from({ length: Math.min(4, n - 1) }, worker));
    await triggerPump();
    if (fatalErr) throw fatalErr;
    swSink.close();
    onProgress(1);
    return { header, streamed: true, size: peek.plainSize };
  } catch (e) {
    aborted = true;
    wakeWindow();
    swSink.abort((e && e.message) || "error");
    throw e;
  }
}

async function v3StreamDownload(peek, key, saveHandle, onProgress) {
  const { url, fallbackUrl, ctSize, n, baseIv, first, header, headLen } = peek;
  const rangeState = { useFallback: false };
  let doneBytes = first.length + 28;
  const inFlight = new Map();
  let maxFrac = 0, lastPaint = 0;
  function reportProgress(force) {
    const now = Date.now();
    if (!force && now - lastPaint < 120) return;
    lastPaint = now;
    let cur = doneBytes;
    inFlight.forEach(v => { cur += v; });
    const frac = Math.min(0.999, Math.max(maxFrac, cur / ctSize));
    maxFrac = frac;
    onProgress(frac);
  }
  reportProgress(true);
  let writable = null;
  if (saveHandle) {
    writable = await saveHandle.createWritable();
  }
  let writeChain = Promise.resolve();
  function queueWrite(position, data) {
    writeChain = writeChain.then(() => writable.write({ type: "write", position, data }));
    return writeChain;
  }
  const plainParts = writable ? null : new Array(n);
  if (writable) {
    await queueWrite(0, first.slice(headLen));
  } else {
    plainParts[0] = first.slice(headLen);
  }
  async function fetchChunk(i) {
    const start = 12 + (V3_CHUNK - 12 + 16) + (i - 1) * (V3_CHUNK + 16);
    const end = Math.min(ctSize - 1, start + (V3_CHUNK + 16) - 1);
    const ct = await v3FetchRange(url, fallbackUrl, start, end, ctSize, loaded => {
      inFlight.set(i, loaded);
      reportProgress(false);
    }, rangeState);
    inFlight.delete(i);
    try {
      return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: v3Iv(baseIv, i) }, key, ct));
    } catch (e) {
      throw new Error("chunk " + i + " decrypt failed (" + (e.name || "OperationError") + ")");
    }
  }
  let next = 1, aborted = false;
  async function worker() {
    while (!aborted) {
      const i = next++; if (i >= n) return;
      const plain = await fetchChunk(i);
      if (aborted) return;
      if (writable) {
        const plainOffset = (V3_CHUNK - 12) + (i - 1) * V3_CHUNK;
        await queueWrite(plainOffset - headLen, plain);
      } else {
        plainParts[i] = plain;
      }
      doneBytes += plain.length + 16;
      reportProgress(false);
    }
  }
  try {
    await Promise.all(Array.from({ length: Math.min(4, Math.max(1, n - 1)) }, worker));
    await writeChain;
  } catch (e) {
    aborted = true;
    if (writable) { try { await writable.abort(); } catch (_) {} }
    throw e;
  }
  if (writable) {
    await writable.close();
    onProgress(1);
    return { header, blob: null, streamed: true, size: peek.plainSize };
  }
  onProgress(1);
  return { header, blob: new Blob(plainParts, { type: header.type || "application/octet-stream" }), size: peek.plainSize };
}
async function v3DownloadFile(url, fallbackUrl, ctSize, key, onProgress) {
  const peek = await v3PeekFile(url, fallbackUrl, ctSize, key);
  return v3StreamDownload(peek, key, null, onProgress);
}
function saveBlob(name, blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = name || "download";
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 8000);
}

/* send */
$("btnSend").onclick = async () => {
  const msg = $("sendMsg");
  msg.className = "msg"; msg.textContent = "";
  lastSendStatusKey = null;
  $("sendResult").style.display = "none";
  let plain, kind;
  try {
    if (mode === "file") {
      if (!pickedFiles.length) { msg.className = "msg err"; msg.textContent = t("need_file"); return; }
      if (pickedFiles.length > maxFiles) { msg.className = "msg err"; msg.textContent = t("too_many_files", { count: maxFiles }); return; }
      if (pickedFiles.some(f => f.size > maxSingleBytes)) { msg.className = "msg err"; msg.textContent = t("single_too_big", { size: fmtLimit(maxSingleBytes) }); return; }
      const totalSize = pickedFiles.reduce((a, f) => a + f.size, 0);
      const overhead = 4096 + pickedFiles.reduce((a, f) => a + 512 + 2 * f.name.length, 0);
      if (totalSize + overhead > maxFileBytes) { msg.className = "msg err"; msg.textContent = t("file_too_big", { size: fmtLimit(maxFileBytes) }); return; }
      kind = "file"; plain = null;
    } else {
      const text = $("textInput").value;
      if (!text) { msg.className = "msg err"; msg.textContent = t("need_text"); return; }
      const effTextChars = Math.min(maxTextChars, Math.max(0, Math.floor((maxFileBytes - 8192) / 3)));
      if (text.length > effTextChars) { msg.className = "msg err"; msg.textContent = t("text_too_long", { n: effTextChars }); return; }
      plain = new TextEncoder().encode(text);
      kind = "text";
    }
  } catch (e) { msg.className = "msg err"; msg.textContent = t("read_fail", { msg: e.message }); return; }

  $("btnSend").disabled = true;
  $("progWrap").style.display = "block";
  try {
    let done = null;
    for (let attempt = 0; attempt < 5 && !done; attempt++) {
      const code = genCode();
      const strong = $("chkStrong").checked;
      const secret = strong ? genSecret() : "";
      window._sendKdf = strong ? 3 : 2;
      msg.textContent = t("encrypting");
      const key = await deriveKeyArgon2(strong ? code + "." + secret : code);
      msg.textContent = t("uploading", { pct: 0 });
      try {
        const onProg = frac => {
          $("progBar").style.width = Math.round(frac * 100) + "%";
          msg.textContent = t("uploading", { pct: Math.round(frac * 100) });
        };
        let res;
        if (kind === "file") {
          try { res = await v3Upload(pickedFiles, code, key, onProg); }
          catch (e3) {
            if (e3 && (e3.res || e3.userMsg)) throw e3;
            // direct R2 unavailable (CORS/network): fall back to legacy bundle path
            if (pickedFiles.reduce((a, f) => a + f.size, 0) > 500 * 1024 * 1024) {
              throw userError(t("err_large_no_direct"));
            }
            let plainFb;
            try {
              if (pickedFiles.length === 1) {
                plainFb = packFile({ name: pickedFiles[0].name, type: pickedFiles[0].type || "application/octet-stream" }, new Uint8Array(await pickedFiles[0].arrayBuffer()));
              } else {
                plainFb = packFile({ name: "files.zip", type: "application/zip", bundle: true, count: pickedFiles.length }, await zipFiles(pickedFiles));
              }
            } catch (readErr) {
              throw userError(t("read_fail", { msg: readErr.message || String(readErr) }));
            }
            res = await directOrChunkedUpload(await encryptWithKey(key, plainFb), kind, code, onProg);
          }
        } else {
          res = await directOrChunkedUpload(await encryptWithKey(key, plain), kind, code, onProg);
        }
        done = { code, secret, expires_at: res.expires_at };
      } catch (e) {
        if (e && e.res && e.res.json && e.res.json.error === "code_taken") continue;
        if (e && e.userMsg) throw e;
        if (e && e.res) {
          const k = ERR_KEYS[(e.res.json && e.res.json.error) || ""];
          throw new Error(k ? t(k) : t("upload_failed_http", { status: e.res.status }));
        }
        throw new Error(t("network_error"));
      }
    }
    if (!done) throw new Error(t("code_taken_final"));
    const link = location.origin + "/#" + done.code + (done.secret ? "." + done.secret : "");
    lastResult = { expires_at: done.expires_at, burn: $("chkBurn").checked, strong: !!done.secret };
    $("outCode").innerHTML = done.code.split("").map(c => "<span>" + c + "</span>").join("");
    $("outLink").value = link;
    renderOutNote();
    $("sendResult").style.display = "block";
    const shareStr = done.secret ? t("share_text_strong", { link }) : t("share_text", { link, code: done.code });
    const okCopyKey = done.secret ? "auto_copied_strong" : "auto_copied";
    const copied = await copyTextSafe(shareStr);
    msg.className = "msg ok";
    lastSendStatusKey = copied ? okCopyKey : "copy_manual";
    msg.textContent = t(lastSendStatusKey);
    if (!copied) scheduleAutoCopy(shareStr, okCopyKey);
    $("sendResult").scrollIntoView({ behavior: "smooth", block: "center" });
  } catch (e) {
    msg.className = "msg err"; msg.textContent = e.message;
  }
  $("btnSend").disabled = false;
  $("progWrap").style.display = "none"; $("progBar").style.width = "0";
};
function resetSend() {
  clearPendingAutoCopy();
  lastResult = null; lastSendStatusKey = null;
  $("sendResult").style.display = "none"; $("sendMsg").textContent = "";
  $("progWrap").style.display = "none"; $("progBar").style.width = "0";
  clearFile(); $("textInput").value = "";
  window.scrollTo({ top: 0, behavior: "smooth" });
}
$("btnAgain").onclick = resetSend;
$("btnReset").onclick = resetSend;

/* multi-file bundle: stored-zip container, unpack in-browser for per-file download */
function parseStoredZip(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const dec = new TextDecoder();
  const entries = []; let off = 0;
  while (off + 30 <= bytes.length && dv.getUint32(off, true) === 0x04034b50) {
    const method = dv.getUint16(off + 8, true);
    const size = dv.getUint32(off + 18, true);
    const nameLen = dv.getUint16(off + 26, true);
    const extraLen = dv.getUint16(off + 28, true);
    const name = dec.decode(bytes.slice(off + 30, off + 30 + nameLen));
    const start = off + 30 + nameLen + extraLen;
    if (method !== 0 || start + size > bytes.length) return null;
    entries.push({ name, data: bytes.slice(start, start + size) });
    off = start + size;
  }
  return entries.length ? entries : null;
}
function saveBytes(name, bytes, type) {
  const url = URL.createObjectURL(new Blob([bytes], { type: type || "application/octet-stream" }));
  const a = document.createElement("a");
  a.href = url; a.download = name || "download";
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}
function safeFileName(name) {
  const s = String(name || "download").replace(/[\\/:*?"<>|\x00-\x1f]/g, "_").trim();
  return s || "download";
}
function savePickerOpts(name, mimeType) {
  const suggestedName = safeFileName(name);
  const opts = { suggestedName };
  const m = suggestedName.match(/(\.[A-Za-z0-9]{1,10})$/);
  if (m) {
    const ext = m[1].toLowerCase();
    const mime = /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i.test(mimeType || "") ? mimeType : "application/octet-stream";
    opts.types = [{ description: ext.slice(1).toUpperCase(), accept: { [mime]: [ext] } }];
  }
  return opts;
}
function uniqueFileName(name, used) {
  const base = safeFileName(name);
  if (!used.has(base)) { used.add(base); return base; }
  const i = base.lastIndexOf(".");
  for (let k = 1; ; k++) {
    const cand = i > 0 ? base.slice(0, i) + " (" + k + ")" + base.slice(i) : base + " (" + k + ")";
    if (!used.has(cand)) { used.add(cand); return cand; }
  }
}
function isMobileInAppBrowser() {
  return /MicroMessenger|QQ\//i.test(navigator.userAgent) && /Android|iPhone|iPad|Mobile/i.test(navigator.userAgent);
}
function makeFileRow(name, size, onDownload, withBar) {
  const row = document.createElement("div");
  row.className = "file-row";
  const info = document.createElement("div");
  info.className = "file-info";
  const nameEl = document.createElement("div");
  nameEl.className = "file-name"; nameEl.textContent = name || "download";
  const sizeEl = document.createElement("div");
  sizeEl.className = "file-size"; sizeEl.textContent = fmtSize(size);
  info.appendChild(nameEl); info.appendChild(sizeEl);
  if (withBar) {
    const bar = document.createElement("div");
    bar.style.cssText = "height:8px;background:#FFF3D6;border:1.5px solid #22252D;border-radius:999px;margin-top:6px;overflow:hidden";
    const fill = document.createElement("div");
    fill.style.cssText = "height:100%;width:0%;background:#2EC4B6;transition:width .18s";
    bar.appendChild(fill);
    info.appendChild(bar);
    row._bar = fill;
  }
  const btn = document.createElement("button");
  btn.className = "btn download-btn"; btn.type = "button";
  btn.textContent = t("download_btn");
  btn.setAttribute("aria-label", t("download_btn") + " " + (name || ""));
  btn.onclick = onDownload;
  row._btn = btn;
  row.appendChild(info); row.appendChild(btn);
  return row;
}
function showSingleFile(name, size, onDownload) {
  const box = $("fileList");
  box.innerHTML = "";
  box.appendChild(makeFileRow(name, size, onDownload));
  box.style.display = "";
}
function showFileList(entries, zipBytes) {
  const box = $("fileList");
  box.innerHTML = "";
  entries.forEach(e => {
    box.appendChild(makeFileRow(e.name, e.data.length, () => saveBytes(e.name, e.data)));
  });
  const all = document.createElement("button");
  all.className = "btn block"; all.style.marginTop = "8px";
  all.textContent = t("download_all_zip");
  all.onclick = () => saveBytes("files.zip", zipBytes, "application/zip");
  box.appendChild(all);
  box.style.display = "";
  box.scrollIntoView({ behavior: "smooth", block: "center" });
}

/* ---------- pickup: 6-cell code input + paste full link + parallel range download ---------- */
const otpCells = Array.from(document.querySelectorAll(".otp-cell"));
function syncCode() {
  $("inCode").value = otpCells.map(c => c.value.toUpperCase()).join("");
  otpCells.forEach(c => c.classList.toggle("filled", !!c.value));
}
function setCode(v) {
  v = (v || "").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 6);
  otpCells.forEach((c, i) => c.value = v[i] || "");
  syncCode();
}
function tryHandlePastedLink(text) {
  const m = (text || "").match(/#([A-Za-z0-9]{6})(?:\.([A-Za-z0-9\-_]+))?/);
  if (!m) return false;
  setCode(m[1]);
  legacyKey = m[2] || "";
  showTab(true);
  doLookup(true);
  return true;
}
otpCells.forEach((cell, i) => {
  cell.addEventListener("input", () => {
    let v = cell.value.toUpperCase().replace(/[^A-Z0-9]/g, "");
    if (v.length > 1) {
      const rest = (otpCells.slice(0, i).map(c => c.value).join("") + v).slice(0, 6);
      setCode(rest);
      const next = Math.min(rest.length, 5);
      otpCells[next].focus();
      return;
    }
    cell.value = v;
    syncCode();
    if (v && i < 5) otpCells[i + 1].focus();
    if (otpCells.every(c => c.value)) $("btnLookup").focus();
  });
  cell.addEventListener("keydown", e => {
    if (e.key === "Backspace" && !cell.value && i > 0) { otpCells[i - 1].focus(); otpCells[i - 1].value = ""; syncCode(); e.preventDefault(); }
    if (e.key === "ArrowLeft" && i > 0) otpCells[i - 1].focus();
    if (e.key === "ArrowRight" && i < 5) otpCells[i + 1].focus();
    if (e.key === "Enter") doLookup(false);
  });
  cell.addEventListener("paste", e => {
    e.preventDefault();
    e.stopPropagation();
    const text = (e.clipboardData || window.clipboardData).getData("text") || "";
    if (tryHandlePastedLink(text)) return;
    legacyKey = "";
    setCode(text);
    if (otpCells.every(c => c.value)) doLookup(false);
  });
  cell.addEventListener("focus", () => cell.select());
});
document.addEventListener("paste", e => {
  if ($("panelPick").style.display === "none") return;
  const active = document.activeElement;
  if (active && (active.tagName === "TEXTAREA" || (active.tagName === "INPUT" && !active.classList.contains("otp-cell")))) return;
  const text = (e.clipboardData || window.clipboardData || {}).getData ? (e.clipboardData || window.clipboardData).getData("text") : "";
  if (tryHandlePastedLink(text)) e.preventDefault();
});

let pickMeta = null, legacyKey = "";
function renderPickInfo() {
  if (!pickMeta) return;
  $("pickInfo").innerHTML = t("info_line", {
    type: pickMeta.kind === "file" ? t("type_file") : t("type_text"),
    size: fmtSize(pickMeta.size), time: fmtTime(pickMeta.expires)
  }) + (pickMeta.burn ? "<br><span class='burn-warn'>" + t("burn_warn") + "</span>" : "");
}
function parseFragment() {
  const h = location.hash.replace(/^#/, "");
  const m = h.match(/^([A-Za-z0-9]{6})(?:\.([A-Za-z0-9\-_]+))?$/);
  if (m) {
    setCode(m[1]);
    legacyKey = m[2] || "";
    showTab(true);
    doLookup(true);
  }
}
window.addEventListener("hashchange", parseFragment);

async function doLookup(auto) {
  const code = $("inCode").value.trim().toUpperCase();
  const info = $("pickInfo"), msg = $("pickMsg");
  info.innerHTML = ""; msg.textContent = ""; msg.className = "msg";
  lastPickStatus = null;
  $("btnFetch").style.display = "none"; $("textOut").style.display = "none"; $("textOutBtns").style.display = "none"; $("fileList").style.display = "none";
  pickMeta = null;
  if (!/^[A-Z0-9]{6}$/.test(code)) { msg.className = "msg err"; msg.textContent = t("code_incomplete", { n: 6 - code.length }); return; }
  let r;
  try { r = await fetch("/api/item/" + code); }
  catch (e) { msg.className = "msg err"; msg.textContent = t("err_network"); return; }
  if (r.status === 404) { msg.className = "msg err"; msg.textContent = t("err_not_found"); return; }
  if (r.status === 410) { msg.className = "msg err"; msg.textContent = t("err_expired"); return; }
  if (!r.ok) { msg.className = "msg err"; msg.textContent = t("err_lookup_http", { status: r.status }); return; }
  try { pickMeta = await r.json(); }
  catch (e) { msg.className = "msg err"; msg.textContent = t("err_lookup_bad_json"); return; }
  renderPickInfo();
  if (auto) {
    doFetch();
  } else {
    $("btnFetch").style.display = "";
    $("btnFetch").scrollIntoView({ behavior: "smooth", block: "center" });
  }
}
$("btnLookup").onclick = () => doLookup(false);
$("btnPickReset").onclick = () => {
  pickMeta = null; lastPickStatus = null; legacyKey = "";
  if (location.hash) history.replaceState(null, "", location.pathname + location.search);
  otpCells.forEach(c => c.value = ""); syncCode();
  $("pickInfo").innerHTML = ""; $("pickMsg").textContent = "";
  $("btnFetch").style.display = "none";
  $("textOut").value = ""; $("textOut").style.display = "none"; $("textOutBtns").style.display = "none"; $("fileList").style.display = "none";
  otpCells[0].focus();
};

async function fetchFromUrl(url, size, burn, onProgress) {
  const DL_PARALLEL = 4, DL_THRESHOLD = 8 * 1024 * 1024;
  if (burn || size <= DL_THRESHOLD) {
    const r = await fetch(url);
    if (!r.ok) throw new Error("HTTP " + r.status);
    if (!r.body || !r.body.getReader) return new Uint8Array(await r.arrayBuffer());
    const reader = r.body.getReader();
    const parts = [];
    let got = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      parts.push(value); got += value.length;
      if (size) onProgress(got / size);
    }
    const out = new Uint8Array(got);
    let off = 0;
    parts.forEach(p => { out.set(p, off); off += p.length; });
    return out;
  }
  const seg = Math.ceil(size / DL_PARALLEL);
  let finished = 0;
  const bufs = await Promise.all(Array.from({ length: DL_PARALLEL }, async (_, i) => {
    const s = i * seg, e = Math.min(size - 1, s + seg - 1);
    if (s > e) return new Uint8Array(0);
    let lastErr = null;
    for (let tt = 0; tt < 3; tt++) {
      try {
        const r = await fetch(url, { headers: { Range: "bytes=" + s + "-" + e } });
        if (r.status !== 206) throw new Error("range HTTP " + r.status);
        const buf = new Uint8Array(await r.arrayBuffer());
        finished++;
        onProgress(finished / DL_PARALLEL);
        return buf;
      } catch (err) { lastErr = err; }
    }
    throw lastErr || new Error("range download failed");
  }));
  const out = new Uint8Array(size);
  let off = 0;
  bufs.forEach(b => { out.set(b, off); off += b.length; });
  return out;
}

async function fetchCipher(meta, onProgress) {
  if (!meta.burn) {
    try {
      const dr = await fetch("/api/fetch/" + meta.code + "/url");
      if (dr.ok) {
        const dj = await dr.json();
        if (dj && dj.direct && dj.url) {
          return await fetchFromUrl(dj.url, meta.size, false, onProgress);
        }
      }
    } catch (e) {
      onProgress(0);
    }
  }
  return fetchFromUrl("/api/fetch/" + meta.code, meta.size, meta.burn, onProgress);
}

async function doFetch() {
  const msg = $("pickMsg");
  if (isMobileInAppBrowser() && pickMeta && pickMeta.kind === "file") {
    msg.className = "msg err";
    lastPickStatus = { key: "wechat_block", err: true };
    msg.textContent = t("wechat_block");
    return;
  }
  msg.className = "msg"; msg.textContent = "";
  lastPickStatus = null;
  if (!pickMeta) { await doLookup(false); if (!pickMeta) return; }
  if (pickMeta.kdf === 3 && !legacyKey) {
    msg.className = "msg err";
    lastPickStatus = { key: "err_strong_need_link", err: true };
    msg.textContent = t("err_strong_need_link");
    return;
  }
  if (pickMeta.kdf === 0 && !legacyKey) {
    msg.className = "msg err";
    lastPickStatus = { key: "legacy_note", err: true };
    msg.textContent = t("legacy_note");
    return;
  }
  $("btnFetch").disabled = true;
  msg.textContent = t("fetching_plain");
  try {
    if (pickMeta.v3) {
      const key = await deriveKeyArgon2(pickMeta.kdf === 3 ? pickMeta.code + "." + legacyKey : pickMeta.code);
      const ur = await fetch("/api/fetch/" + pickMeta.code + "/urls");
      const uj = ur.ok ? await ur.json() : null;
      if (!uj || !uj.direct) throw new Error(ur.status === 404 ? t("err_not_found") : "direct urls unavailable");
      const fbUrls = uj.fallback_urls || [];
      const totalCt = uj.sizes.reduce((a, b) => a + b, 0);
      const LARGE_THRESHOLD = 200 * 1024 * 1024;
      if (totalCt > LARGE_THRESHOLD) {
        // Pre-warm Service Worker during chunk-0 peek so native browser streaming is ready.
        const swWarm = ensureSW();
        const peeks = [];
        for (let i = 0; i < uj.urls.length; i++) {
          msg.textContent = t("peeking_files", { pct: Math.round((i / uj.urls.length) * 100) });
          peeks.push(await v3PeekFile(uj.urls[i], fbUrls[i] || "", uj.sizes[i], key));
        }
        await swWarm;
        const box = $("fileList"); box.innerHTML = "";
        const burnCode = pickMeta.burn ? pickMeta.code : null;
        const doneFlags = new Array(peeks.length).fill(false);
        const rows = [];
        let batchBusy = false;

        async function downloadOne(pk, idx, allowPicker) {
          const row = rows[idx];
          const btn = row._btn;
          const fname = safeFileName(pk.header.name);
          btn.disabled = true;
          btn.textContent = "0%";
          if (row._bar) row._bar.style.width = "0%";
          msg.className = "msg";
          msg.textContent = "";
          lastPickStatus = null;
          try {
            // Primary path: Service Worker native browser download (straight to Downloads,
            // real filename & extension, ~32MB RAM, zero folder-picker system-file errors!).
            const swSink = await swStartDownload(fname, pk.plainSize, pk.header.type);
            let res;
            const onFileProg = frac => {
              const pct = frac >= 1 ? 100 : Math.min(99, Math.floor(frac * 100));
              btn.textContent = pct + "%";
              if (row._bar) row._bar.style.width = (Math.min(1, frac) * 100).toFixed(1) + "%";
            };
            if (swSink) {
              res = await v3StreamToSW(pk, key, swSink, onFileProg);
            } else {
              // Fallback when SW unavailable (e.g. private browsing): single-file picker or Blob
              let handle = null;
              if (allowPicker && window.showSaveFilePicker) {
                try {
                  handle = await showSaveFilePicker(savePickerOpts(pk.header.name, pk.header.type));
                } catch (e) {
                  if (e && e.name === "AbortError") {
                    btn.disabled = false; btn.textContent = t("download_btn");
                    return "aborted";
                  }
                  handle = null;
                }
              }
              res = await v3StreamDownload(pk, key, handle, onFileProg);
              if (!res.streamed) saveBlob(fname, res.blob);
            }
            if (row._bar) row._bar.style.width = "100%";
            btn.textContent = t("saved_btn");
            btn.disabled = false;
            doneFlags[idx] = true;
            if (burnCode && doneFlags.every(Boolean)) {
              postJSON("/api/fetch/" + burnCode + "/burned", {}).catch(() => {});
            }
            return "ok";
          } catch (err) {
            btn.disabled = false;
            btn.textContent = t("download_btn");
            if (err && err.name === "AbortError") return "aborted";
            msg.className = "msg err";
            msg.textContent = err && err.userMsg ? err.message : t("fetch_failed", { msg: (err && (err.message || err.name)) || String(err) });
            return "error";
          }
        }

        peeks.forEach((pk, idx) => {
          const row = makeFileRow(pk.header.name, pk.plainSize, async () => {
            if (batchBusy) return;
            await downloadOne(pk, idx, true);
          }, true);
          rows.push(row);
          box.appendChild(row);
        });

        if (peeks.length > 1) {
          const all = document.createElement("button");
          all.className = "btn block"; all.style.marginTop = "10px";
          all.textContent = t("download_all");
          all.onclick = async () => {
            if (batchBusy) return;
            batchBusy = true;
            all.disabled = true;
            const swReady = !!(await ensureSW());
            const queue = peeks.map((_, i) => i).filter(i => !doneFlags[i]);
            let anyError = false;
            try {
              if (swReady) {
                // Stream up to 2 files concurrently directly to native Downloads manager
                const concurrency = Math.min(2, queue.length);
                let qPos = 0;
                async function batchWorker() {
                  while (qPos < queue.length) {
                    const idx = queue[qPos++];
                    const st = await downloadOne(peeks[idx], idx, false);
                    if (st === "error") anyError = true;
                  }
                }
                await Promise.all(Array.from({ length: concurrency }, batchWorker));
              } else {
                for (const idx of queue) {
                  const st = await downloadOne(peeks[idx], idx, false);
                  if (st === "error") { anyError = true; break; }
                  await new Promise(r => setTimeout(r, 700));
                }
              }
              if (!anyError && doneFlags.every(Boolean)) {
                msg.className = "msg ok";
                lastPickStatus = { key: "saved_all", vars: { n: peeks.length } };
                msg.textContent = t("saved_all", { n: peeks.length });
              }
            } finally {
              batchBusy = false;
              all.disabled = doneFlags.every(Boolean);
            }
          };
          box.appendChild(all);
        }

        box.style.display = "";
        box.scrollIntoView({ behavior: "smooth", block: "center" });
        msg.className = "msg ok";
        const readyKey = peeks.length > 1 ? "large_click_fetch" : "large_click_fetch_single";
        lastPickStatus = { key: readyKey };
        msg.textContent = t(readyKey);
        if (pickMeta.burn) { $("btnFetch").style.display = "none"; pickMeta = null; }
        $("btnFetch").disabled = false;
        return;
      }
      const entries = [];
      for (let i = 0; i < uj.urls.length; i++) {
        msg.textContent = t("fetching", { pct: Math.round(i / uj.urls.length * 100) });
        const got = await v3DownloadFile(uj.urls[i], fbUrls[i] || "", uj.sizes[i], key, frac => {
          msg.textContent = t("fetching", { pct: Math.round((i + frac) / uj.urls.length * 100) });
        });
        entries.push(got);
      }
      if (entries.length === 1) {
        const en = entries[0];
        showSingleFile(en.header.name, en.blob.size, () => saveBlob(en.header.name, en.blob));
        saveBlob(en.header.name, en.blob);
        msg.className = "msg ok";
        lastPickStatus = { key: "downloaded", vars: { name: en.header.name || "" } };
        msg.textContent = t("downloaded", { name: en.header.name || "" });
      } else {
        const box = $("fileList"); box.innerHTML = "";
        entries.forEach(en => {
          box.appendChild(makeFileRow(en.header.name, en.blob.size, () => saveBlob(en.header.name, en.blob)));
        });
        const all = document.createElement("button");
        all.className = "btn block"; all.style.marginTop = "8px";
        all.textContent = t("download_all");
        all.onclick = async () => {
          all.disabled = true;
          for (const en of entries) {
            saveBlob(en.header.name, en.blob);
            await new Promise(r => setTimeout(r, 700));
          }
          all.disabled = false;
        };
        box.appendChild(all);
        box.style.display = ""; box.scrollIntoView({ behavior: "smooth", block: "center" });
        msg.className = "msg ok";
        lastPickStatus = { key: "bundle_ready", vars: { n: entries.length } };
        msg.textContent = t("bundle_ready", { n: entries.length });
      }
      if (pickMeta.burn) {
        postJSON("/api/fetch/" + pickMeta.code + "/burned", {}).catch(() => {});
        $("btnFetch").style.display = "none"; pickMeta = null;
      }
      $("btnFetch").disabled = false;
      return;
    }
    const blob = await fetchCipher(pickMeta, frac => { msg.textContent = t("fetching", { pct: Math.round(frac * 100) }); });
    msg.textContent = t("decrypting");
    let plain;
    try {
      if (pickMeta.kdf === 2 || pickMeta.kdf === 3) {
        const key = await deriveKeyArgon2(pickMeta.kdf === 3 ? pickMeta.code + "." + legacyKey : pickMeta.code);
        plain = await decryptWithKey(key, blob);
      } else if (pickMeta.kdf === 1) {
        const key = await deriveKeyFromCode(pickMeta.code);
        plain = await decryptWithKey(key, blob);
      } else if (legacyKey) {
        plain = await decryptBytes(blob, legacyKey);
      } else {
        msg.className = "msg err";
        lastPickStatus = { key: "legacy_note", err: true };
        msg.textContent = t("legacy_note");
        $("btnFetch").disabled = false;
        return;
      }
    } catch (e) {
      msg.className = "msg err";
      lastPickStatus = { key: "decrypt_failed", err: true };
      msg.textContent = t("decrypt_failed");
      $("btnFetch").disabled = false;
      return;
    }
    if (pickMeta.kind === "file") {
      const { header, bytes } = unpackFile(plain);
      const entries = (header.bundle || header.name === "files.zip") ? parseStoredZip(bytes) : null;
      if (entries && entries.length > 1) {
        showFileList(entries, bytes);
        msg.className = "msg ok"; lastPickStatus = { key: "bundle_ready", vars: { n: entries.length } }; msg.textContent = t("bundle_ready", { n: entries.length });
      } else {
        const single = entries && entries.length === 1 ? entries[0] : null;
        if (single) {
          showSingleFile(single.name, single.data.length, () => saveBytes(single.name, single.data));
          saveBytes(single.name, single.data);
          msg.className = "msg ok"; lastPickStatus = { key: "downloaded", vars: { name: single.name || "" } }; msg.textContent = t("downloaded", { name: single.name || "" });
        } else {
          showSingleFile(header.name || "download", bytes.length, () => saveBytes(header.name || "download", bytes, header.type));
          saveBytes(header.name || "download", bytes, header.type);
          msg.className = "msg ok"; lastPickStatus = { key: "downloaded", vars: { name: header.name || "" } }; msg.textContent = t("downloaded", { name: header.name || "" });
        }
      }
    } else {
      $("textOut").value = new TextDecoder().decode(plain);
      $("textOut").style.display = "block";
      $("textOutBtns").style.display = "";
      msg.className = "msg ok"; lastPickStatus = { key: "decrypted_text" }; msg.textContent = t("decrypted_text");
    }
    if (pickMeta.burn) { $("btnFetch").style.display = "none"; pickMeta = null; }
  } catch (e) {
    msg.className = "msg err";
    msg.textContent = e && e.userMsg ? e.message : t("fetch_failed", { msg: (e && (e.message || e.name)) || String(e) });
  }
  $("btnFetch").disabled = false;
}
$("btnFetch").onclick = doFetch;

/* donate modal & image zoom (CSP-safe: no inline onclick) */
document.body.appendChild($("donateModal")); document.body.appendChild($("donateBtn"));
$("donateBtn").onclick = () => { $("donateModal").style.display = "flex"; };
$("donateClose").onclick = () => { $("donateModal").style.display = "none"; };
$("donateModal").onclick = e => { if (e.target === $("donateModal")) $("donateModal").style.display = "none"; };
[$("donateWechatImg"), $("donateAlipayImg")].forEach(img => {
  if (img) img.addEventListener("click", () => { if (img.src) window.open(img.src, "_blank", "noopener"); });
});

/* boot: load language pack, config, WeChat banner, URL hash */
async function init() {
  const reveal = setTimeout(() => document.body.classList.remove("i18n-pending"), 400);
  try {
    await Promise.all([loadDict(lang), lang === "zh-CN" ? Promise.resolve() : loadDict("en")]);
  } finally {
    clearTimeout(reveal);
    applyLang();
    document.body.classList.remove("i18n-pending");
  }

  if (isMobileInAppBrowser()) {
    const bar = document.createElement("div");
    bar.id = "wechatBanner";
    bar.style.cssText = "position:fixed;top:0;left:0;right:0;z-index:9999;background:#d6336c;color:#fff;padding:14px 16px;font-size:16px;line-height:1.5;text-align:center;font-weight:600";
    bar.textContent = t("wechat_banner");
    document.body.appendChild(bar);
    document.body.style.paddingTop = "64px";
  }

  fetch("/api/config").then(r => r.json()).then(cfg => {
    if (cfg.max_file_bytes) maxFileBytes = cfg.max_file_bytes;
    if (cfg.max_single_bytes) maxSingleBytes = cfg.max_single_bytes;
    if (cfg.max_files) maxFiles = cfg.max_files;
    renderSizeHint();
    if (cfg.max_text_chars != null) maxTextChars = cfg.max_text_chars;
    if (cfg.turnstile_site_key) setupTurnstile(cfg.turnstile_site_key, cfg.turnstile_appearance);
    if (cfg.donate_wechat_qr || cfg.donate_alipay_qr) {
      $("donateBtn").style.display = "";
      if (cfg.donate_wechat_qr) { $("donateWechat").style.display = ""; $("donateWechatImg").src = cfg.donate_wechat_qr; }
      if (cfg.donate_alipay_qr) { $("donateAlipay").style.display = ""; $("donateAlipayImg").src = cfg.donate_alipay_qr; }
    }
    if (cfg.uploads_enabled === false) {
      $("btnSend").disabled = true;
      $("sendMsg").className = "msg err";
      $("sendMsg").textContent = t("uploads_paused");
    }
  }).catch(() => {});

  ensureSW();
  parseFragment();
}
init();
