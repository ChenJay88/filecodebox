"use strict";
const $ = id => document.getElementById(id);
const I18N_VER = "4";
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
function showTab(pick) {
  $("tabSend").classList.toggle("active", !pick);
  $("tabPick").classList.toggle("active", pick);
  $("panelSend").style.display = pick ? "none" : "";
  $("panelPick").style.display = pick ? "" : "none";
}
$("tabSend").onclick = () => showTab(false);
$("tabPick").onclick = () => showTab(true);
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
async function copyTextSafe(text, el) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    try { await navigator.clipboard.writeText(text); return true; } catch (e) {}
  }
  if (el && el.select) {
    try { el.focus(); el.select(); if (document.execCommand("copy")) return true; } catch (e) {}
  }
  return false;
}
document.querySelectorAll("[data-copy]").forEach(btn => {
  btn.onclick = async () => {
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
async function v3DownloadFile(url, ctSize, key, onProgress) {
  const n = Math.max(1, Math.ceil((ctSize - 12) / (V3_CHUNK + 16)));
  const headResp = await fetch(url, { headers: { Range: "bytes=0-11" } });
  if (!headResp.ok) throw new Error("HTTP " + headResp.status);
  const baseIv = new Uint8Array(await headResp.arrayBuffer());
  async function fetchChunk(i) {
    const start = i === 0 ? 12 : 12 + (V3_CHUNK - 12 + 16) + (i - 1) * (V3_CHUNK + 16);
    const end = Math.min(ctSize - 1, start + (i === 0 ? V3_CHUNK - 12 + 16 : V3_CHUNK + 16) - 1);
    let lastErr = null;
    for (let tt = 0; tt < 3; tt++) {
      try {
        const r = await fetch(url, { headers: { Range: "bytes=" + start + "-" + end } });
        if (r.status !== 206 && !(i === 0 && r.status === 200)) throw new Error("range HTTP " + r.status);
        let ct = new Uint8Array(await r.arrayBuffer());
        if (r.status === 200) ct = ct.subarray(start, end + 1);
        return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: v3Iv(baseIv, i) }, key, ct));
      } catch (err) { lastErr = err; await new Promise(r => setTimeout(r, 600 * (tt + 1))); }
    }
    throw lastErr || new Error("v3 download failed");
  }
  const first = await fetchChunk(0);
  const hlen = new DataView(first.buffer, first.byteOffset).getUint32(0, false);
  const header = JSON.parse(new TextDecoder().decode(first.slice(4, 4 + hlen)));
  const headLen = 4 + hlen;
  let doneBytes = first.length + 16;
  onProgress(Math.min(1, doneBytes / ctSize));
  let writable = null;
  if (ctSize > 200 * 1024 * 1024 && window._saveHandle) {
    try { writable = await window._saveHandle.createWritable(); window._saveHandle = (window._saveHandles || []).shift() || null; }
    catch (e) { writable = null; }
  }
  if (!writable && ctSize > 200 * 1024 * 1024 && window.showSaveFilePicker) {
    try {
      const fh = await showSaveFilePicker({ suggestedName: header.name || "download" });
      writable = await fh.createWritable();
    } catch (e) { writable = null; }
  }
  const plainParts = writable ? null : new Array(n);
  if (writable) {
    await writable.write({ type: "write", position: 0, data: first.slice(headLen) });
  } else {
    plainParts[0] = first.slice(headLen);
  }
  let next = 1;
  async function worker() {
    while (true) {
      const i = next++; if (i >= n) return;
      const plain = await fetchChunk(i);
      if (writable) {
        const plainOffset = (V3_CHUNK - 12) + (i - 1) * V3_CHUNK;
        await writable.write({ type: "write", position: plainOffset - headLen, data: plain });
      } else {
        plainParts[i] = plain;
      }
      doneBytes += plain.length + 16;
      onProgress(Math.min(1, doneBytes / ctSize));
    }
  }
  try {
    await Promise.all(Array.from({ length: Math.min(8, Math.max(1, n - 1)) }, worker));
  } catch (e) {
    if (writable) { try { await writable.abort(); } catch (_) {} }
    throw e;
  }
  if (writable) {
    await writable.close();
    return { header, blob: null, streamed: true, size: ctSize };
  }
  return { header, blob: new Blob(plainParts, { type: header.type || "application/octet-stream" }) };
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
    const copied = await copyTextSafe(shareStr);
    msg.className = "msg ok";
    lastSendStatusKey = copied ? (done.secret ? "auto_copied_strong" : "auto_copied") : "copy_manual";
    msg.textContent = t(lastSendStatusKey);
    $("sendResult").scrollIntoView({ behavior: "smooth", block: "center" });
  } catch (e) {
    msg.className = "msg err"; msg.textContent = e.message;
  }
  $("btnSend").disabled = false;
  $("progWrap").style.display = "none"; $("progBar").style.width = "0";
};
function resetSend() {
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
function makeFileRow(name, size, onDownload) {
  const row = document.createElement("div");
  row.className = "file-row";
  const info = document.createElement("div");
  info.className = "file-info";
  const nameEl = document.createElement("div");
  nameEl.className = "file-name"; nameEl.textContent = name || "download";
  const sizeEl = document.createElement("div");
  sizeEl.className = "file-size"; sizeEl.textContent = fmtSize(size);
  info.appendChild(nameEl); info.appendChild(sizeEl);
  const btn = document.createElement("button");
  btn.className = "btn download-btn"; btn.type = "button";
  btn.textContent = t("download_btn");
  btn.setAttribute("aria-label", t("download_btn") + " " + (name || ""));
  btn.onclick = onDownload;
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
    // Large single v3 file on browsers with File System Access API: pause for one click
    // so showSaveFilePicker gets a user gesture and streams straight to disk.
    if (pickMeta.v3 && pickMeta.size > 200 * 1024 * 1024 && window.showSaveFilePicker) {
      $("btnFetch").style.display = "";
      msg.className = "msg ok";
      lastPickStatus = { key: "large_click_fetch" };
      msg.textContent = t("large_click_fetch");
      $("btnFetch").scrollIntoView({ behavior: "smooth", block: "center" });
    } else {
      doFetch();
    }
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
  if (/MicroMessenger|QQ\//i.test(navigator.userAgent) && /Android|iPhone|iPad|Mobile/i.test(navigator.userAgent) && pickMeta && pickMeta.kind === "file") {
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
      const entries = [];
      const box0 = $("fileList"); box0.innerHTML = ""; box0.style.display = "";
      const rows = uj.urls.map((u, i) => {
        const row = makeFileRow("文件 " + (i + 1), uj.sizes[i], () => {});
        row.querySelector(".download-btn").textContent = "0%";
        const bar = document.createElement("div");
        bar.style.cssText = "height:8px;background:#eee;border-radius:4px;margin-top:6px;overflow:hidden";
        bar.innerHTML = '<div style="height:100%;width:0%;background:#ff5c8a;transition:width .3s"></div>';
        row.querySelector(".file-info").appendChild(bar);
        row._bar = bar.firstChild;
        row.querySelector(".download-btn").disabled = true;
        box0.appendChild(row);
        return row;
      });
      for (let i = 0; i < uj.urls.length; i++) {
        const got = await v3DownloadFile(uj.urls[i], uj.sizes[i], key, frac => {
          rows[i].querySelector(".download-btn").textContent = Math.round(frac * 100) + "%";
          if (rows[i]._bar) rows[i]._bar.style.width = Math.round(frac * 100) + "%";
          msg.textContent = t("fetching", { pct: Math.round((i + frac) / uj.urls.length * 100) });
        });
        rows[i].querySelector(".file-name").textContent = got.header.name || "download";
        rows[i].querySelector(".download-btn").textContent = got.streamed ? "已保存" : t("download_btn");
        rows[i].querySelector(".download-btn").disabled = !!got.streamed;
        if (!got.streamed) rows[i].querySelector(".download-btn").onclick = () => saveBlob(got.header.name, got.blob);
        entries.push(got);
      }
      if (entries.length === 1) {
        const en = entries[0];
        if (en.streamed) {
          showSingleFile(en.header.name, en.size, () => {});
          msg.className = "msg ok";
          lastPickStatus = { key: "saved_file", vars: { name: en.header.name || "" } };
          msg.textContent = t("saved_file", { name: en.header.name || "" });
        } else {
          showSingleFile(en.header.name, en.blob.size, () => saveBlob(en.header.name, en.blob));
          saveBlob(en.header.name, en.blob);
          msg.className = "msg ok";
          lastPickStatus = { key: "downloaded", vars: { name: en.header.name || "" } };
          msg.textContent = t("downloaded", { name: en.header.name || "" });
        }
      } else {
        const box = $("fileList");
        const all = document.createElement("button");
        all.className = "btn block"; all.style.marginTop = "8px";
        all.textContent = t("download_all");
        all.onclick = async () => {
          all.disabled = true;
          for (const en of entries) {
            if (!en.streamed) saveBlob(en.header.name, en.blob);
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
    msg.className = "msg err"; msg.textContent = t("fetch_failed", { msg: (e.name ? e.name + ": " : "") + (e.message || String(e)) });
  }
  $("btnFetch").disabled = false;
}
$("btnFetch").onclick = async () => {
  window._saveHandle = null; window._saveHandles = [];
  if (pickMeta && pickMeta.v3 && pickMeta.size > 200 * 1024 * 1024) {
    try {
      if (window.showSaveFilePicker) {
        for (let i = 0; i < (pickMeta.file_count || 1); i++) {
          window._saveHandles.push(await showSaveFilePicker({ suggestedName: "download" + (i ? "-" + (i + 1) : "") }));
        }
        window._saveHandle = window._saveHandles.shift();
      }
    } catch (e) {
      if (e && e.name === "AbortError") return;
    }
  }
  doFetch();
};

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

  if (/MicroMessenger|QQ\//i.test(navigator.userAgent) && /Android|iPhone|iPad|Mobile/i.test(navigator.userAgent)) {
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

  parseFragment();
}
init();
