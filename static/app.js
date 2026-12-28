"use strict";
const $ = id => document.getElementById(id);
const I18N_VER = "27";
const SUPPORTED_LANGS = ["zh-CN", "zh-TW", "en", "ja", "ko"];
const MAX_FILE = 30 * 1024 * 1024 * 1024;
let maxFileBytes = MAX_FILE, maxTextChars = 200000, maxSingleBytes = 10 * 1024 * 1024 * 1024, maxFiles = 30;
let siteConfig = { p2p_enabled: true, collect_enabled: true };

/* ---------- Theme (system / light / dark) ---------- */
const THEME_MODES = ["system", "light", "dark"];
let themeMode = localStorage.getItem("wjkdg-theme") || "system";
if (!THEME_MODES.includes(themeMode)) themeMode = "system";
const darkMq = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
function applyTheme() {
  const isDark = themeMode === "dark" || (themeMode === "system" && darkMq && darkMq.matches);
  document.documentElement.dataset.theme = isDark ? "dark" : "light";
  const meta = $("metaThemeColor");
  if (meta) meta.setAttribute("content", isDark ? "#14161D" : "#FFFBF0");
  const btn = $("themeBtn");
  if (btn) {
    const icon = themeMode === "dark" ? "🌙 " : (themeMode === "light" ? "☀️ " : "🌓 ");
    btn.textContent = icon + t("theme_" + themeMode);
  }
}
if (darkMq && darkMq.addEventListener) {
  darkMq.addEventListener("change", () => { if (themeMode === "system") applyTheme(); });
}
$("themeBtn").onclick = () => {
  const idx = (THEME_MODES.indexOf(themeMode) + 1) % THEME_MODES.length;
  themeMode = THEME_MODES[idx];
  localStorage.setItem("wjkdg-theme", themeMode);
  applyTheme();
};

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
  let tail = t("out_note_multi");
  if (lastResult.burn) tail = t("out_note_burn");
  else if (lastResult.max_downloads > 0) tail = t("out_note_limit", { n: lastResult.max_downloads });
  $("outNote").textContent = t("out_note", { time: fmtTime(lastResult.expires_at), tail });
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
  applyTheme();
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
  if (window.FCB && window.FCB.onLangApplied) window.FCB.onLangApplied();
}
$("langSel").addEventListener("change", async () => {
  lang = $("langSel").value;
  localStorage.setItem("wjkdg-lang", lang);
  await loadDict(lang);
  applyLang();
});

/* ---------- crypto helpers (v0-v4, with v4 GCM AAD) ---------- */
const CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const TEXT_ENC = new TextEncoder();
const TEXT_DEC = new TextDecoder();

/* crypto.subtle exists only in secure contexts (HTTPS or localhost).
   On LAN HTTP it is undefined and every encrypt/decrypt would die with
   a raw TypeError; fail fast with a clear, localized message instead.
   Called at every central crypto entry point below (key derivation,
   encrypt/decrypt helpers, v3/v4 upload+peek), so all encrypted
   send/pickup/inbox paths are covered before any network traffic. */
function requireSubtle() {
  if (!window.isSecureContext || !window.crypto || !crypto.subtle) {
    throw userError(t("err_insecure_context"));
  }
  return crypto.subtle;
}

function codeLength() {
  const n = parseInt(siteConfig && siteConfig.pickup_code_length, 10);
  return Number.isFinite(n) ? Math.max(6, Math.min(10, n)) : 6;
}
function genCode() {
  const len = codeLength();
  let out = "";
  while (out.length < len) {
    const a = new Uint8Array(16);
    crypto.getRandomValues(a);
    for (const b of a) { if (b < 248 && out.length < len) out += CODE_ALPHABET[b % CODE_ALPHABET.length]; }
  }
  return out;
}
function genSecret() {
  // 54-char alphabet: rejection-sample b < 216 (54*4) for uniform picks.
  // (The old b<220 / b%55 could index past the end and yield "undefined".)
  const A = "ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";
  let o = "";
  while (o.length < 12) {
    for (const b of crypto.getRandomValues(new Uint8Array(24))) {
      if (b < 216 && o.length < 12) o += A[b % A.length];
    }
  }
  return o;
}
async function deriveKeyFromCode(code) {
  requireSubtle();
  const base = await crypto.subtle.importKey("raw", TEXT_ENC.encode(code), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: TEXT_ENC.encode("wjkdg.com:" + code), iterations: 600000, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
let _argonWorker = null, _argonSeq = 0, _argonQueue = Promise.resolve();
function _argonHashMain(code) {
  if (typeof argon2 === "undefined" || typeof WebAssembly === "undefined") {
    throw userError(t("err_insecure_context"));
  }
  return argon2.hash({
    pass: code, salt: "wjkdg.com:" + code,
    time: 3, mem: 65536, hashLen: 32, parallelism: 1,
    type: argon2.ArgonType.Argon2id
  }).then(res => res.hash);
}
function _argonHashWorker(code) {
  return new Promise((resolve, reject) => {
    if (!_argonWorker) _argonWorker = new Worker("/static/crypto-worker.js");
    const id = ++_argonSeq;
    const onMsg = ev => {
      if (!ev.data || ev.data.id !== id) return;
      _argonWorker.removeEventListener("message", onMsg);
      if (ev.data.error) reject(new Error(ev.data.error));
      else resolve(new Uint8Array(ev.data.hash));
    };
    _argonWorker.addEventListener("message", onMsg);
    _argonWorker.onerror = e => { _argonWorker = null; reject(e); };
    _argonWorker.postMessage({ id, code });
  });
}
async function deriveKeyArgon2(code) {
  requireSubtle();
  // Serialize derivations (one 64MiB Argon2 at a time), in a Worker when
  // available; fall back to main thread only if the worker cannot start.
  const run = async () => {
    let hash;
    try { hash = await _argonHashWorker(code); }
    catch (_) { hash = await _argonHashMain(code); }
    return crypto.subtle.importKey("raw", hash, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  };
  const result = _argonQueue.then(run, run);
  _argonQueue = result.catch(() => {});
  return result;
}
async function encryptWithKey(key, plain) {
  requireSubtle();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain));
  const blob = new Uint8Array(iv.length + ct.length);
  blob.set(iv); blob.set(ct, iv.length);
  return blob;
}
async function decryptWithKey(key, blob) {
  requireSubtle();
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
  requireSubtle();
  const raw = b64urlDecode(keyB64);
  const key = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["decrypt"]);
  return decryptWithKey(key, blob);
}
function packFile(headerObj, fileBytes) {
  const header = TEXT_ENC.encode(JSON.stringify(headerObj));
  const out = new Uint8Array(4 + header.length + fileBytes.length);
  new DataView(out.buffer).setUint32(0, header.length, false);
  out.set(header, 4);
  out.set(fileBytes, 4 + header.length);
  return out;
}
function unpackFile(plain) {
  const n = new DataView(plain.buffer, plain.byteOffset).getUint32(0, false);
  const header = JSON.parse(TEXT_DEC.decode(plain.slice(4, 4 + n)));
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
  rate_limited: "err_rate_limited",
  ip_bytes_limited: "err_ip_bytes",
  captcha_required: "err_captcha",
  captcha_failed: "err_captcha",
  storage_error: "err_storage_error",
  bad_code: "err_bad_code"
};

/* ---------- Top Tabs (Send / Pick / P2P / Collect) ---------- */
const TAB_MAP = {
  send: ["tabSend", "panelSend"],
  pick: ["tabPick", "panelPick"],
  p2p: ["tabP2p", "panelP2p"],
  collect: ["tabCollect", "panelCollect"],
  inbox: ["tabInbox", "panelInbox"]
};
function switchMainTab(name) {
  // The inbox view borrows the Turnstile box; return it to its home
  // (above the send panel) when leaving the inbox tab.
  const tsBox = $("turnstileBox");
  if (tsBox && name !== "inbox" && tsBox.parentElement && tsBox.parentElement.id === "panelInbox") {
    const send = $("panelSend");
    if (send && send.parentElement) send.parentElement.insertBefore(tsBox, send);
  }
  Object.keys(TAB_MAP).forEach(k => {
    const [tid, pid] = TAB_MAP[k];
    if ($(tid)) $(tid).classList.toggle("active", k === name);
    if ($(pid)) $(pid).style.display = k === name ? "" : "none";
  });
}
function showTab(pick) { switchMainTab(pick ? "pick" : "send"); }
$("tabSend").onclick = () => switchMainTab("send");
$("tabPick").onclick = () => switchMainTab("pick");
$("tabP2p").onclick = () => switchMainTab("p2p");
$("tabCollect").onclick = () => switchMainTab("collect");
if ($("tabInbox")) $("tabInbox").onclick = () => switchMainTab("inbox");
$("btnReplySend").onclick = () => { history.replaceState(null, "", location.pathname); switchMainTab("send"); window.scrollTo({ top: 0, behavior: "smooth" }); };

/* sync burn checkbox and max_downloads select */
$("chkBurn").addEventListener("change", () => {
  if ($("chkBurn").checked) $("selMaxDl").value = "1";
  else if ($("selMaxDl").value === "1") $("selMaxDl").value = "0";
});
$("selMaxDl").addEventListener("change", () => {
  $("chkBurn").checked = $("selMaxDl").value === "1";
});

/* send mode */
let mode = "file";
function setSendMode(m) {
  mode = m;
  $("segFile").classList.toggle("active", m === "file");
  $("segText").classList.toggle("active", m === "text");
  $("fileBox").style.display = m === "file" ? "" : "none";
  $("textBox").style.display = m === "text" ? "" : "none";
}
$("segFile").onclick = () => setSendMode("file");
$("segText").onclick = () => setSendMode("text");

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

/* copy buttons with fallback */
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
  try {
    const ta = document.createElement("textarea");
    ta.value = text; ta.setAttribute("readonly", "");
    ta.style.cssText = "position:fixed;left:-9999px;top:0;opacity:0";
    document.body.appendChild(ta); ta.focus(); ta.select();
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
      clearPendingAutoCopy(); return;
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
    if (el && el.select) el.select();
    const ok = await copyTextSafe(el ? el.value : "", el);
    const labelKey = id === "textOut" ? "copy_text" : "copy_link";
    if (ok) {
      btn.textContent = t("copied");
      setTimeout(() => { btn.textContent = t(labelKey); }, 1200);
    } else {
      const msgEl = id === "outLink" ? $("sendMsg") : $("pickMsg");
      if (msgEl) { msgEl.className = "msg err"; msgEl.textContent = t("copy_failed"); }
    }
  };
});

/* footer QQ group: click copies the group number */
const qqGroupBtn = $("qqGroupBtn");
if (qqGroupBtn) {
  qqGroupBtn.onclick = async () => {
    const num = qqGroupBtn.getAttribute("data-qq-group") || "";
    const span = qqGroupBtn.querySelector("[data-i18n]");
    const ok = await copyTextSafe(num);
    if (span) {
      span.textContent = ok ? t("copied") : num;
      setTimeout(() => { span.textContent = t("footer_qq"); }, 1400);
    }
  };
}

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
  if (window._uploadTicket) return { cf_turnstile_response: "", upload_ticket: window._uploadTicket };
  return { cf_turnstile_response: turnstileToken, upload_ticket: "" };
}
/* H3: mirror the multipart form fields into headers so the server can
   validate Turnstile/ticket BEFORE parsing the (potentially huge) body.
   Form fields are kept for compatibility. Only for requests that carry
   these fields: the upload ticket is single-use, so part uploads (which
   authenticate via the upload session id) must NOT send it. */
function authHeaders(auth) {
  const h = {};
  if (auth && auth.cf_turnstile_response) h["X-Turnstile-Response"] = auth.cf_turnstile_response;
  if (auth && auth.upload_ticket) h["X-Upload-Ticket"] = auth.upload_ticket;
  return h;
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

/* ---------- JSON / XHR upload primitives ---------- */
const CHUNK_SIZE = 4 * 1024 * 1024, UP_PARALLEL = 6, STALL_MS = 20000;
function jitterBackoff(attempt) {
  const base = Math.min(4000, 300 * Math.pow(2, attempt));
  return Math.round(base * (0.7 + Math.random() * 0.6));
}
function fmtSpeed(bps) {
  if (!bps || !isFinite(bps) || bps <= 0) return "";
  if (bps < 1024 * 1024) return Math.round(bps / 1024) + " KB/s";
  return (bps / 1048576).toFixed(bps >= 104857600 ? 0 : 1) + " MB/s";
}
function makeSpeedMeter() {
  let lastT = performance.now(), lastB = 0, ema = 0;
  return function sample(bytes) {
    const now = performance.now();
    const dt = (now - lastT) / 1000;
    if (dt >= 0.25 && bytes >= lastB) {
      const inst = (bytes - lastB) / dt;
      ema = ema > 0 ? ema * 0.65 + inst * 0.35 : inst;
      lastT = now; lastB = bytes;
    }
    return ema;
  };
}

function postJSON(url, obj) {
  return fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(obj) })
    .then(async r => {
      const j = await r.json().catch(() => null);
      if (j && j.upload_ticket) {
        window._uploadTicket = j.upload_ticket;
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
    xhr.timeout = 180000;
    let stallTimer = null;
    const armStall = () => {
      if (stallTimer) clearTimeout(stallTimer);
      stallTimer = setTimeout(() => { try { xhr.abort(); } catch (_) {} reject(new Error("part stalled")); }, STALL_MS);
    };
    const clearStall = () => { if (stallTimer) { clearTimeout(stallTimer); stallTimer = null; } };
    armStall();
    xhr.upload.onprogress = e => { armStall(); if (e.lengthComputable) onPartProgress(e.loaded); };
    xhr.onload = () => { clearStall(); xhr.status === 200 ? resolve() : reject(new Error("part HTTP " + xhr.status)); };
    xhr.onerror = () => { clearStall(); reject(new Error("part network error")); };
    xhr.ontimeout = () => { clearStall(); reject(new Error("part timeout")); };
    xhr.send(fd);
  });
}
function sendV3Part(uploadId, fileIndex, partIndex, slice, onPartProgress) {
  return new Promise((resolve, reject) => {
    const fd = new FormData();
    fd.append("upload_id", uploadId);
    fd.append("file_index", String(fileIndex));
    fd.append("part_index", String(partIndex));
    fd.append("chunk", slice, "part.bin");
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/upload/v3/part");
    xhr.timeout = 180000;
    let stallTimer = null;
    const armStall = () => {
      if (stallTimer) clearTimeout(stallTimer);
      stallTimer = setTimeout(() => { try { xhr.abort(); } catch (_) {} reject(new Error("v3 part stalled")); }, STALL_MS);
    };
    const clearStall = () => { if (stallTimer) { clearTimeout(stallTimer); stallTimer = null; } };
    armStall();
    xhr.upload.onprogress = e => { armStall(); if (e.lengthComputable) onPartProgress(e.loaded); };
    xhr.onload = () => { clearStall(); xhr.status === 200 ? resolve() : reject(new Error("v3 part HTTP " + xhr.status)); };
    xhr.onerror = () => { clearStall(); reject(new Error("v3 part network error")); };
    xhr.ontimeout = () => { clearStall(); reject(new Error("v3 part timeout")); };
    xhr.send(fd);
  });
}
function putDirect(url, slice, onPartProgress, cacheControl) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("PUT", url); xhr.timeout = 180000;
    // Signed into the presigned URL for burn/text/inbox objects; the
    // header must match exactly or storage rejects the PUT.
    if (cacheControl) xhr.setRequestHeader("Cache-Control", cacheControl);
    let stallTimer = null;
    const armStall = () => {
      if (stallTimer) clearTimeout(stallTimer);
      stallTimer = setTimeout(() => { try { xhr.abort(); } catch (_) {} reject(new Error("direct PUT stalled")); }, STALL_MS);
    };
    const clearStall = () => { if (stallTimer) { clearTimeout(stallTimer); stallTimer = null; } };
    armStall();
    xhr.upload.onprogress = e => { armStall(); if (e.lengthComputable) onPartProgress(e.loaded); };
    xhr.onload = () => {
      clearStall();
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(xhr.getResponseHeader("ETag") || xhr.getResponseHeader("etag") || "");
      } else reject(new Error("direct PUT HTTP " + xhr.status));
    };
    xhr.onerror = () => { clearStall(); reject(new Error("direct PUT network/CORS error")); };
    xhr.ontimeout = () => { clearStall(); reject(new Error("direct PUT timeout")); };
    xhr.send(slice);
  });
}

/* Complete-phase status: progress caps at 99% and the UI shows
   "uploaded, generating pickup code…" with elapsed seconds, instead of
   sitting silently at 100% while the server verifies/completes. */
function notifyCompleting() {
  if (window._onCompleting) { try { window._onCompleting(); } catch (_) {} }
}

function currentMaxDownloads() {
  if ($("chkBurn").checked) return 1;
  return parseInt($("selMaxDl").value, 10) || 0;
}

async function directOrChunkedUpload(blobBytes, kind, code, onProgress) {
  const total = blobBytes.length;
  let sessionId = null;
  const maxDl = currentMaxDownloads();
  try {
    const init = await postJSON("/api/upload/direct/init", {
      kind, code, kdf: window._sendKdf || 2,
      expires_in: $("selExp").value,
      ...authFields(),
      burn: $("chkBurn").checked,
      max_downloads: maxDl,
      total_size: total
    });
    if (init.status !== 200) { const e = new Error("init failed"); e.res = init; throw e; }
    if (init.json && init.json.direct) {
      sessionId = init.json.session_id;
      if (!init.json.multipart) {
        await putDirect(init.json.url, new Blob([blobBytes], { type: "application/octet-stream" }), n => onProgress(n / total), init.json.cache_control);
        notifyCompleting();
        const done = await postJSON("/api/upload/direct/complete", { session_id: sessionId });
        if (done.status !== 200) { const e = new Error("complete failed"); e.res = done; throw e; }
        return done.json;
      }
      const urls = init.json.urls, partSize = init.json.part_size, n = urls.length;
      const loaded = new Array(n).fill(0), etags = new Array(n).fill("");
      const speed = makeSpeedMeter();
      const report = () => {
        const sum = loaded.reduce((a, b) => a + b, 0);
        onProgress(Math.min(1, sum / total), speed(sum));
      };
      let next = 0, aborted = false;
      async function worker() {
        while (!aborted) {
          const i = next++; if (i >= n) return;
          const start = i * partSize;
          const slice = new Blob([blobBytes.subarray(start, Math.min(total, start + partSize))], { type: "application/octet-stream" });
          let ok = false, lastErr = null;
          for (let tt = 0; tt < 5 && !ok && !aborted; tt++) {
            try {
              etags[i] = await putDirect(urls[i], slice, bytes => { loaded[i] = Math.min(bytes, slice.size); report(); });
              loaded[i] = slice.size; report(); ok = true;
            } catch (err) {
              lastErr = err; loaded[i] = 0; report();
              if (!aborted) await new Promise(r => setTimeout(r, jitterBackoff(tt)));
            }
          }
          if (!ok) { aborted = true; throw lastErr || new Error("direct part failed"); }
        }
      }
      await Promise.all(Array.from({ length: Math.min(UP_PARALLEL, n) }, worker));
      notifyCompleting();
      const done = await postJSON("/api/upload/direct/complete", { session_id: sessionId, etags });
      if (done.status !== 200) { const e = new Error("complete failed"); e.res = done; throw e; }
      return done.json;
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
    max_downloads: currentMaxDownloads(),
    total_size: total, chunks
  });
  if (init.status !== 200) { const e = new Error("init failed"); e.res = init; throw e; }
  const uploadId = init.json.upload_id;
  const loaded = new Array(chunks).fill(0);
  const speed = makeSpeedMeter();
  const report = () => {
    const sum = loaded.reduce((a, b) => a + b, 0);
    onProgress(Math.min(1, sum / total), speed(sum));
  };
  let next = 0, aborted = false;
  async function worker() {
    while (!aborted) {
      const i = next++; if (i >= chunks) return;
      const start = i * CHUNK_SIZE;
      const slice = new Blob([blobBytes.subarray(start, Math.min(total, start + CHUNK_SIZE))], { type: "application/octet-stream" });
      let ok = false, lastErr = null;
      for (let tt = 0; tt < 5 && !ok && !aborted; tt++) {
        try {
          await sendPart(uploadId, i, slice, n => { loaded[i] = Math.min(n, slice.size); report(); });
          loaded[i] = slice.size; report(); ok = true;
        } catch (err) {
          lastErr = err; loaded[i] = 0; report();
          if (!aborted) await new Promise(r => setTimeout(r, jitterBackoff(tt)));
        }
      }
      if (!ok) {
        aborted = true;
        postJSON("/api/upload/abort", { upload_id: uploadId }).catch(() => {});
        throw lastErr || new Error("chunk upload failed");
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(UP_PARALLEL, chunks) }, worker));
  notifyCompleting();
  const done = await postJSON("/api/upload/complete", { upload_id: uploadId });
  if (done.status !== 200) { const e = new Error("complete failed"); e.res = done; throw e; }
  return done.json;
}

/* ---------- v4 chunk-encrypted streaming (AAD-authenticated, S3 direct + universal server v3!) ---------- */
const V3_CHUNK = 8 * 1024 * 1024, V3_PARALLEL = 6;
function v3PlainSize(f) {
  const header = TEXT_ENC.encode(JSON.stringify({ name: f.name, type: f.type || "application/octet-stream" }));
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
function v4Aad(fi, i, isFinal) {
  return TEXT_ENC.encode("fcb-v4:" + fi + ":" + i + ":" + (isFinal ? "final" : "part"));
}
function gcmParams(baseIv, fi, i, isFinal, cryptoVer) {
  const p = { name: "AES-GCM", iv: v3Iv(baseIv, i) };
  if (cryptoVer >= 4) p.additionalData = v4Aad(fi, i, isFinal);
  return p;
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
    try { parts.push(new Uint8Array(await f.slice(fs, fe).arrayBuffer())); }
    catch (err) { throw userError(t("read_fail", { msg: err.message || String(err) })); }
  }
  const out = new Uint8Array(end - start);
  let off = 0; parts.forEach(x => { out.set(x, off); off += x.length; });
  return out;
}

async function v4DirectUpload(files, code, key, onProgress) {
  requireSubtle();
  const sizes = files.map(v3CtSize);
  const totalCt = sizes.reduce((a, b) => a + b, 0);
  const init = await postJSON("/api/upload/direct3/init", {
    code, kdf: window._sendKdf || 2, crypto_ver: 4,
    expires_in: $("selExp").value,
    ...authFields(),
    burn: $("chkBurn").checked,
    max_downloads: currentMaxDownloads(),
    sizes
  });
  if (init.status !== 200 || !init.json || !init.json.direct) {
    const e = new Error("direct3 unavailable");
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
  const speed = makeSpeedMeter();
  const report = () => {
    const sum = loaded.reduce((a, b) => a + b, 0);
    onProgress(Math.min(1, sum / totalCt), speed(sum));
  };
  let next = 0, aborted = false;
  async function worker() {
    while (!aborted) {
      const ti = next++; if (ti >= tasks.length) return;
      const tk = tasks[ti];
      const info = init.json.files[tk.fi];
      let body;
      try {
        const plain = await v3PlainChunk(tk.f, tk.header, tk.i);
        const ct = new Uint8Array(await crypto.subtle.encrypt(
          gcmParams(tk.baseIv, tk.fi, tk.i, tk.i === tk.n - 1, 4), key, plain
        ));
        if (tk.i === 0) { body = new Uint8Array(12 + ct.length); body.set(tk.baseIv); body.set(ct, 12); }
        else body = ct;
      } catch (err) { aborted = true; throw err; }
      const blob = new Blob([body]);
      let ok = false, lastErr = null;
      for (let tt = 0; tt < 5 && !ok && !aborted; tt++) {
        try {
          if (!info.multipart) {
            await putDirect(info.url, blob, n => { loaded[ti] = Math.min(n, body.length); report(); }, info.cache_control);
          } else {
            etags[tk.fi][tk.i] = await putDirect(info.urls[tk.i], blob, n => { loaded[ti] = Math.min(n, body.length); report(); });
          }
          loaded[ti] = body.length; report(); ok = true;
        } catch (err) {
          if (err && err.userMsg) { aborted = true; throw err; }
          lastErr = err; loaded[ti] = 0; report();
          if (!aborted) await new Promise(r => setTimeout(r, jitterBackoff(tt)));
        }
      }
      if (!ok) { aborted = true; throw lastErr || new Error("v4 direct part failed"); }
    }
  }
  try {
    await Promise.all(Array.from({ length: Math.min(V3_PARALLEL, tasks.length) }, worker));
  } catch (e) {
    aborted = true;
    postJSON("/api/upload/direct3/abort", { session_id: sessionId }).catch(() => {});
    throw e;
  }
  notifyCompleting();
  const done = await postJSON("/api/upload/direct3/complete", { session_id: sessionId, etags });
  if (done.status !== 200) { const e = new Error("direct3 complete failed"); e.res = done; throw e; }
  return done.json;
}

/* Universal server-side streaming v4 E2EE (works on Local / WebDAV / FTP / SFTP, no 500MB limit!) */
async function v4ServerUpload(files, code, key, onProgress) {
  requireSubtle();
  const sizes = files.map(v3CtSize);
  const partCounts = files.map(f => v3Chunks(v3PlainSize(f).total));
  const totalCt = sizes.reduce((a, b) => a + b, 0);
  const init = await postJSON("/api/upload/v3/init", {
    code, kdf: window._sendKdf || 2, crypto_ver: 4,
    expires_in: $("selExp").value,
    ...authFields(),
    burn: $("chkBurn").checked,
    max_downloads: currentMaxDownloads(),
    sizes, parts: partCounts
  });
  if (init.status !== 200) { const e = new Error("v3 server init failed"); e.res = init; throw e; }
  const uploadId = init.json.upload_id;
  const tasks = [];
  files.forEach((f, fi) => {
    const { header, total } = v3PlainSize(f);
    const n = v3Chunks(total);
    const baseIv = crypto.getRandomValues(new Uint8Array(12));
    for (let i = 0; i < n; i++) tasks.push({ f, fi, header, i, n, baseIv });
  });
  const loaded = new Array(tasks.length).fill(0);
  const speed = makeSpeedMeter();
  const report = () => {
    const sum = loaded.reduce((a, b) => a + b, 0);
    onProgress(Math.min(1, sum / totalCt), speed(sum));
  };
  let next = 0, aborted = false;
  async function worker() {
    while (!aborted) {
      const ti = next++; if (ti >= tasks.length) return;
      const tk = tasks[ti];
      let body;
      try {
        const plain = await v3PlainChunk(tk.f, tk.header, tk.i);
        const ct = new Uint8Array(await crypto.subtle.encrypt(
          gcmParams(tk.baseIv, tk.fi, tk.i, tk.i === tk.n - 1, 4), key, plain
        ));
        if (tk.i === 0) { body = new Uint8Array(12 + ct.length); body.set(tk.baseIv); body.set(ct, 12); }
        else body = ct;
      } catch (err) { aborted = true; throw err; }
      const blob = new Blob([body]);
      let ok = false, lastErr = null;
      for (let tt = 0; tt < 5 && !ok && !aborted; tt++) {
        try {
          await sendV3Part(uploadId, tk.fi, tk.i, blob, n => { loaded[ti] = Math.min(n, body.length); report(); });
          loaded[ti] = body.length; report(); ok = true;
        } catch (err) {
          if (err && err.userMsg) { aborted = true; throw err; }
          lastErr = err; loaded[ti] = 0; report();
          if (!aborted) await new Promise(r => setTimeout(r, jitterBackoff(tt)));
        }
      }
      if (!ok) { aborted = true; throw lastErr || new Error("v4 server part failed"); }
    }
  }
  try {
    await Promise.all(Array.from({ length: Math.min(V3_PARALLEL, tasks.length) }, worker));
  } catch (e) {
    aborted = true;
    postJSON("/api/upload/v3/abort", { upload_id: uploadId }).catch(() => {});
    throw e;
  }
  notifyCompleting();
  const done = await postJSON("/api/upload/v3/complete", { upload_id: uploadId });
  if (done.status !== 200) { const e = new Error("v3 server complete failed"); e.res = done; throw e; }
  return done.json;
}

async function v3FetchRange(url, fallbackUrl, start, end, ctSize, onChunkBytes, state) {
  const need = end - start + 1;
  let lastErr = null;
  for (let tt = 0; tt < 5; tt++) {
    const useFb = !!(fallbackUrl && ((state && state.useFallback) || tt >= 1));
    const target = useFb ? fallbackUrl : url;
    const ac = typeof AbortController !== "undefined" ? new AbortController() : null;
    let stallTimer = null;
    const armStall = () => {
      if (stallTimer) clearTimeout(stallTimer);
      stallTimer = setTimeout(() => { if (ac) try { ac.abort(); } catch (_) {} }, 15000);
    };
    const clearStall = () => { if (stallTimer) { clearTimeout(stallTimer); stallTimer = null; } };
    try {
      if (onChunkBytes) onChunkBytes(0);
      armStall();
      const r = await fetch(target, { headers: { Range: "bytes=" + start + "-" + end }, signal: ac ? ac.signal : undefined });
      armStall();
      if (r.status === 206 || (r.status === 200 && ctSize === need)) {
        if (r.body && r.body.getReader && onChunkBytes) {
          const reader = r.body.getReader();
          const out = new Uint8Array(need);
          let off = 0;
          try {
            while (off < need) {
              const { done, value } = await reader.read();
              if (done) break;
              armStall();
              const take = Math.min(value.length, need - off);
              out.set(value.subarray(0, take), off);
              off += take; onChunkBytes(off);
            }
          } catch (readErr) {
            clearStall();
            if (ac) try { ac.abort(); } catch (_) {}
            throw readErr;
          }
          clearStall();
          if (off !== need) throw new Error("short range " + off + "/" + need);
          return out;
        }
        const buf = new Uint8Array(await r.arrayBuffer());
        clearStall();
        if (buf.length !== need) throw new Error("short range " + buf.length + "/" + need);
        if (onChunkBytes) onChunkBytes(need);
        return buf;
      }
      if (r.status === 200) {
        if (start === 0 && r.body && r.body.getReader) {
          const reader = r.body.getReader();
          const out = new Uint8Array(need);
          let off = 0;
          try {
            while (off < need) {
              const { done, value } = await reader.read();
              if (done) break;
              armStall();
              const take = Math.min(value.length, need - off);
              out.set(value.subarray(0, take), off);
              off += take; if (onChunkBytes) onChunkBytes(off);
            }
          } finally {
            clearStall();
            try { await reader.cancel(); } catch (_) {}
            if (ac) try { ac.abort(); } catch (_) {}
          }
          if (off === need) return out;
          throw new Error("short stream " + off + "/" + need);
        }
        clearStall();
        if (ac) try { ac.abort(); } catch (_) {}
        if (r.body && r.body.cancel) { try { await r.body.cancel(); } catch (_) {} }
        if (!useFb && fallbackUrl && state) state.useFallback = true;
        throw new Error("range ignored (HTTP 200)");
      }
      clearStall();
      if (ac) try { ac.abort(); } catch (_) {}
      throw new Error("range HTTP " + r.status);
    } catch (err) {
      clearStall();
      if (ac) try { ac.abort(); } catch (_) {}
      if (onChunkBytes) onChunkBytes(0);
      lastErr = err;
      if (!useFb && fallbackUrl && state) state.useFallback = true;
      await new Promise(r => setTimeout(r, jitterBackoff(tt)));
    }
  }
  throw lastErr || new Error("v3 range failed");
}

async function v3FetchParallelRange(url, fallbackUrl, start, end, ctSize, onChunkBytes, state, splits) {
  const need = end - start + 1;
  const k = Math.min(splits || 4, Math.floor(need / (1024 * 1024)));
  if (k <= 1) return v3FetchRange(url, fallbackUrl, start, end, ctSize, onChunkBytes, state);
  const seg = Math.ceil(need / k);
  const prog = new Array(k).fill(0);
  const report = onChunkBytes ? () => onChunkBytes(prog.reduce((a, b) => a + b, 0)) : null;
  const parts = await Promise.all(Array.from({ length: k }, (_, i) => {
    const s = start + i * seg;
    const e = Math.min(end, s + seg - 1);
    if (s > e) return new Uint8Array(0);
    return v3FetchRange(url, fallbackUrl, s, e, ctSize, report ? n => { prog[i] = n; report(); } : null, state);
  }));
  const out = new Uint8Array(need);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

async function v3PeekFile(url, fallbackUrl, ctSize, key, fileIndex, cryptoVer, onChunkBytes) {
  requireSubtle();
  const n = Math.max(1, Math.ceil(ctSize / (V3_CHUNK + 16)));
  const end0 = Math.min(ctSize - 1, V3_CHUNK + 15);
  const state = { useFallback: false };
  const raw0 = await v3FetchParallelRange(url, fallbackUrl, 0, end0, ctSize, onChunkBytes || null, state, 4);
  if (raw0.length < 28) throw new Error("corrupt chunk 0");
  const baseIv = raw0.slice(0, 12);
  const ct0 = raw0.subarray(12);
  let first;
  try {
    first = new Uint8Array(await crypto.subtle.decrypt(
      gcmParams(baseIv, fileIndex, 0, n === 1, cryptoVer), key, ct0
    ));
  } catch (e) {
    throw userError(t("decrypt_failed"));
  }
  const hlen = new DataView(first.buffer, first.byteOffset).getUint32(0, false);
  const header = JSON.parse(TEXT_DEC.decode(first.slice(4, 4 + hlen)));
  const headLen = 4 + hlen;
  const plainSize = Math.max(0, ctSize - 12 - 16 * n - headLen);
  return { url, fallbackUrl, ctSize, n, baseIv, first, header, headLen, plainSize, fileIndex, cryptoVer };
}

/* ---------- Service Worker native streaming download ---------- */
let swRegPromise = null;
async function ensureSW() {
  if (!("serviceWorker" in navigator)) return null;
  try {
    if (!swRegPromise) {
      swRegPromise = navigator.serviceWorker.register("/sw.js?v=3", { scope: "/" }).catch(() => null);
    }
    const reg = await swRegPromise;
    if (!reg) return null;
    if (navigator.serviceWorker.controller) return navigator.serviceWorker.controller;
    await new Promise(resolve => {
      const timer = setTimeout(resolve, 2500);
      const onCtrl = () => { clearTimeout(timer); navigator.serviceWorker.removeEventListener("controllerchange", onCtrl); resolve(); };
      navigator.serviceWorker.addEventListener("controllerchange", onCtrl);
      if (navigator.serviceWorker.controller) onCtrl();
    });
    return navigator.serviceWorker.controller || null;
  } catch (e) { return null; }
}

async function swStartDownload(filename, size, mime) {
  const sw = await ensureSW();
  if (!sw) return null;
  let id, mc;
  try {
    id = Array.from(crypto.getRandomValues(new Uint8Array(12)), b => b.toString(16).padStart(2, "0")).join("");
    mc = new MessageChannel();
  } catch (_) { return null; }
  let cancelled = false, outstanding = 0, pullWaiters = [], readyResolve = null, startedResolve = null;
  let lastPong = Date.now(), iframe = null, keepalive = null;
  const readyPromise = new Promise((res, rej) => {
    readyResolve = res;
    setTimeout(() => rej(new Error("SW timeout")), 2500);
  });
  const startedPromise = new Promise((res, rej) => {
    startedResolve = res;
    setTimeout(() => rej(new Error("SW start timeout")), 5000);
  });
  function cleanupDom() {
    if (keepalive) { clearInterval(keepalive); keepalive = null; }
    if (iframe) { const f = iframe; iframe = null; setTimeout(() => { try { f.remove(); } catch (_) {} }, 1000); }
  }
  function wakeWaiters(err) {
    const ws = pullWaiters; pullWaiters = [];
    ws.forEach(w => err ? w.rej(err) : w.res());
  }
  function fail(err) {
    if (cancelled) return;
    cancelled = true;
    wakeWaiters(err);
    cleanupDom();
  }
  mc.port1.onmessage = ev => {
    const m = ev.data;
    if (!m) return;
    if (m.type === "ready" && readyResolve) { const r = readyResolve; readyResolve = null; r(); }
    else if (m.type === "started") { lastPong = Date.now(); if (startedResolve) { const r = startedResolve; startedResolve = null; r(); } }
    else if (m.type === "pong") { lastPong = Date.now(); }
    else if (m.type === "pull") { lastPong = Date.now(); outstanding = Math.max(0, outstanding - 1); if (outstanding < 2) wakeWaiters(null); }
    else if (m.type === "cancel" || m.type === "abort") {
      const err = new Error("Download cancelled"); err.name = "AbortError"; fail(err);
    }
  };
  try {
    sw.postMessage({ type: "register", id, filename, size, mime: mime || "application/octet-stream" }, [mc.port2]);
    await readyPromise;
  } catch (e) { try { mc.port1.close(); } catch (_) {} return null; }

  iframe = document.createElement("iframe");
  iframe.style.display = "none";
  iframe.src = "/_dl/" + id + "/" + encodeURIComponent(filename);
  document.body.appendChild(iframe);
  keepalive = setInterval(() => {
    if (cancelled) return;
    try { mc.port1.postMessage({ type: "ping" }); } catch (_) {}
    // Dead-SW watchdog: no pong/pull for 30s while producing => fail the
    // pending write instead of blocking forever on a dead port.
    if (Date.now() - lastPong > 30000) {
      const err = new Error("Download stalled"); err.name = "AbortError"; fail(err);
    }
  }, 10000);
  try { await startedPromise; }
  catch (e) {
    cancelled = true; cleanupDom();
    try { mc.port1.postMessage({ type: "abort", reason: "no_start" }); } catch (_) {}
    try { mc.port1.close(); } catch (_) {}
    return null;
  }
  if (cancelled) return null;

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
      try { mc.port1.postMessage({ type: "end" }); } catch (_) {}
      try { mc.port1.close(); } catch (_) {}
      cleanupDom();
    },
    abort(reason) {
      cancelled = true;
      try { mc.port1.postMessage({ type: "abort", reason: reason || "error" }); } catch (_) {}
      try { mc.port1.close(); } catch (_) {}
      cleanupDom();
    }
  };
}

async function v3StreamToSW(peek, key, swSink, onProgress) {
  const { url, fallbackUrl, ctSize, n, baseIv, first, header, headLen, fileIndex, cryptoVer } = peek;
  const rangeState = { useFallback: false };
  let pushedBytes = first.length + 28, readyBytes = 0;
  const baseBytes = pushedBytes;
  const inFlight = new Map();
  const speed = makeSpeedMeter();
  let maxFrac = 0, lastPaint = 0;
  function reportProgress(force) {
    const now = Date.now();
    if (!force && now - lastPaint < 120) return;
    lastPaint = now;
    let cur = pushedBytes + readyBytes;
    inFlight.forEach(v => { cur += v; });
    const frac = Math.min(0.999, Math.max(maxFrac, cur / ctSize));
    maxFrac = frac;
    onProgress(frac, speed(Math.max(0, cur - baseBytes)));
  }
  await swSink.write(first.slice(headLen));
  reportProgress(true);
  if (n <= 1) { swSink.close(); onProgress(1); return { header, streamed: true, size: peek.plainSize }; }

  const WINDOW = 8;
  const ready = new Map();
  let nextFetch = 1, nextPush = 1, aborted = false, fatalErr = null;
  let windowWaiters = [], pumpRunning = false, pumpPromise = Promise.resolve();
  function wakeWindow() { const ws = windowWaiters; windowWaiters = []; ws.forEach(fn => fn()); }
  function triggerPump() {
    if (pumpRunning || aborted) return pumpPromise;
    pumpRunning = true;
    pumpPromise = (async () => {
      try {
        while (!aborted && ready.has(nextPush)) {
          const chunk = ready.get(nextPush); ready.delete(nextPush);
          const cLen = chunk.length + 16;
          readyBytes = Math.max(0, readyBytes - cLen);
          pushedBytes += cLen; nextPush++; wakeWindow();
          await swSink.write(chunk);
          reportProgress(false);
        }
      } catch (e) { aborted = true; fatalErr = e; wakeWindow(); }
      finally { pumpRunning = false; if (!aborted && ready.has(nextPush)) triggerPump(); }
    })();
    return pumpPromise;
  }
  async function worker() {
    while (!aborted) {
      if (swSink.isCancelled()) { aborted = true; const e = new Error("Download cancelled"); e.name = "AbortError"; fatalErr = e; wakeWindow(); return; }
      if (nextFetch >= n) return;
      if (nextFetch >= nextPush + WINDOW) { await new Promise(res => windowWaiters.push(res)); continue; }
      const i = nextFetch++; if (i >= n) return;
      const start = 12 + (V3_CHUNK - 12 + 16) + (i - 1) * (V3_CHUNK + 16);
      const end = Math.min(ctSize - 1, start + (V3_CHUNK + 16) - 1);
      const ct = await v3FetchRange(url, fallbackUrl, start, end, ctSize, loaded => { inFlight.set(i, loaded); reportProgress(false); }, rangeState);
      inFlight.delete(i);
      if (aborted) return;
      let plain;
      try {
        plain = new Uint8Array(await crypto.subtle.decrypt(gcmParams(baseIv, fileIndex, i, i === n - 1, cryptoVer), key, ct));
      } catch (e) { throw new Error("chunk " + i + " decrypt failed"); }
      if (aborted) return;
      ready.set(i, plain); readyBytes += plain.length + 16; reportProgress(false); triggerPump();
    }
  }
  try {
    await Promise.all(Array.from({ length: Math.min(6, n - 1) }, worker));
    await triggerPump();
    if (fatalErr) throw fatalErr;
    swSink.close(); onProgress(1);
    return { header, streamed: true, size: peek.plainSize };
  } catch (e) {
    aborted = true; wakeWindow();
    swSink.abort((e && e.message) || "error");
    throw e;
  }
}

async function v3StreamDownload(peek, key, saveHandle, onProgress) {
  const { url, fallbackUrl, ctSize, n, baseIv, first, header, headLen, fileIndex, cryptoVer } = peek;
  const rangeState = { useFallback: false };
  let doneBytes = first.length + 28;
  const baseBytes = doneBytes;
  const inFlight = new Map();
  const speed = makeSpeedMeter();
  let maxFrac = 0, lastPaint = 0;
  function reportProgress(force) {
    const now = Date.now();
    if (!force && now - lastPaint < 120) return;
    lastPaint = now;
    let cur = doneBytes; inFlight.forEach(v => { cur += v; });
    const frac = Math.min(0.999, Math.max(maxFrac, cur / ctSize));
    maxFrac = frac; onProgress(frac, speed(Math.max(0, cur - baseBytes)));
  }
  reportProgress(true);
  let writable = saveHandle ? await saveHandle.createWritable() : null;
  let writeChain = Promise.resolve();
  function queueWrite(position, data) {
    writeChain = writeChain.then(() => writable.write({ type: "write", position, data }));
    return writeChain;
  }
  const plainParts = writable ? null : new Array(n);
  if (writable) await queueWrite(0, first.slice(headLen));
  else plainParts[0] = first.slice(headLen);

  const subSplits = n <= 4 ? Math.max(1, Math.min(4, Math.floor(6 / Math.max(1, n - 1)))) : 1;
  async function fetchChunk(i) {
    const start = 12 + (V3_CHUNK - 12 + 16) + (i - 1) * (V3_CHUNK + 16);
    const end = Math.min(ctSize - 1, start + (V3_CHUNK + 16) - 1);
    const ct = await v3FetchParallelRange(url, fallbackUrl, start, end, ctSize, loaded => { inFlight.set(i, loaded); reportProgress(false); }, rangeState, subSplits);
    inFlight.delete(i);
    try {
      return new Uint8Array(await crypto.subtle.decrypt(gcmParams(baseIv, fileIndex, i, i === n - 1, cryptoVer), key, ct));
    } catch (e) { throw new Error("chunk " + i + " decrypt failed"); }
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
      } else plainParts[i] = plain;
      doneBytes += plain.length + 16; reportProgress(false);
    }
  }
  try {
    await Promise.all(Array.from({ length: Math.min(6, Math.max(1, n - 1)) }, worker));
    await writeChain;
  } catch (e) {
    aborted = true;
    if (writable) { try { await writable.abort(); } catch (_) {} }
    throw e;
  }
  if (writable) { await writable.close(); onProgress(1); return { header, blob: null, streamed: true, size: peek.plainSize }; }
  onProgress(1);
  return { header, blob: new Blob(plainParts, { type: header.type || "application/octet-stream" }), size: peek.plainSize };
}

async function v3DownloadFile(url, fallbackUrl, ctSize, key, onProgress, fileIndex, cryptoVer) {
  const speed = makeSpeedMeter();
  const peek = await v3PeekFile(url, fallbackUrl, ctSize, key, fileIndex, cryptoVer, loaded => {
    onProgress(Math.min(0.99, loaded / Math.max(1, ctSize)), speed(loaded));
  });
  return v3StreamDownload(peek, key, null, onProgress);
}

function saveBlob(name, blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = name || "download";
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 8000);
}

/* L26: streaming download for header-authenticated endpoints (collect /
   inbox), where a plain <a href> cannot carry the token header.
   Large or unknown-size bodies are piped chunk-by-chunk to the SW
   download sink, else to a showSaveFilePicker writable; blob() is used
   only below STREAM_BLOB_MAX or when neither streaming sink exists. */
const STREAM_BLOB_MAX = 50 * 1024 * 1024;
async function pipeResponseTo(resp, write, onProgress, totalHint) {
  const reader = resp.body.getReader();
  let got = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    got += value.byteLength;
    await write(value);
    if (onProgress && totalHint > 0) onProgress(Math.min(1, got / totalHint));
  }
  if (onProgress) onProgress(1);
  return got;
}
async function streamFetchDownload(url, opts) {
  opts = opts || {};
  const filename = safeFileName(opts.filename || "download");
  const hint = (typeof opts.sizeHint === "number" && opts.sizeHint >= 0) ? opts.sizeHint : null;
  const large = hint === null || hint >= STREAM_BLOB_MAX;
  let pickerHandle = null, swReady = false;
  if (large) {
    swReady = !!(await ensureSW());
    if (!swReady && window.showSaveFilePicker) {
      // Must run inside the click's transient activation, i.e. pre-fetch.
      try { pickerHandle = await showSaveFilePicker(savePickerOpts(filename, opts.mime)); }
      catch (e) { if (e && e.name === "AbortError") throw e; pickerHandle = null; }
    }
  }
  const resp = await fetch(url, { headers: opts.headers || {} });
  if (!resp.ok) {
    if (resp.body && resp.body.cancel) { try { await resp.body.cancel(); } catch (_) {} }
    const e = new Error("HTTP " + resp.status); e.status = resp.status; throw e;
  }
  const cl = parseInt(resp.headers.get("Content-Length") || "", 10);
  const exact = (typeof opts.exactSize === "number" && opts.exactSize >= 0) ? opts.exactSize
    : (Number.isFinite(cl) && cl >= 0 ? cl : null);
  const mime = opts.mime || resp.headers.get("Content-Type") || "application/octet-stream";
  if (large && resp.body && resp.body.getReader) {
    if (swReady) {
      const sink = await swStartDownload(filename, exact || 0, mime);
      if (sink) {
        try {
          await pipeResponseTo(resp, u8 => sink.write(u8), opts.onProgress, exact || hint);
          sink.close();
          return { streamed: true };
        } catch (e) { try { sink.abort("download_error"); } catch (_) {} throw e; }
      }
    }
    if (!pickerHandle && window.showSaveFilePicker) {
      try { pickerHandle = await showSaveFilePicker(savePickerOpts(filename, mime)); }
      catch (e) { if (e && e.name === "AbortError") { try { await resp.body.cancel(); } catch (_) {} throw e; } }
    }
    if (pickerHandle) {
      const writable = await pickerHandle.createWritable();
      try {
        await pipeResponseTo(resp, u8 => writable.write(u8), opts.onProgress, exact || hint);
        await writable.close();
        return { streamed: true };
      } catch (e) { try { await writable.abort(); } catch (_) {} throw e; }
    }
    // No streaming sink available: blob is the only alternative left.
  }
  saveBlob(filename, await resp.blob());
  if (opts.onProgress) opts.onProgress(1);
  return { streamed: false };
}

/* ---------- Core encrypted upload helper (also reusable by P2P fallback!) ---------- */
async function uploadEncryptedFiles(files, onProgress) {
  let done = null;
  for (let attempt = 0; attempt < 5 && !done; attempt++) {
    const code = genCode();
    const strong = $("chkStrong").checked;
    const secret = strong ? genSecret() : "";
    window._sendKdf = strong ? 3 : 2;
    const key = await deriveKeyArgon2(strong ? code + "." + secret : code);
    try {
      let res;
      try {
        res = await v4DirectUpload(files, code, key, onProgress);
      } catch (e3) {
        if (e3 && (e3.res || e3.userMsg)) throw e3;
        onProgress(0);
        res = await v4ServerUpload(files, code, key, onProgress);
      }
      done = { code, secret, expires_at: res.expires_at, max_downloads: res.max_downloads || 0 };
    } catch (e) {
      if (e && e.res && e.res.json && e.res.json.error === "code_taken") continue;
      throw e;
    }
  }
  if (!done) throw new Error(t("code_taken_final"));
  return done;
}

/* ---------- Send handler ---------- */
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
      plain = TEXT_ENC.encode(text);
      kind = "text";
    }
  } catch (e) { msg.className = "msg err"; msg.textContent = t("read_fail", { msg: e.message }); return; }

  $("btnSend").disabled = true;
  $("progWrap").style.display = "block";
  try {
    let completingSince = 0, completingTimer = null;
    const onProg = (frac, bps) => {
      if (completingSince) return;
      const pct = Math.min(99, Math.round(frac * 100));
      $("progBar").style.width = pct + "%";
      const spd = bps > 0 ? " · " + fmtSpeed(bps) : "";
      msg.textContent = t("uploading", { pct }) + spd;
    };
    window._onCompleting = () => {
      if (completingSince) return;
      completingSince = Date.now();
      $("progBar").style.width = "99%";
      const tick = () => {
        msg.textContent = t("completing", { sec: Math.floor((Date.now() - completingSince) / 1000) });
      };
      tick();
      completingTimer = setInterval(tick, 1000);
    };
    window._stopCompleting = () => {
      if (completingTimer) clearInterval(completingTimer);
      completingTimer = null; completingSince = 0;
      window._onCompleting = null;
    };
    let done = null;
    msg.textContent = t("encrypting");
    if (kind === "file") {
      try {
        done = await uploadEncryptedFiles(pickedFiles, onProg);
      } catch (e) {
        if (e && e.userMsg) throw e;
        if (e && e.res) {
          const k = ERR_KEYS[(e.res.json && e.res.json.error) || ""];
          throw new Error(k ? t(k) : t("upload_failed_http", { status: e.res.status }));
        }
        throw new Error(t("network_error"));
      }
    } else {
      for (let attempt = 0; attempt < 5 && !done; attempt++) {
        const code = genCode();
        const strong = $("chkStrong").checked;
        const secret = strong ? genSecret() : "";
        window._sendKdf = strong ? 3 : 2;
        const key = await deriveKeyArgon2(strong ? code + "." + secret : code);
        msg.textContent = t("uploading", { pct: 0 });
        try {
          const res = await directOrChunkedUpload(await encryptWithKey(key, plain), "text", code, onProg);
          done = { code, secret, expires_at: res.expires_at, max_downloads: res.max_downloads || 0 };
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
    }
    if (!done) throw new Error(t("code_taken_final"));
    const link = location.origin + "/#" + done.code + (done.secret ? "." + done.secret : "");
    lastResult = { expires_at: done.expires_at, burn: $("chkBurn").checked, max_downloads: done.max_downloads, strong: !!done.secret };
    $("outCode").innerHTML = done.code.split("").map(c => "<span>" + c + "</span>").join("");
    $("outLink").value = link;
    renderQr("sendQrBox", "sendQrSvg", link);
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
  if (window._stopCompleting) window._stopCompleting();
  $("btnSend").disabled = false;
  $("progWrap").style.display = "none"; $("progBar").style.width = "0";
};

function resetSend() {
  clearPendingAutoCopy();
  lastResult = null; lastSendStatusKey = null;
  $("sendResult").style.display = "none"; $("sendMsg").textContent = "";
  if ($("sendQrBox")) $("sendQrBox").style.display = "none";
  $("progWrap").style.display = "none"; $("progBar").style.width = "0";
  clearFile(); $("textInput").value = "";
  window.scrollTo({ top: 0, behavior: "smooth" });
}
$("btnAgain").onclick = resetSend;
$("btnReset").onclick = resetSend;

/* ---------- Legacy stored-zip unpack ---------- */
function parseStoredZip(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const entries = []; let off = 0;
  while (off + 30 <= bytes.length && dv.getUint32(off, true) === 0x04034b50) {
    const method = dv.getUint16(off + 8, true);
    const size = dv.getUint32(off + 18, true);
    const nameLen = dv.getUint16(off + 26, true);
    const extraLen = dv.getUint16(off + 28, true);
    const name = TEXT_DEC.decode(bytes.slice(off + 30, off + 30 + nameLen));
    const start = off + 30 + nameLen + extraLen;
    if (method !== 0 || start + size > bytes.length) return null;
    entries.push({ name, data: bytes.slice(start, start + size) });
    off = start + size;
  }
  return entries.length ? entries : null;
}
function saveBytes(name, bytes, type) {
  saveBlob(name, new Blob([bytes], { type: type || "application/octet-stream" }));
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
    bar.style.cssText = "height:8px;background:var(--surface-warm);border:1.5px solid var(--border);border-radius:999px;margin-top:6px;overflow:hidden";
    const fill = document.createElement("div");
    fill.style.cssText = "height:100%;width:0%;background:var(--teal);transition:width .18s";
    bar.appendChild(fill); info.appendChild(bar); row._bar = fill;
  }
  const btn = document.createElement("button");
  btn.className = "btn download-btn"; btn.type = "button";
  btn.textContent = t("download_btn");
  btn.onclick = onDownload;
  row._btn = btn;
  row.appendChild(info); row.appendChild(btn);
  return row;
}
function showSingleFile(name, size, onDownload) {
  const box = $("fileList"); box.innerHTML = "";
  box.appendChild(makeFileRow(name, size, onDownload));
  box.style.display = "";
}
function showFileList(entries, zipBytes) {
  const box = $("fileList"); box.innerHTML = "";
  entries.forEach(e => box.appendChild(makeFileRow(e.name, e.data.length, () => saveBytes(e.name, e.data))));
  const all = document.createElement("button");
  all.className = "btn block"; all.style.marginTop = "8px";
  all.textContent = t("download_all_zip");
  all.onclick = () => saveBytes("files.zip", zipBytes, "application/zip");
  box.appendChild(all);
  box.style.display = "";
  box.scrollIntoView({ behavior: "smooth", block: "center" });
}

/* ---------- Pickup: OTP + hash routing + encrypted & plaintext + auto P2P/Collect routing ---------- */
const otpCells = Array.from(document.querySelectorAll(".otp-cell"));
function showOtpCells(n) {
  otpCells.forEach((c, i) => { c.style.display = i < n ? "" : "none"; });
}
function syncCode() {
  $("inCode").value = otpCells.map(c => c.value.toUpperCase()).join("");
  otpCells.forEach(c => c.classList.toggle("filled", !!c.value));
}
function setCode(v) {
  v = (v || "").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 10); showOtpCells(Math.max(codeLength(), v.length));
  otpCells.forEach((c, i) => c.value = v[i] || "");
  syncCode();
}
function tryHandlePastedLink(text) {
  const mColMgr = (text || "").match(/#collect-manage\/([A-Za-z0-9]{6,10})\.([A-Za-z0-9\-_]+)/);
  if (mColMgr && window.FCB && window.FCB.openCollectManage) {
    window.FCB.openCollectManage(mColMgr[1].toUpperCase(), mColMgr[2]);
    return true;
  }
  const mCol = (text || "").match(/#collect\/([A-Za-z0-9]{6,10})/);
  if (mCol && window.FCB && window.FCB.openCollectDrop) {
    window.FCB.openCollectDrop(mCol[1].toUpperCase());
    return true;
  }
  const mP2p = (text || "").match(/#p2p\/([A-Za-z0-9]{6,10})/);
  if (mP2p && window.FCB && window.FCB.openP2pReceive) {
    window.FCB.openP2pReceive(mP2p[1].toUpperCase());
    return true;
  }
  const m = (text || "").match(/#([A-Za-z0-9]{6,10})(?:\.([A-Za-z0-9\-_]+))?/);
  if (!m) return false;
  setCode(m[1]);
  legacyKey = m[2] || "";
  switchMainTab("pick");
  doLookup(true);
  return true;
}
otpCells.forEach((cell, i) => {
  cell.addEventListener("input", () => {
    let v = cell.value.toUpperCase().replace(/[^A-Z0-9]/g, "");
    if (v.length > 1) {
      const rest = (otpCells.slice(0, i).map(c => c.value).join("") + v).slice(0, 10);
      setCode(rest); otpCells[Math.min(rest.length, otpCells.length - 1)].focus(); return;
    }
    cell.value = v; syncCode();
    if (v && i < otpCells.length - 1) { showOtpCells(Math.max(codeLength(), i + 2)); otpCells[i + 1].focus(); }
    if (otpCells.every(c => c.value)) $("btnLookup").focus();
  });
  cell.addEventListener("keydown", e => {
    if (e.key === "Backspace" && !cell.value && i > 0) { otpCells[i - 1].focus(); otpCells[i - 1].value = ""; syncCode(); e.preventDefault(); }
    if (e.key === "ArrowLeft" && i > 0) otpCells[i - 1].focus();
    if (e.key === "ArrowRight" && i < otpCells.length - 1) otpCells[i + 1].focus();
    if (e.key === "Enter") doLookup(false);
  });
  cell.addEventListener("paste", e => {
    e.preventDefault(); e.stopPropagation();
    const text = (e.clipboardData || window.clipboardData).getData("text") || "";
    if (tryHandlePastedLink(text)) return;
    legacyKey = ""; setCode(text);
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
  let extra = "";
  if (pickMeta.burn) extra += "<br><span class='burn-warn'>" + t("burn_warn") + "</span>";
  else if (pickMeta.remaining_downloads != null) extra += "<br><span>" + t("remaining_dl", { n: pickMeta.remaining_downloads }) + "</span>";
  if (pickMeta.encrypted === false) extra += "<br><span>" + t("plain_item_hint") + "</span>";
  $("pickInfo").innerHTML = t("info_line", {
    type: pickMeta.kind === "file" ? t("type_file") : t("type_text"),
    size: fmtSize(pickMeta.size), time: fmtTime(pickMeta.expires)
  }) + extra;
}
function parseFragment() {
  const h = location.hash.replace(/^#/, "");
  if (!h) return;
  // Secrets/tokens live in the fragment: strip it from the address bar
  // (and history) as soon as it has been read.
  history.replaceState(null, "", location.pathname + location.search);
  const mColMgr = h.match(/^collect-manage\/([A-Za-z0-9]{6,10})\.([A-Za-z0-9\-_]+)$/);
  if (mColMgr && window.FCB && window.FCB.openCollectManage) {
    window.FCB.openCollectManage(mColMgr[1].toUpperCase(), mColMgr[2]);
    return;
  }
  const mCol = h.match(/^collect\/([A-Za-z0-9]{6,10})$/);
  if (mCol && window.FCB && window.FCB.openCollectDrop) {
    window.FCB.openCollectDrop(mCol[1].toUpperCase());
    return;
  }
  const mP2p = h.match(/^p2p\/([A-Za-z0-9]{6,10})$/);
  if (mP2p && window.FCB && window.FCB.openP2pReceive) {
    window.FCB.openP2pReceive(mP2p[1].toUpperCase());
    return;
  }
  const m = h.match(/^([A-Za-z0-9]{6,10})(?:\.([A-Za-z0-9\-_]+))?$/);
  if (m) {
    setCode(m[1]); legacyKey = m[2] || "";
    switchMainTab("pick"); doLookup(true);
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
  if (!/^[A-Z0-9]{6,10}$/.test(code)) { msg.className = "msg err"; msg.textContent = t("code_incomplete", { n: Math.max(1, codeLength() - code.length) }); return; }
  let r;
  try { r = await fetch("/api/item/" + code); }
  catch (e) { msg.className = "msg err"; msg.textContent = t("err_network"); return; }
  if (r.status === 404) { msg.className = "msg err"; msg.textContent = t("err_not_found"); return; }
  if (r.status === 410) { msg.className = "msg err"; msg.textContent = t("err_expired"); return; }
  if (!r.ok) { msg.className = "msg err"; msg.textContent = t("err_lookup_http", { status: r.status }); return; }
  try { pickMeta = await r.json(); }
  catch (e) { msg.className = "msg err"; msg.textContent = t("err_lookup_bad_json"); return; }

  // Smart routing for Collect Box & P2P Room codes entered in Pick up tab!
  if (pickMeta.kind === "collect_box" && window.FCB && window.FCB.openCollectDrop) {
    pickMeta = null;
    window.FCB.openCollectDrop(code);
    return;
  }
  if (pickMeta.kind === "inbox") {
    pickMeta = null;
    location.href = "/inbox/" + code;
    return;
  }
  if (pickMeta.kind === "p2p" && window.FCB && window.FCB.openP2pReceive) {
    pickMeta = null;
    window.FCB.openP2pReceive(code);
    return;
  }

  renderPickInfo();
  if (auto) doFetch();
  else { $("btnFetch").style.display = ""; $("btnFetch").scrollIntoView({ behavior: "smooth", block: "center" }); }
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
  const DL_PARALLEL = 6, DL_THRESHOLD = 2 * 1024 * 1024;
  if (burn || size <= DL_THRESHOLD) {
    const r = await fetch(url);
    if (!r.ok) throw new Error("HTTP " + r.status);
    if (!r.body || !r.body.getReader) return new Uint8Array(await r.arrayBuffer());
    const reader = r.body.getReader();
    const parts = []; let got = 0;
    const speed = makeSpeedMeter();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      parts.push(value); got += value.length;
      if (size) onProgress(got / size, speed(got));
    }
    const out = new Uint8Array(got); let off = 0;
    parts.forEach(p => { out.set(p, off); off += p.length; });
    return out;
  }
  const seg = Math.ceil(size / DL_PARALLEL);
  const segGot = new Array(DL_PARALLEL).fill(0);
  const speed = makeSpeedMeter();
  const report = () => {
    const sum = segGot.reduce((a, b) => a + b, 0);
    onProgress(Math.min(1, sum / size), speed(sum));
  };
  const bufs = await Promise.all(Array.from({ length: DL_PARALLEL }, async (_, i) => {
    const s = i * seg, e = Math.min(size - 1, s + seg - 1);
    if (s > e) return new Uint8Array(0);
    return v3FetchRange(url, "", s, e, size, n => { segGot[i] = n; report(); }, null);
  }));
  const out = new Uint8Array(size); let off = 0;
  bufs.forEach(b => { out.set(b, off); off += b.length; });
  return out;
}

async function fetchCipher(meta, onProgress) {
  if (!meta.burn && !meta.max_downloads) {
    try {
      const dr = await fetch("/api/fetch/" + meta.code + "/url");
      if (dr.ok) {
        const dj = await dr.json();
        if (dj && dj.direct && dj.url) return await fetchFromUrl(dj.url, meta.size, false, onProgress);
      }
    } catch (e) { onProgress(0); }
  }
  return fetchFromUrl("/api/fetch/" + meta.code, meta.size, meta.burn || meta.max_downloads > 0, onProgress);
}

async function doFetch() {
  const msg = $("pickMsg");
  if (isMobileInAppBrowser() && pickMeta && pickMeta.kind === "file") {
    msg.className = "msg err"; lastPickStatus = { key: "wechat_block", err: true }; msg.textContent = t("wechat_block"); return;
  }
  msg.className = "msg"; msg.textContent = ""; lastPickStatus = null;
  if (!pickMeta) { await doLookup(false); if (!pickMeta) return; }

  // Handle plaintext CLI/MCP items cleanly without decryption
  if (pickMeta.encrypted === false) {
    $("btnFetch").disabled = true;
    msg.textContent = t("fetching_plain");
    const itemCode = pickMeta.code;
    const isLastPickup = Boolean(
      pickMeta.burn || (pickMeta.max_downloads > 0 && pickMeta.remaining_downloads != null && pickMeta.remaining_downloads <= 1)
    );
    try {
      if (pickMeta.v3) {
        const ur = await fetch("/api/fetch/" + itemCode + "/urls");
        const uj = ur.ok ? await ur.json() : null;
        if (!uj || !uj.direct) throw new Error(ur.status === 404 ? t("err_not_found") : "urls unavailable");
        const box = $("fileList"); box.innerHTML = "";
        uj.urls.forEach((u, i) => {
          const fname = (uj.names && uj.names[i]) || ("file-" + (i + 1));
          box.appendChild(makeFileRow(fname, uj.sizes[i], () => {
            const a = document.createElement("a"); a.href = u; a.download = fname;
            document.body.appendChild(a); a.click(); a.remove();
          }));
        });
        const zipUrl = uj.zip_url || ("/raw/" + itemCode);
        const zipBtn = document.createElement("button");
        zipBtn.className = "btn block"; zipBtn.style.marginTop = "8px";
        zipBtn.textContent = t("download_all_zip");
        zipBtn.onclick = () => { location.href = zipUrl; };
        box.appendChild(zipBtn);
        box.style.display = "";
        msg.className = "msg ok"; lastPickStatus = { key: "bundle_ready", vars: { n: uj.urls.length } }; msg.textContent = t("bundle_ready", { n: uj.urls.length });
        if (uj.burn) { $("btnFetch").style.display = "none"; pickMeta = null; }
      } else if (pickMeta.kind === "text") {
        const r = await fetch("/api/fetch/" + itemCode);
        if (!r.ok) throw new Error("HTTP " + r.status);
        $("textOut").value = await r.text();
        $("textOut").style.display = "block"; $("textOutBtns").style.display = "";
        msg.className = "msg ok"; lastPickStatus = { key: "decrypted_text" }; msg.textContent = t("decrypted_text");
        if (isLastPickup) { $("btnFetch").style.display = "none"; pickMeta = null; }
      } else {
        const fname = (pickMeta.meta && pickMeta.meta.name) || (itemCode + ".bin");
        const dlUrl = "/api/fetch/" + itemCode;
        if (isLastPickup && pickMeta.size <= 100 * 1024 * 1024) {
          const r = await fetch(dlUrl);
          if (!r.ok) throw new Error("HTTP " + r.status);
          const blob = await r.blob();
          showSingleFile(fname, blob.size, () => saveBlob(fname, blob));
          saveBlob(fname, blob);
        } else {
          if (!isLastPickup) showSingleFile(fname, pickMeta.size, () => { location.href = dlUrl; });
          location.href = dlUrl;
        }
        msg.className = "msg ok"; lastPickStatus = { key: "downloaded", vars: { name: fname } }; msg.textContent = t("downloaded", { name: fname });
        if (isLastPickup) { $("btnFetch").style.display = "none"; pickMeta = null; }
      }
    } catch (e) {
      msg.className = "msg err"; msg.textContent = t("fetch_failed", { msg: e.message || String(e) });
    }
    $("btnFetch").disabled = false;
    return;
  }

  if (pickMeta.kdf === 3 && !legacyKey) {
    msg.className = "msg err"; lastPickStatus = { key: "err_strong_need_link", err: true }; msg.textContent = t("err_strong_need_link"); return;
  }
  if (pickMeta.kdf === 0 && !legacyKey) {
    msg.className = "msg err"; lastPickStatus = { key: "legacy_note", err: true }; msg.textContent = t("legacy_note"); return;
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
      const cryptoVer = uj.crypto_ver || pickMeta.crypto_ver || 0;
      const totalCt = uj.sizes.reduce((a, b) => a + b, 0);
      const LARGE_THRESHOLD = 200 * 1024 * 1024;
      if (totalCt > LARGE_THRESHOLD) {
        const swWarm = ensureSW();
        const peeks = [];
        for (let i = 0; i < uj.urls.length; i++) {
          msg.textContent = t("peeking_files", { pct: Math.round((i / uj.urls.length) * 100) });
          peeks.push(await v3PeekFile(uj.urls[i], fbUrls[i] || "", uj.sizes[i], key, i, cryptoVer));
        }
        await swWarm;
        const box = $("fileList"); box.innerHTML = "";
        const burnCode = uj.burn ? pickMeta.code : null;
        const burnToken = uj.dl_token || "";
        const doneFlags = new Array(peeks.length).fill(false);
        const rows = []; let batchBusy = false;

        async function downloadOne(pk, idx, allowPicker) {
          const row = rows[idx], btn = row._btn, fname = safeFileName(pk.header.name);
          btn.disabled = true; btn.textContent = "0%";
          if (row._bar) row._bar.style.width = "0%";
          msg.className = "msg"; msg.textContent = ""; lastPickStatus = null;
          try {
            const swSink = await swStartDownload(fname, pk.plainSize, pk.header.type);
            let res;
            const onFileProg = (frac, bps) => {
              const pct = frac >= 1 ? 100 : Math.min(99, Math.floor(frac * 100));
              btn.textContent = pct + "%";
              if (row._bar) row._bar.style.width = (Math.min(1, frac) * 100).toFixed(1) + "%";
              if (bps > 0) msg.textContent = t("fetching", { pct }) + " · " + fmtSpeed(bps);
            };
            if (swSink) res = await v3StreamToSW(pk, key, swSink, onFileProg);
            else {
              let handle = null;
              if (allowPicker && window.showSaveFilePicker) {
                try { handle = await showSaveFilePicker(savePickerOpts(pk.header.name, pk.header.type)); }
                catch (e) { if (e && e.name === "AbortError") { btn.disabled = false; btn.textContent = t("download_btn"); return "aborted"; } handle = null; }
              }
              res = await v3StreamDownload(pk, key, handle, onFileProg);
              if (!res.streamed) saveBlob(fname, res.blob);
            }
            if (row._bar) row._bar.style.width = "100%";
            btn.textContent = t("saved_btn"); btn.disabled = false; doneFlags[idx] = true;
            if (burnCode && doneFlags.every(Boolean)) postJSON("/api/fetch/" + burnCode + "/burned", { dl_token: burnToken }).catch(() => {});
            return "ok";
          } catch (err) {
            btn.disabled = false; btn.textContent = t("download_btn");
            if (err && err.name === "AbortError") return "aborted";
            msg.className = "msg err";
            msg.textContent = err && err.userMsg ? err.message : t("fetch_failed", { msg: (err && (err.message || err.name)) || String(err) });
            return "error";
          }
        }
        peeks.forEach((pk, idx) => {
          const row = makeFileRow(pk.header.name, pk.plainSize, async () => { if (!batchBusy) await downloadOne(pk, idx, true); }, true);
          rows.push(row); box.appendChild(row);
        });
        if (peeks.length > 1) {
          const all = document.createElement("button");
          all.className = "btn block"; all.style.marginTop = "10px"; all.textContent = t("download_all");
          all.onclick = async () => {
            if (batchBusy) return;
            batchBusy = true; all.disabled = true;
            const swReady = !!(await ensureSW());
            const queue = peeks.map((_, i) => i).filter(i => !doneFlags[i]);
            let anyError = false;
            try {
              if (swReady) {
                let qPos = 0;
                async function bw() { while (qPos < queue.length) { const idx = queue[qPos++]; if (await downloadOne(peeks[idx], idx, false) === "error") anyError = true; } }
                await Promise.all(Array.from({ length: Math.min(2, queue.length) }, bw));
              } else {
                for (const idx of queue) {
                  if (await downloadOne(peeks[idx], idx, false) === "error") { anyError = true; break; }
                  await new Promise(r => setTimeout(r, 700));
                }
              }
              if (!anyError && doneFlags.every(Boolean)) {
                msg.className = "msg ok"; lastPickStatus = { key: "saved_all", vars: { n: peeks.length } }; msg.textContent = t("saved_all", { n: peeks.length });
              }
            } finally { batchBusy = false; all.disabled = doneFlags.every(Boolean); }
          };
          box.appendChild(all);
        }
        box.style.display = ""; box.scrollIntoView({ behavior: "smooth", block: "center" });
        msg.className = "msg ok";
        const readyKey = peeks.length > 1 ? "large_click_fetch" : "large_click_fetch_single";
        lastPickStatus = { key: readyKey }; msg.textContent = t(readyKey);
        if (uj.burn) { $("btnFetch").style.display = "none"; pickMeta = null; }
        $("btnFetch").disabled = false; return;
      }

      const entries = [];
      for (let i = 0; i < uj.urls.length; i++) {
        msg.textContent = t("fetching", { pct: Math.round(i / uj.urls.length * 100) });
        const got = await v3DownloadFile(uj.urls[i], fbUrls[i] || "", uj.sizes[i], key, (frac, bps) => {
          const spd = bps > 0 ? " · " + fmtSpeed(bps) : "";
          msg.textContent = t("fetching", { pct: Math.round((i + frac) / uj.urls.length * 100) }) + spd;
        }, i, cryptoVer);
        entries.push(got);
      }
      if (entries.length === 1) {
        const en = entries[0];
        showSingleFile(en.header.name, en.blob.size, () => saveBlob(en.header.name, en.blob));
        saveBlob(en.header.name, en.blob);
        msg.className = "msg ok"; lastPickStatus = { key: "downloaded", vars: { name: en.header.name || "" } }; msg.textContent = t("downloaded", { name: en.header.name || "" });
      } else {
        const box = $("fileList"); box.innerHTML = "";
        entries.forEach(en => box.appendChild(makeFileRow(en.header.name, en.blob.size, () => saveBlob(en.header.name, en.blob))));
        const all = document.createElement("button");
        all.className = "btn block"; all.style.marginTop = "8px"; all.textContent = t("download_all");
        all.onclick = async () => {
          all.disabled = true;
          for (const en of entries) { saveBlob(en.header.name, en.blob); await new Promise(r => setTimeout(r, 700)); }
          all.disabled = false;
        };
        box.appendChild(all); box.style.display = ""; box.scrollIntoView({ behavior: "smooth", block: "center" });
        msg.className = "msg ok"; lastPickStatus = { key: "bundle_ready", vars: { n: entries.length } }; msg.textContent = t("bundle_ready", { n: entries.length });
      }
      if (uj.burn) { postJSON("/api/fetch/" + pickMeta.code + "/burned", { dl_token: uj.dl_token || "" }).catch(() => {}); $("btnFetch").style.display = "none"; pickMeta = null; }
      $("btnFetch").disabled = false; return;
    }

    const blob = await fetchCipher(pickMeta, (frac, bps) => {
      const spd = bps > 0 ? " · " + fmtSpeed(bps) : "";
      msg.textContent = t("fetching", { pct: Math.round(frac * 100) }) + spd;
    });
    msg.textContent = t("decrypting");
    let plain;
    try {
      if (pickMeta.kdf === 2 || pickMeta.kdf === 3) {
        const key = await deriveKeyArgon2(pickMeta.kdf === 3 ? pickMeta.code + "." + legacyKey : pickMeta.code);
        plain = await decryptWithKey(key, blob);
      } else if (pickMeta.kdf === 1) {
        plain = await decryptWithKey(await deriveKeyFromCode(pickMeta.code), blob);
      } else if (legacyKey) {
        plain = await decryptBytes(blob, legacyKey);
      } else {
        msg.className = "msg err"; lastPickStatus = { key: "legacy_note", err: true }; msg.textContent = t("legacy_note");
        $("btnFetch").disabled = false; return;
      }
    } catch (e) {
      msg.className = "msg err"; lastPickStatus = { key: "decrypt_failed", err: true }; msg.textContent = t("decrypt_failed");
      $("btnFetch").disabled = false; return;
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
      $("textOut").value = TEXT_DEC.decode(plain);
      $("textOut").style.display = "block"; $("textOutBtns").style.display = "";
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

/* ---------- PWA Web Share Target intake ---------- */
async function consumeSharedTarget() {
  const params = new URLSearchParams(location.search);
  if (params.get("shared") !== "1" || !("caches" in window)) return;
  try {
    const cache = await caches.open("fcb-share-target-v1");
    const metaResp = await cache.match("/__shared__/meta");
    if (metaResp) {
      const meta = await metaResp.json();
      if (meta.files && meta.files.length) {
        const fs = [];
        for (const f of meta.files) {
          const fr = await cache.match(f.key);
          if (fr) {
            const blob = await fr.blob();
            fs.push(new File([blob], f.name, { type: f.type }));
          }
        }
        if (fs.length) { switchMainTab("send"); setSendMode("file"); setFiles(fs); }
      } else {
        const joined = [meta.title, meta.text, meta.url].filter(Boolean).join("\n");
        if (joined) { switchMainTab("send"); setSendMode("text"); $("textInput").value = joined; }
      }
    }
    await caches.delete("fcb-share-target-v1");
  } catch (_) {}
  history.replaceState(null, "", location.pathname + location.hash);
}

/* ---------- Donate modal ---------- */
function isSafeUiUrl(u) {
  if (!u || typeof u !== "string") return false;
  const s = u.trim();
  // L27: reject backslashes / whitespace / controls anywhere: browsers
  // treat "/\\evil.example/x" (and tab/newline variants) as a
  // protocol-relative URL to another origin.
  if (/[\\\s\x00-\x1f\x7f]/.test(s)) return false;
  return /^https?:\/\//i.test(s) || (s.startsWith("/") && s[1] !== "/" && s[1] !== "\\");
}
document.body.appendChild($("donateModal")); document.body.appendChild($("donateBtn"));
$("donateBtn").onclick = () => { $("donateModal").style.display = "flex"; };
$("donateClose").onclick = () => { $("donateModal").style.display = "none"; };
$("donateModal").onclick = e => { if (e.target === $("donateModal")) $("donateModal").style.display = "none"; };
[$("donateWechatImg"), $("donateAlipayImg")].forEach(img => {
  if (img) img.addEventListener("click", () => {
    const u = img.getAttribute("src") || "";
    if (isSafeUiUrl(u)) window.open(u, "_blank", "noopener");
  });
});

function renderQr(boxId, svgId, url) {
  const box = $(boxId), target = $(svgId);
  if (!box || !target || !window.FCBQR) return;
  const svg = url ? window.FCBQR.renderQrSvg(url, 156) : "";
  if (svg) {
    target.innerHTML = svg;
    box.style.display = "flex";
  } else {
    target.innerHTML = "";
    box.style.display = "none";
  }
}

/* Expose shared helpers to features.js (P2P + Collect Box) */
window.FCB = {
  $, t, ERR_KEYS, fmtSize, fmtTime, fmtSpeed, makeSpeedMeter, jitterBackoff, STALL_MS,
  postJSON, authFields, authHeaders, copyTextSafe, saveBlob, safeFileName,
  streamFetchDownload,
  makeFileRow, swStartDownload, ensureSW, switchMainTab, setCode, doLookup, renderQr,
  uploadEncryptedFiles, requireSubtle,
  getSiteConfig: () => siteConfig,
  onLangApplied: null,
  openCollectDrop: null,
  openCollectManage: null,
  openP2pReceive: null
};

/* ---------- Boot ---------- */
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
    siteConfig = cfg || siteConfig;
    showOtpCells(codeLength());
    if (cfg.max_file_bytes) maxFileBytes = cfg.max_file_bytes;
    if (cfg.max_single_bytes) maxSingleBytes = cfg.max_single_bytes;
    if (cfg.max_files) maxFiles = cfg.max_files;
    renderSizeHint();
    if (cfg.max_text_chars != null) maxTextChars = cfg.max_text_chars;
    if (cfg.turnstile_site_key) setupTurnstile(cfg.turnstile_site_key, cfg.turnstile_appearance);
    if (cfg.p2p_enabled === false) $("tabP2p").style.display = "none";
    if (cfg.collect_enabled === false) $("tabCollect").style.display = "none";
    if (cfg.inbox_enabled === false && $("tabInbox")) $("tabInbox").style.display = "none";
    const wxQr = isSafeUiUrl(cfg.donate_wechat_qr) ? cfg.donate_wechat_qr.trim() : "";
    const aliQr = isSafeUiUrl(cfg.donate_alipay_qr) ? cfg.donate_alipay_qr.trim() : "";
    if (wxQr || aliQr) {
      $("donateBtn").style.display = "";
      if (wxQr) { $("donateWechat").style.display = ""; $("donateWechatImg").src = wxQr; }
      if (aliQr) { $("donateAlipay").style.display = ""; $("donateAlipayImg").src = aliQr; }
    }
    if (cfg.uploads_enabled === false) {
      $("btnSend").disabled = true;
      $("sendMsg").className = "msg err";
      $("sendMsg").textContent = t("uploads_paused");
    }
  }).catch(() => {});

  ensureSW();
  await consumeSharedTarget();
  parseFragment();
}
init();
