"use strict";
const $ = id => document.getElementById(id);
const I18N_VER = "27";
const SUPPORTED_LANGS = ["zh-CN", "zh-TW", "en", "ja", "ko"];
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
    if (r.ok) { I18N[code] = await r.json(); return I18N[code]; }
  } catch (_) {}
  return null;
}
function t(key, vars) {
  let s = (I18N[lang] && I18N[lang][key]) || (I18N["en"] && I18N["en"][key]) || (I18N["zh-CN"] && I18N["zh-CN"][key]) || key;
  if (vars) for (const k in vars) s = s.split("{" + k + "}").join(String(vars[k]));
  return s;
}

/* Theme */
const THEME_MODES = ["system", "light", "dark"];
let themeMode = localStorage.getItem("wjkdg-theme") || "system";
if (!THEME_MODES.includes(themeMode)) themeMode = "system";
const darkMq = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
function applyTheme() {
  const isDark = themeMode === "dark" || (themeMode === "system" && darkMq && darkMq.matches);
  document.documentElement.dataset.theme = isDark ? "dark" : "light";
  const btn = $("admThemeBtn");
  if (btn) btn.textContent = (themeMode === "dark" ? "🌙 " : themeMode === "light" ? "☀️ " : "🌓 ") + t("theme_" + themeMode);
}
if (darkMq && darkMq.addEventListener) darkMq.addEventListener("change", () => { if (themeMode === "system") applyTheme(); });
$("admThemeBtn").onclick = () => {
  themeMode = THEME_MODES[(THEME_MODES.indexOf(themeMode) + 1) % THEME_MODES.length];
  localStorage.setItem("wjkdg-theme", themeMode);
  applyTheme();
};

function applyLang() {
  document.documentElement.lang = lang;
  document.title = t("adm_page_title");
  document.querySelectorAll("[data-i18n]").forEach(el => { el.textContent = t(el.getAttribute("data-i18n")); });
  document.querySelectorAll("[data-i18n-html]").forEach(el => { el.innerHTML = t(el.getAttribute("data-i18n-html")); });
  document.querySelectorAll("[data-i18n-ph]").forEach(el => { el.placeholder = t(el.getAttribute("data-i18n-ph")); });
  $("admLangSel").value = lang;
  applyTheme();
}
$("admLangSel").addEventListener("change", async () => {
  lang = $("admLangSel").value;
  localStorage.setItem("wjkdg-lang", lang);
  await loadDict(lang);
  applyLang();
  if ($("dash").style.display !== "none") { loadStats(); loadSettings(); loadItems(); loadCollectBoxes(); }
});

function fmtSize(n) { if (n < 1024) return n + " B"; if (n < 1048576) return (n / 1024).toFixed(1) + " KB"; if (n < 1073741824) return (n / 1048576).toFixed(2) + " MB"; return (n / 1073741824).toFixed(2) + " GB"; }
function fmtTime(ts) { const d = new Date(ts * 1000); return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0") + " " + String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0"); }
let csrfToken = "";
async function api(path, opts) {
  opts = opts || {};
  const method = (opts.method || "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD" && csrfToken) {
    opts.headers = Object.assign({}, opts.headers, { "X-CSRF-Token": csrfToken });
  }
  try {
    const r = await fetch(path, opts);
    let body = null;
    try { body = await r.json(); } catch (_) {}
    if (body && body.csrf_token) csrfToken = body.csrf_token;
    return { status: r.status, body };
  } catch (_) {
    return { status: 0, body: { error: "network_error" } };
  }
}
function setMsg(id, text, ok) { const el = $(id); el.textContent = text; el.className = "msg " + (ok ? "ok" : "err"); }
function backendLabel(k) { return t("adm_bk_short_" + k) || k; }

/* Auth & Setup Wizard */
async function checkLogin() {
  const r = await api("/api/admin/me");
  const b = r.body || {};
  $("setupBox").style.display = "none";
  $("loginBox").style.display = "none";
  $("forcePwBox").style.display = "none";
  $("dash").style.display = "none";
  $("logoutLink").style.display = "none";
  if (b.needs_setup) {
    $("setupBox").style.display = "";
  } else if (b.logged_in && b.must_change_password) {
    showForcePw();
  } else if (b.logged_in) {
    showDash();
  } else {
    $("loginBox").style.display = "";
  }
}

$("btnSetup").onclick = async () => {
  const p1 = $("setupPw1").value, p2 = $("setupPw2").value; // L16: raw, untrimmed
  if (p1.length < 8) { setMsg("setupMsg", t("adm_pw_short"), false); return; }
  if (p1 !== p2) { setMsg("setupMsg", t("adm_pw_mismatch"), false); return; }
  const r = await api("/api/admin/setup", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password: p1 }) });
  if (r.status === 200) { $("setupPw1").value = ""; $("setupPw2").value = ""; showDash(); }
  else if (r.body && r.body.error === "password_is_default") setMsg("setupMsg", t("adm_pw_default"), false);
  else setMsg("setupMsg", t("adm_save_fail", { err: (r.body && r.body.error) || r.status }), false);
};
$("setupPw2").addEventListener("keydown", e => { if (e.key === "Enter") $("btnSetup").click(); });

$("btnLogin").onclick = async () => {
  const r = await api("/api/admin/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password: $("loginPw").value }) });
  if (r.status === 200) {
    const cur = $("loginPw").value; $("loginPw").value = "";
    if (r.body && r.body.must_change_password) { window._curPw = cur; showForcePw(); } else showDash();
  } else if (r.status === 428) { checkLogin(); }
  else if (r.status === 429) setMsg("loginMsg", t("adm_too_many"), false);
  else setMsg("loginMsg", t("adm_bad_pw"), false);
};
$("loginPw").addEventListener("keydown", e => { if (e.key === "Enter") $("btnLogin").click(); });
$("logoutLink").onclick = async e => { e.preventDefault(); await api("/api/admin/logout", { method: "POST" }); location.reload(); };

function showForcePw() {
  $("forcePwBox").style.display = ""; $("logoutLink").style.display = "";
  const curInput = $("forcePwCur");
  if (curInput) curInput.style.display = window._curPw ? "none" : "";
}
$("btnForcePw").onclick = async () => {
  const curInput = $("forcePwCur");
  const cur = window._curPw || (curInput ? curInput.value : "");
  const n1 = $("forcePwNew").value, n2 = $("forcePwNew2").value;
  if (!cur) { setMsg("forcePwMsg", t("adm_need_cur_pw"), false); return; }
  if (n1.length < 8) { setMsg("forcePwMsg", t("adm_pw_short"), false); return; }
  if (n1 !== n2) { setMsg("forcePwMsg", t("adm_pw_mismatch"), false); return; }
  const r = await api("/api/admin/password", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ current: cur, new: n1 }) });
  if (r.status === 200) { window._curPw = ""; $("forcePwBox").style.display = "none"; showDash(); }
  else if (r.body && r.body.error === "password_is_default") setMsg("forcePwMsg", t("adm_pw_default"), false);
  else setMsg("forcePwMsg", t("adm_save_fail", { err: (r.body && r.body.error) || r.status }), false);
};

function showDash() {
  $("setupBox").style.display = "none"; $("loginBox").style.display = "none"; $("forcePwBox").style.display = "none";
  $("dash").style.display = ""; $("logoutLink").style.display = "";
  loadStats(); loadSettings(); loadItems(); loadCollectBoxes();
}

async function loadStats() {
  const r = await api("/api/admin/stats");
  if (r.status !== 200) return;
  const s = r.body;
  $("stItems").textContent = s.items;
  $("stBytes").textContent = fmtSize(s.bytes);
  $("stToday").textContent = s.today_uploads;
  $("stDisk").textContent = fmtSize(s.disk.free);
  $("stBoxes").textContent = s.collect_boxes ?? 0;
  $("stP2p").textContent = s.p2p_rooms ?? 0;
  $("stBackend").textContent = backendLabel(s.default_backend);
  const entries = Object.entries(s.by_backend || {});
  $("stByBackend").innerHTML = entries.length
    ? entries.map(([k, v]) => backendLabel(k) + ": " + v.items + " / " + fmtSize(v.bytes)).join("<br>")
    : "-";
}

function setSecretPh(el, isSet) {
  el.value = "";
  el.placeholder = t(isSet ? "adm_secret_set" : "adm_secret_unset");
}

/* Unsaved-edit preservation: loadSettings() runs after every section
   save (and token rotate/revoke, language switch). Snapshot fields the
   admin has edited since the last load and restore them afterwards, so
   saving one section does not wipe unsaved edits in the others.
   Password/secret fields are excluded: they are cleared on load and a
   typed secret must not be resurrected. */
let settingsBaseline = null;
function settingsFields() {
  return [...document.querySelectorAll("#dash input, #dash select, #dash textarea")]
    .filter(el => el.id && el.type !== "password" && !el.id.startsWith("clear"));
}
function fieldVal(el) { return el.type === "checkbox" ? el.checked : el.value; }
function snapshotDirtyFields() {
  if (!settingsBaseline) return null;
  const dirty = {};
  settingsFields().forEach(el => {
    if (el.id in settingsBaseline && fieldVal(el) !== settingsBaseline[el.id]) dirty[el.id] = fieldVal(el);
  });
  return dirty;
}
function captureSettingsBaseline() {
  settingsBaseline = {};
  settingsFields().forEach(el => { settingsBaseline[el.id] = fieldVal(el); });
}

async function loadSettings() {
  const dirty = snapshotDirtyFields();
  const r = await api("/api/admin/settings");
  if (r.status !== 200) return;
  const s = r.body;
  $("setUploadsEnabled").checked = s.uploads_enabled === "1";
  $("setMaxSize").value = s.max_file_size_mb;
  $("setMaxSingle").value = s.max_single_mb ?? 10240;
  $("setMaxFiles").value = s.max_files ?? 30;
  $("setMaxText").value = s.max_text_chars;
  $("setMaxItems").value = s.max_items_total;
  $("setMaxPerIp").value = s.max_uploads_per_ip_day;
  $("setMaxBytesPerIp").value = s.max_bytes_per_ip_day_mb ?? 0;
  $("setMinFreeDisk").value = s.min_free_disk_gb ?? 15;
  $("setTurnstileSite").value = s.turnstile_site_key || "";
  setSecretPh($("setTurnstileSecret"), s.turnstile_secret_key_set);
  $("clearTurnstileSecret").checked = false;
  $("setTurnstileAppearance").value = s.turnstile_appearance || "interaction-only";
  $("setDonateWechat").value = s.donate_wechat_qr || "";
  $("setDonateAlipay").value = s.donate_alipay_qr || "";

  $("setTrustedProxies").value = s.trusted_proxies || "";
  $("setAllowPrivate").checked = s.allow_private_endpoints === "1";
  $("tokenStatusNote").textContent = t(s.admin_api_token_set ? "adm_token_is_set" : "adm_token_not_set");

  $("setP2pEnabled").checked = s.p2p_enabled !== "0";
  $("setP2pIce").value = s.p2p_ice_servers || "";
  $("setP2pForceRelay").checked = s.p2p_force_relay === "1";
  $("setCodeLength").value = s.pickup_code_length ?? 6;
  $("setCollectEnabled").checked = s.collect_enabled !== "0";
  $("setCliEnabled").checked = s.cli_enabled !== "0";
  $("setMcpEnabled").checked = s.mcp_enabled !== "0";
  $("setMcpRequireToken").checked = s.mcp_require_token === "1";
  $("setMcpAllowPickup").checked = s.mcp_allow_pickup !== "0";

  $("setWhEnabled").checked = s.webhook_enabled === "1";
  $("setWhUrl").value = s.webhook_url || "";
  $("setWhFormat").value = s.webhook_format || "auto";
  $("setWhEvents").value = s.webhook_events || "share.created,share.picked,collect.submitted";
  setSecretPh($("setWhSecret"), s.webhook_secret_set);
  $("setWhAllowPrivate").checked = s.webhook_allow_private === "1";
  $("clearWhSecret").checked = false;

  $("setBackend").value = s.default_backend;
  $("setS3Endpoint").value = s.s3_endpoint;
  $("setS3Bucket").value = s.s3_bucket;
  $("setS3Region").value = s.s3_region;
  $("setS3Prefix").value = s.s3_prefix;
  $("setS3Access").value = s.s3_access_key;
  setSecretPh($("setS3Secret"), s.s3_secret_key_set);
  $("setS3PathStyle").checked = s.s3_path_style === "1";
  $("setS3PublicDomain").value = s.s3_public_domain || "";

  $("setDavUrl").value = s.webdav_url;
  $("setDavPrefix").value = s.webdav_prefix;
  $("setDavUser").value = s.webdav_username;
  setSecretPh($("setDavPass"), s.webdav_password_set);

  $("setFtpHost").value = s.ftp_host || "";
  $("setFtpPort").value = s.ftp_port || 21;
  $("setFtpPrefix").value = s.ftp_prefix || "";
  $("setFtpUser").value = s.ftp_username || "";
  setSecretPh($("setFtpPass"), s.ftp_password_set);
  $("setFtpTls").checked = s.ftp_tls === "1";

  $("setSftpHost").value = s.sftp_host || "";
  $("setSftpPort").value = s.sftp_port || 22;
  $("setSftpPrefix").value = s.sftp_prefix || "";
  $("setSftpUser").value = s.sftp_username || "";
  setSecretPh($("setSftpPass"), s.sftp_password_set);
  ["clearS3Secret", "clearDavPass", "clearFtpPass", "clearSftpPass"].forEach(id => { $(id).checked = false; });
  captureSettingsBaseline();
  if (dirty) {
    Object.entries(dirty).forEach(([id, v]) => {
      const el = $(id);
      if (!el) return;
      if (el.type === "checkbox") el.checked = v; else el.value = v;
    });
  }
}

async function saveSettings(payload, msgId) {
  const r = await api("/api/admin/settings", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
  if (r.status === 200) { setMsg(msgId, t("adm_saved_ok"), true); loadStats(); loadSettings(); }
  else setMsg(msgId, t("adm_save_fail", { err: (r.body && (r.body.detail || r.body.error)) || ("HTTP " + r.status) }), false);
}

document.querySelectorAll("[data-save]").forEach(btn => {
  btn.onclick = () => {
    const kind = btn.getAttribute("data-save");
    if (kind === "transfer") saveSettings({
      uploads_enabled: $("setUploadsEnabled").checked ? "1" : "0",
      max_file_size_mb: $("setMaxSize").value, max_single_mb: $("setMaxSingle").value,
      max_files: $("setMaxFiles").value, max_text_chars: $("setMaxText").value,
      max_items_total: $("setMaxItems").value, max_uploads_per_ip_day: $("setMaxPerIp").value,
      max_bytes_per_ip_day_mb: $("setMaxBytesPerIp").value, min_free_disk_gb: $("setMinFreeDisk").value,
      turnstile_site_key: $("setTurnstileSite").value, turnstile_secret_key: $("setTurnstileSecret").value,
      turnstile_secret_key_clear: $("clearTurnstileSecret").checked ? "1" : "0",
      turnstile_appearance: $("setTurnstileAppearance").value,
      donate_wechat_qr: $("setDonateWechat").value, donate_alipay_qr: $("setDonateAlipay").value
    }, "msgTransfer");
    if (kind === "security") saveSettings({
      trusted_proxies: $("setTrustedProxies").value,
      allow_private_endpoints: $("setAllowPrivate").checked ? "1" : "0"
    }, "msgSecurity");
    if (kind === "integrations") saveSettings({
      p2p_enabled: $("setP2pEnabled").checked ? "1" : "0",
      p2p_ice_servers: $("setP2pIce").value,
      p2p_force_relay: $("setP2pForceRelay").checked ? "1" : "0",
      pickup_code_length: $("setCodeLength").value,
      collect_enabled: $("setCollectEnabled").checked ? "1" : "0",
      cli_enabled: $("setCliEnabled").checked ? "1" : "0",
      mcp_enabled: $("setMcpEnabled").checked ? "1" : "0",
      mcp_require_token: $("setMcpRequireToken").checked ? "1" : "0",
      mcp_allow_pickup: $("setMcpAllowPickup").checked ? "1" : "0",
      webhook_enabled: $("setWhEnabled").checked ? "1" : "0",
      webhook_url: $("setWhUrl").value,
      webhook_format: $("setWhFormat").value,
      webhook_events: $("setWhEvents").value,
      webhook_secret: $("setWhSecret").value,
      webhook_secret_clear: $("clearWhSecret").checked ? "1" : "0",
      webhook_allow_private: $("setWhAllowPrivate").checked ? "1" : "0"
    }, "msgIntegrations");
    if (kind === "s3") saveSettings({
      default_backend: $("setBackend").value,
      s3_endpoint: $("setS3Endpoint").value, s3_bucket: $("setS3Bucket").value, s3_region: $("setS3Region").value,
      s3_prefix: $("setS3Prefix").value, s3_access_key: $("setS3Access").value, s3_secret_key: $("setS3Secret").value,
      s3_secret_key_clear: $("clearS3Secret").checked ? "1" : "0",
      s3_path_style: $("setS3PathStyle").checked ? "1" : "0", s3_public_domain: $("setS3PublicDomain").value
    }, "msgS3");
    if (kind === "webdav") saveSettings({
      default_backend: $("setBackend").value,
      webdav_url: $("setDavUrl").value, webdav_prefix: $("setDavPrefix").value,
      webdav_username: $("setDavUser").value, webdav_password: $("setDavPass").value,
      webdav_password_clear: $("clearDavPass").checked ? "1" : "0"
    }, "msgDav");
    if (kind === "ftp") saveSettings({
      default_backend: $("setBackend").value,
      ftp_host: $("setFtpHost").value, ftp_port: $("setFtpPort").value, ftp_prefix: $("setFtpPrefix").value,
      ftp_username: $("setFtpUser").value, ftp_password: $("setFtpPass").value,
      ftp_password_clear: $("clearFtpPass").checked ? "1" : "0",
      ftp_tls: $("setFtpTls").checked ? "1" : "0"
    }, "msgFtp");
    if (kind === "sftp") saveSettings({
      default_backend: $("setBackend").value,
      sftp_host: $("setSftpHost").value, sftp_port: $("setSftpPort").value, sftp_prefix: $("setSftpPrefix").value,
      sftp_username: $("setSftpUser").value, sftp_password: $("setSftpPass").value,
      sftp_password_clear: $("clearSftpPass").checked ? "1" : "0"
    }, "msgSftp");
  };
});

/* API Token */
$("btnGenToken").onclick = async () => {
  const r = await api("/api/admin/token", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "rotate" }) });
  if (r.status === 200 && r.body && r.body.token) {
    $("tokenReveal").style.display = "block";
    $("tokenReveal").textContent = r.body.token;
    setMsg("msgToken", t("adm_token_created"), true);
    loadSettings();
  } else setMsg("msgToken", t("adm_save_fail", { err: r.status }), false);
};
$("btnRevokeToken").onclick = async () => {
  const r = await api("/api/admin/token", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "revoke" }) });
  if (r.status === 200) {
    $("tokenReveal").style.display = "none"; $("tokenReveal").textContent = "";
    setMsg("msgToken", t("adm_token_revoked"), true);
    loadSettings();
  }
};

async function loadScopedTokens() {
  const box = $("scopedTokenList");
  if (!box) return;
  const r = await api("/api/admin/tokens");
  if (r.status !== 200 || !r.body) { box.textContent = ""; return; }
  box.innerHTML = "";
  (r.body.tokens || []).forEach(tok => {
    const row = document.createElement("div");
    const state = tok.revoked_at ? "revoked" : (tok.expires_at && tok.expires_at * 1000 < Date.now() ? "expired" : "active");
    row.textContent = tok.name + " [" + tok.scopes.join(",") + "] " + state +
      (tok.expires_at ? " expires " + new Date(tok.expires_at * 1000).toLocaleDateString() : "") +
      (tok.last_used_at ? " last used " + new Date(tok.last_used_at * 1000).toLocaleString() : "");
    if (!tok.revoked_at) {
      const btn = document.createElement("button");
      btn.className = "btn grey"; btn.textContent = "Revoke"; btn.style.marginLeft = "8px";
      btn.onclick = async () => { await api("/api/admin/tokens/" + tok.id, { method: "DELETE" }); loadScopedTokens(); };
      row.appendChild(btn);
    }
    box.appendChild(row);
  });
}
$("btnCreateScopedToken").onclick = async () => {
  const scopes = [];
  if ($("scopeMcp").checked) scopes.push("mcp");
  if ($("scopeCli").checked) scopes.push("cli");
  if ($("scopeAdmin").checked) scopes.push("admin");
  const payload = { name: $("scopedTokenName").value, scopes };
  if ($("scopedTokenDays").value) payload.expires_in_days = Number($("scopedTokenDays").value);
  const r = await api("/api/admin/tokens", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
  if (r.status === 200 && r.body && r.body.token) {
    $("tokenReveal").style.display = "block";
    $("tokenReveal").textContent = r.body.token;
    setMsg("msgToken", t("adm_token_created"), true);
    loadScopedTokens();
  } else setMsg("msgToken", t("adm_save_fail", { err: (r.body && r.body.error) || r.status }), false);
};
loadScopedTokens();

/* Tests */
/* L12: send the unsaved form values for the selected backend (exact
   field names from the save payloads above) so Test exercises what is
   on screen, not the previously saved config. Empty secret fields mean
   "keep the saved secret" (backend falls back to saved settings). */
function storageTestConfig(backend) {
  if (backend === "s3") return {
    s3_endpoint: $("setS3Endpoint").value, s3_bucket: $("setS3Bucket").value, s3_region: $("setS3Region").value,
    s3_prefix: $("setS3Prefix").value, s3_access_key: $("setS3Access").value, s3_secret_key: $("setS3Secret").value,
    s3_secret_key_clear: $("clearS3Secret").checked ? "1" : "0",
    s3_path_style: $("setS3PathStyle").checked ? "1" : "0", s3_public_domain: $("setS3PublicDomain").value
  };
  if (backend === "webdav") return {
    webdav_url: $("setDavUrl").value, webdav_prefix: $("setDavPrefix").value,
    webdav_username: $("setDavUser").value, webdav_password: $("setDavPass").value,
    webdav_password_clear: $("clearDavPass").checked ? "1" : "0"
  };
  if (backend === "ftp") return {
    ftp_host: $("setFtpHost").value, ftp_port: $("setFtpPort").value, ftp_prefix: $("setFtpPrefix").value,
    ftp_username: $("setFtpUser").value, ftp_password: $("setFtpPass").value,
    ftp_password_clear: $("clearFtpPass").checked ? "1" : "0",
    ftp_tls: $("setFtpTls").checked ? "1" : "0"
  };
  if (backend === "sftp") return {
    sftp_host: $("setSftpHost").value, sftp_port: $("setSftpPort").value, sftp_prefix: $("setSftpPrefix").value,
    sftp_username: $("setSftpUser").value, sftp_password: $("setSftpPass").value,
    sftp_password_clear: $("clearSftpPass").checked ? "1" : "0"
  };
  return {};
}
async function testBackend(backend, msgId) {
  setMsg(msgId, t("adm_testing"), true);
  const r = await api("/api/admin/storage/test", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ backend, ...storageTestConfig(backend) }) });
  if (r.status === 200 && r.body) setMsg(msgId, (r.body.ok ? "✓ " + t("adm_test_ok") : "✗ " + r.body.message), r.body.ok);
  else setMsg(msgId, t("adm_save_fail", { err: r.status }), false);
}
$("btnTestS3").onclick = () => testBackend("s3", "msgS3");
$("btnTestDav").onclick = () => testBackend("webdav", "msgDav");
$("btnTestLocal").onclick = () => testBackend("local", "msgDav");
$("btnTestFtp").onclick = () => testBackend("ftp", "msgFtp");
$("btnTestSftp").onclick = () => testBackend("sftp", "msgSftp");

$("btnTestWh").onclick = async () => {
  setMsg("msgIntegrations", t("adm_testing"), true);
  const r = await api("/api/admin/webhook/test", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      webhook_url: $("setWhUrl").value,
      webhook_format: $("setWhFormat").value,
      webhook_secret: $("setWhSecret").value,
      webhook_allow_private: $("setWhAllowPrivate").checked ? "1" : "0"
    })
  });
  if (r.status === 200 && r.body) setMsg("msgIntegrations", (r.body.ok ? "✓ " + t("adm_test_ok") : "✗ " + r.body.message), r.body.ok);
  else setMsg("msgIntegrations", t("adm_save_fail", { err: r.status }), false);
};

/* S3 presets */
const S3_PRESETS = {
  aws:   { endpoint: "", region: "us-east-1", pathStyle: false, key: "adm_preset_aws" },
  r2:    { endpoint: "https://<account_id>.r2.cloudflarestorage.com", region: "auto", pathStyle: true, key: "adm_preset_r2" },
  minio: { endpoint: "http://localhost:9000", region: "us-east-1", pathStyle: true, key: "adm_preset_minio" },
  oss:   { endpoint: "https://oss-cn-hangzhou.aliyuncs.com", region: "cn-hangzhou", pathStyle: false, key: "adm_preset_oss" },
  cos:   { endpoint: "https://cos.ap-guangzhou.myqcloud.com", region: "ap-guangzhou", pathStyle: false, key: "adm_preset_cos" }
};
$("s3Preset").onchange = () => {
  const p = S3_PRESETS[$("s3Preset").value];
  if (!p) { $("s3PresetHint").textContent = ""; return; }
  $("setS3Endpoint").value = p.endpoint;
  $("setS3Region").value = p.region;
  $("setS3PathStyle").checked = p.pathStyle;
  $("s3PresetHint").textContent = t(p.key);
};

/* Items list */
let offset = 0, lastTotal = 0;
const LIMIT = 50;
async function loadItems() {
  const q = encodeURIComponent($("q").value.trim());
  const r = await api("/api/admin/items?limit=" + LIMIT + "&offset=" + offset + (q ? "&q=" + q : ""));
  if (r.status !== 200) return;
  lastTotal = r.body.total || 0;
  const maxOffset = lastTotal > 0 ? Math.floor((lastTotal - 1) / LIMIT) * LIMIT : 0;
  if (offset > maxOffset) { offset = maxOffset; return loadItems(); }
  const totalPages = Math.max(1, Math.ceil(lastTotal / LIMIT));
  const curPage = Math.floor(offset / LIMIT) + 1;
  $("itemsTotal").textContent = t("adm_total_items", { n: lastTotal });
  $("pageInfo").textContent = t("adm_page_info", { cur: curPage, total: totalPages });
  $("btnPrev").disabled = offset <= 0;
  $("btnNext").disabled = offset + LIMIT >= lastTotal;
  const tb = $("itemsBody"); tb.innerHTML = "";
  r.body.items.forEach(it => {
    const tr = document.createElement("tr");
    const encTag = it.encrypted ? ("E2EE" + (it.crypto_ver ? " v" + it.crypto_ver : "")) : t("adm_plain_badge");
    const dlTxt = it.burn ? (it.downloads + "/1 (" + t("burn_label") + ")") : (it.max_downloads > 0 ? (it.downloads + "/" + it.max_downloads) : String(it.downloads));
    const cells = [
      ["mono", it.code],
      ["", it.kind === "file" ? t("type_file") : t("type_text")],
      ["", encTag],
      ["", fmtSize(it.size)],
      ["", backendLabel(it.backend)],
      ["", fmtTime(it.created)],
      ["", fmtTime(it.expires)],
      ["", dlTxt]
    ];
    cells.forEach(([cls, val]) => { const td = document.createElement("td"); if (cls) td.className = cls; td.textContent = val; tr.appendChild(td); });
    const td = document.createElement("td");
    const del = document.createElement("button");
    del.className = "btn danger small"; del.textContent = t("adm_delete");
    del.onclick = async () => {
      if (!confirm(t("adm_confirm_del", { code: it.code }))) return;
      del.disabled = true;
      const dr = await api("/api/admin/items/" + it.code, { method: "DELETE" });
      if (dr.status !== 200) { del.disabled = false; return; }
      loadItems(); loadStats();
    };
    td.appendChild(del); tr.appendChild(td);
    tb.appendChild(tr);
  });
}
$("btnSearch").onclick = () => { offset = 0; loadItems(); };
$("btnRefresh").onclick = () => { loadItems(); loadCollectBoxes(); loadStats(); };
$("btnPrev").onclick = () => { offset = Math.max(0, offset - LIMIT); loadItems(); };
$("btnNext").onclick = () => { if (offset + LIMIT < lastTotal) { offset += LIMIT; loadItems(); } };

/* Collect Boxes table */
async function loadCollectBoxes() {
  const r = await api("/api/admin/collect");
  if (r.status !== 200 || !r.body) return;
  const tb = $("collectBody"); tb.innerHTML = "";
  (r.body.boxes || []).forEach(b => {
    const tr = document.createElement("tr");
    const cells = [
      ["mono", b.drop_code],
      ["", b.title],
      ["", b.submitted_count + "/" + b.max_files],
      ["", fmtSize(b.total_size)],
      ["", fmtTime(b.expires)],
      ["", t(b.is_closed ? "col_status_closed" : "col_status_open")]
    ];
    cells.forEach(([cls, val]) => { const td = document.createElement("td"); if (cls) td.className = cls; td.textContent = val; tr.appendChild(td); });
    const td = document.createElement("td");
    const del = document.createElement("button");
    del.className = "btn danger small"; del.textContent = t("adm_delete");
    del.onclick = async () => {
      if (!confirm(t("adm_confirm_del", { code: b.drop_code }))) return;
      await api("/api/admin/collect/" + b.drop_code, { method: "DELETE" });
      loadCollectBoxes(); loadStats();
    };
    td.appendChild(del); tr.appendChild(td);
    tb.appendChild(tr);
  });
}

/* Password update */
$("btnPw").onclick = async () => {
  const r = await api("/api/admin/password", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ current: $("pwCur").value, new: $("pwNew").value }) });
  if (r.status === 200) { setMsg("msgPw", t("adm_pw_ok"), true); $("pwCur").value = ""; $("pwNew").value = ""; }
  else setMsg("msgPw", t("adm_save_fail", { err: (r.body && r.body.error) || r.status }), false);
};

(async function boot() {
  try { await Promise.all([loadDict(lang), lang === "zh-CN" ? Promise.resolve() : loadDict("en")]); }
  finally { applyLang(); document.body.classList.remove("i18n-pending"); }
  checkLogin();
})();
