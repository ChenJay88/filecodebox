"use strict";
const $ = id => document.getElementById(id);
function fmtSize(n) { if (n < 1024) return n + " B"; if (n < 1048576) return (n / 1024).toFixed(1) + " KB"; if (n < 1073741824) return (n / 1048576).toFixed(2) + " MB"; return (n / 1073741824).toFixed(2) + " GB"; }
function fmtTime(ts) { const d = new Date(ts * 1000); return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0") + " " + String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0"); }
async function api(path, opts) {
  try {
    const r = await fetch(path, opts);
    let body = null;
    try { body = await r.json(); } catch (e) {}
    return { status: r.status, body };
  } catch (e) {
    return { status: 0, body: { error: "network_error" } };
  }
}
function setMsg(id, text, ok) { const el = $(id); el.textContent = text; el.className = "msg " + (ok ? "ok" : "err"); }

async function checkLogin() {
  const r = await api("/api/admin/me");
  if (r.body && r.body.logged_in && r.body.must_change_password) { showForcePw(); }
  else if (r.body && r.body.logged_in) { showDash(); }
  else { $("loginBox").style.display = ""; $("dash").style.display = "none"; $("logoutLink").style.display = "none"; }
}
$("btnLogin").onclick = async () => {
  const r = await api("/api/admin/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password: $("loginPw").value }) });
  if (r.status === 200) { const cur = $("loginPw").value; $("loginPw").value = ""; if (r.body && r.body.must_change_password) { window._curPw = cur; showForcePw(); } else showDash(); }
  else if (r.status === 429) setMsg("loginMsg", "尝试次数太多，等 10 分钟再试。", false);
  else setMsg("loginMsg", "密码不对。", false);
};
$("loginPw").addEventListener("keydown", e => { if (e.key === "Enter") $("btnLogin").click(); });
$("logoutLink").onclick = async e => { e.preventDefault(); await api("/api/admin/logout", { method: "POST" }); location.reload(); };

function showForcePw() {
  $("loginBox").style.display = "none"; $("dash").style.display = "none";
  $("forcePwBox").style.display = ""; $("logoutLink").style.display = "";
  const curInput = $("forcePwCur");
  if (curInput) curInput.style.display = window._curPw ? "none" : "";
}
$("btnForcePw").onclick = async () => {
  const curInput = $("forcePwCur");
  const cur = window._curPw || (curInput ? curInput.value : "");
  const n1 = $("forcePwNew").value, n2 = $("forcePwNew2").value;
  if (!cur) { setMsg("forcePwMsg", "请先输入当前密码。", false); return; }
  if (n1.length < 8) { setMsg("forcePwMsg", "新密码至少 8 位。", false); return; }
  if (n1 !== n2) { setMsg("forcePwMsg", "两次输入的新密码不一致。", false); return; }
  const r = await api("/api/admin/password", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ current: cur, new: n1 }) });
  if (r.status === 200) { window._curPw = ""; $("forcePwBox").style.display = "none"; showDash(); }
  else if (r.body && r.body.error === "password_is_default") setMsg("forcePwMsg", "不能与默认密码相同。", false);
  else setMsg("forcePwMsg", "修改失败：" + (r.body && r.body.error ? r.body.error : r.status), false);
};

function showDash() {
  $("loginBox").style.display = "none"; $("forcePwBox").style.display = "none"; $("dash").style.display = ""; $("logoutLink").style.display = "";
  loadStats(); loadSettings(); loadItems(); loadInboxes();
}
async function loadStats() {
  const r = await api("/api/admin/stats");
  if (r.status !== 200) return;
  const s = r.body;
  $("stItems").textContent = s.items;
  $("stBytes").textContent = fmtSize(s.bytes);
  $("stToday").textContent = s.today_uploads;
  $("stDisk").textContent = fmtSize(s.disk.free);
  $("stBackend").textContent = { local: "本机磁盘", s3: "S3 对象存储", webdav: "WebDAV", ftp: "FTP", sftp: "SFTP" }[s.default_backend] || s.default_backend;
  const names = { local: "本机", s3: "S3", webdav: "WebDAV", ftp: "FTP", sftp: "SFTP" };
  $("stByBackend").innerHTML = Object.keys(s.by_backend).length
    ? Object.entries(s.by_backend).map(([k, v]) => (names[k] || k) + "：" + v.items + " 件 / " + fmtSize(v.bytes)).join("<br>")
    : "暂无";
}
async function loadSettings() {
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
  $("setTurnstileSite").value = s.turnstile_site_key || "";
  $("setTurnstileSecret").value = "";
  $("setTurnstileSecret").placeholder = s.turnstile_secret_key_set ? "已设置，留空不改" : "未设置";
  $("clearTurnstileSecret").checked = false;
  $("setTurnstileAppearance").value = s.turnstile_appearance || "interaction-only";
  $("setDonateWechat").value = s.donate_wechat_qr || "";
  $("setDonateAlipay").value = s.donate_alipay_qr || "";
  $("setMinFreeDisk").value = s.min_free_disk_gb ?? 15;
  $("setBackend").value = s.default_backend;
  $("setS3Endpoint").value = s.s3_endpoint;
  $("setS3Bucket").value = s.s3_bucket;
  $("setS3Region").value = s.s3_region;
  $("setS3Prefix").value = s.s3_prefix;
  $("setS3Access").value = s.s3_access_key;
  $("setS3Secret").value = "";
  $("setS3Secret").placeholder = s.s3_secret_key_set ? "已设置，留空不改" : "未设置";
  $("setS3PathStyle").checked = s.s3_path_style === "1";
  $("setS3PublicDomain").value = s.s3_public_domain || "";
  $("setDavUrl").value = s.webdav_url;
  $("setDavPrefix").value = s.webdav_prefix;
  $("setDavUser").value = s.webdav_username;
  $("setDavPass").value = "";
  $("setDavPass").placeholder = s.webdav_password_set ? "已设置，留空不改" : "未设置";
  $("setFtpHost").value = s.ftp_host || "";
  $("setFtpPort").value = s.ftp_port || 21;
  $("setFtpPrefix").value = s.ftp_prefix || "";
  $("setFtpUser").value = s.ftp_username || "";
  $("setFtpPass").value = "";
  $("setFtpPass").placeholder = s.ftp_password_set ? "已设置，留空不改" : "未设置";
  $("setFtpTls").checked = s.ftp_tls === "1";
  $("setSftpHost").value = s.sftp_host || "";
  $("setSftpPort").value = s.sftp_port || 22;
  $("setSftpPrefix").value = s.sftp_prefix || "";
  $("setSftpUser").value = s.sftp_username || "";
  $("setSftpPass").value = "";
  $("setSftpPass").placeholder = s.sftp_password_set ? "已设置，留空不改" : "未设置";
  ["clearS3Secret", "clearDavPass", "clearFtpPass", "clearSftpPass"].forEach(id => $(id).checked = false);
}
async function saveSettings(payload, msgId) {
  const r = await api("/api/admin/settings", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
  if (r.status === 200) { setMsg(msgId, "已保存。", true); loadStats(); }
  else setMsg(msgId, "保存失败：" + (r.body && r.body.error ? r.body.error : ("HTTP " + r.status)), false);
}
document.querySelectorAll("[data-save]").forEach(btn => {
  btn.onclick = () => {
    const kind = btn.getAttribute("data-save");
    if (kind === "transfer") saveSettings({
      uploads_enabled: $("setUploadsEnabled").checked ? "1" : "0",
      max_file_size_mb: $("setMaxSize").value, max_single_mb: $("setMaxSingle").value,
      max_files: $("setMaxFiles").value, max_text_chars: $("setMaxText").value,
      max_items_total: $("setMaxItems").value, max_uploads_per_ip_day: $("setMaxPerIp").value,
      max_bytes_per_ip_day_mb: $("setMaxBytesPerIp").value,
      turnstile_site_key: $("setTurnstileSite").value, turnstile_secret_key: $("setTurnstileSecret").value,
      turnstile_secret_key_clear: $("clearTurnstileSecret").checked ? "1" : "0",
      turnstile_appearance: $("setTurnstileAppearance").value, donate_wechat_qr: $("setDonateWechat").value, donate_alipay_qr: $("setDonateAlipay").value,
      min_free_disk_gb: $("setMinFreeDisk").value
    }, "msgTransfer");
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
async function testBackend(backend, msgId) {
  setMsg(msgId, "正在测试（写入并回读一个小探针文件）…", true);
  const r = await api("/api/admin/storage/test", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ backend }) });
  if (r.status === 200) setMsg(msgId, (r.body.ok ? "✓ " : "✗ ") + r.body.message, r.body.ok);
  else setMsg(msgId, "测试请求失败（HTTP " + r.status + "）", false);
}
$("btnTestS3").onclick = () => testBackend("s3", "msgS3");
$("btnTestDav").onclick = () => testBackend("webdav", "msgDav");
$("btnTestLocal").onclick = () => testBackend("local", "msgDav");
$("btnTestFtp").onclick = () => testBackend("ftp", "msgFtp");
$("btnTestSftp").onclick = () => testBackend("sftp", "msgSftp");

const S3_PRESETS = {
  aws:   { endpoint: "", region: "us-east-1", pathStyle: false,
           hint: "AWS S3：Endpoint 留空，Region 改成桶所在区域（如 ap-northeast-1），Path-style 不勾。" },
  r2:    { endpoint: "https://账户ID.r2.cloudflarestorage.com", region: "auto", pathStyle: true,
           hint: "Cloudflare R2：把 Endpoint 里的「账户ID」换成你的 Cloudflare 账户 ID，Region 填 auto，Path-style 勾选。密钥在 R2 → Manage API Tokens 创建。" },
  minio: { endpoint: "http://localhost:9000", region: "us-east-1", pathStyle: true,
           hint: "MinIO：Endpoint 填 MinIO 的 S3 API 地址（同机 Docker 网络里可用 http://minio:9000），Region 填 us-east-1，Path-style 必须勾选。" },
  oss:   { endpoint: "https://oss-cn-hangzhou.aliyuncs.com", region: "cn-hangzhou", pathStyle: false,
           hint: "阿里云 OSS：Endpoint/Region 按桶所在地域改（如 oss-cn-shanghai.aliyuncs.com / cn-shanghai），Path-style 不勾。AccessKey 建议用 RAM 子账号，只授权这个桶。" },
  cos:   { endpoint: "https://cos.ap-guangzhou.myqcloud.com", region: "ap-guangzhou", pathStyle: false,
           hint: "腾讯云 COS：Endpoint/Region 按桶所在地域改（如 cos.ap-shanghai.myqcloud.com / ap-shanghai），Path-style 不勾。密钥用 CAM 子账号，只授权这个桶。" }
};
$("s3Preset").onchange = () => {
  const preset = S3_PRESETS[$("s3Preset").value];
  if (!preset) { $("s3PresetHint").textContent = ""; return; }
  $("setS3Endpoint").value = preset.endpoint;
  $("setS3Region").value = preset.region;
  $("setS3PathStyle").checked = preset.pathStyle;
  $("s3PresetHint").textContent = preset.hint;
};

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
  $("itemsTotal").textContent = "共 " + lastTotal + " 件";
  $("pageInfo").textContent = "第 " + curPage + " / " + totalPages + " 页";
  $("btnPrev").disabled = offset <= 0;
  $("btnNext").disabled = offset + LIMIT >= lastTotal;
  const tb = $("itemsBody"); tb.innerHTML = "";
  r.body.items.forEach(it => {
    const tr = document.createElement("tr");
    const cells = [
      ["mono", it.code], ["", it.kind === "file" ? "文件" : "文字"], ["", fmtSize(it.size)],
      ["", { local: "本机", s3: "S3", webdav: "WebDAV", ftp: "FTP", sftp: "SFTP" }[it.backend] || it.backend],
      ["", fmtTime(it.created)], ["", fmtTime(it.expires)], ["", it.downloads], ["", it.burn ? "是" : ""]
    ];
    cells.forEach(([cls, val]) => { const td = document.createElement("td"); if (cls) td.className = cls; td.textContent = val; tr.appendChild(td); });
    const td = document.createElement("td");
    const del = document.createElement("button");
    del.className = "btn danger small"; del.textContent = "删除";
    del.onclick = async () => {
      if (!confirm("删除 " + it.code + "？取件人将无法再取。")) return;
      del.disabled = true;
      const dr = await api("/api/admin/items/" + it.code, { method: "DELETE" });
      if (dr.status !== 200) {
        del.disabled = false;
        alert("删除失败：" + (dr.body && dr.body.error ? dr.body.error : ("HTTP " + dr.status)));
        return;
      }
      loadItems(); loadStats();
    };
    td.appendChild(del); tr.appendChild(td);
    tb.appendChild(tr);
  });
}
$("btnSearch").onclick = () => { offset = 0; loadItems(); };
$("btnRefresh").onclick = () => loadItems();
$("btnPrev").onclick = () => { offset = Math.max(0, offset - LIMIT); loadItems(); };
$("btnNext").onclick = () => { if (offset + LIMIT < lastTotal) { offset += LIMIT; loadItems(); } };

$("btnPw").onclick = async () => {
  const r = await api("/api/admin/password", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ current: $("pwCur").value, new: $("pwNew").value }) });
  if (r.status === 200) { setMsg("msgPw", "密码已修改。", true); $("pwCur").value = ""; $("pwNew").value = ""; }
  else setMsg("msgPw", "修改失败：" + (r.body && r.body.error ? r.body.error : r.status), false);
};

async function loadInboxes() {
  const r = await api("/api/admin/inboxes");
  if (r.status !== 200) return;
  const tb = $("inboxesBody"); tb.innerHTML = "";
  $("inboxesEmpty").style.display = r.body.inboxes.length ? "none" : "";
  r.body.inboxes.forEach(ib => {
    const tr = document.createElement("tr");
    const state = ib.expires * 1000 <= Date.now() ? "已截止" : (ib.closed ? "已封箱" : "接收中");
    [["mono", ib.code], ["", ib.name], ["", ib.files + " 份"], ["", fmtSize(ib.bytes)],
     ["", fmtTime(ib.created)], ["", fmtTime(ib.expires)], ["", state]
    ].forEach(([cls, val]) => { const td = document.createElement("td"); if (cls) td.className = cls; td.textContent = val; tr.appendChild(td); });
    const td = document.createElement("td");
    const del = document.createElement("button");
    del.className = "btn danger small"; del.textContent = "删除";
    del.onclick = async () => {
      if (!confirm("删除收件箱 " + ib.code + "（" + ib.name + "）？已收文件将一并删除。")) return;
      del.disabled = true;
      const dr = await api("/api/admin/inboxes/" + ib.code, { method: "DELETE" });
      if (dr.status !== 200) { del.disabled = false; alert("删除失败：" + (dr.body && dr.body.error ? dr.body.error : ("HTTP " + dr.status))); return; }
      loadInboxes(); loadStats();
    };
    td.appendChild(del); tr.appendChild(td);
    tb.appendChild(tr);
  });
}

checkLogin();
