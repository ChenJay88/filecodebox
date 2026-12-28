# 文件快递柜 · FileCodeBox

浏览器端加密的文件与文字快传工具（v2.2.5）：普通/高强度两种加密模式、全后端流式大文件传输、离线二维码扫码快取、WebRTC P2P 直传、反向收集箱、CLI 终端快传、MCP 2.0（AI Agent 接入）与 Webhook 事件通知，零外部数据库依赖，Docker 一条命令即可部署。

线上实例：[wjkdg.com](https://wjkdg.com) / [filecodebox.com](https://filecodebox.com)

<img src="static/favicon.svg" width="96" alt="文件快递柜图标">

## 核心特性

- **浏览器端加密（v4 AAD 流式），普通/高强度两种模式**：浏览器使用 WebCrypto `AES-256-GCM` 按 8 MiB 分片加密并绑定 `fcb-v4:{file}:{chunk}:{part|final}` AAD 防重排与截断，服务器只存密文、不知文件名与 MIME；完整向后兼容旧版 v0/v1/v2/v3 存量件。
  - **普通模式**：密钥由 6 位取件码经 **Argon2id (WASM, 64 MiB)** 派生。取件码会发送给服务器查询，服务器理论上可据此解密——防的是存储层泄漏与被动窥探，不是服务器本身。
  - **高强度模式（真端到端）**：额外生成 12 位链接专属密钥（`#CODE.secret`，只在链接 fragment 里、永不发送给服务器），连服务器也解不开；取件必须用完整链接。
- **全后端 GB 级流式直传与零内存解密落盘**：S3/R2 走浏览器直传；本机磁盘 / WebDAV / FTP·FTPS / SFTP 同样走 8 MiB 服务端分片流式加密（突破 500 MB 内存限制，单文件最高 10 GB、总计最高 30 GB）；下载通过自定义 Service Worker（`sw.js` 背压流式落盘，~32 MB 内存不 OOM）支持全部 5 种存储后端。
- **灵活有效期与取件次数限制**：支持 10 分钟 / 1 小时 / 6 小时 / 1 天 / 7 天 / 30 天到期自动清理，支持自定义最大取件次数（1/3/5/10/50 次或无限次）及阅后即焚（1 次即毁）。
- **WebRTC P2P 直传**：双方同时在线时通过多 Worker 安全的 SSE 信令建立点对点连接，文件不经过服务器存储；NAT 受限时可一键切换加密存柜，接收方自动跳转取件。**注意：WebRTC 会向对方及 STUN 服务器暴露双方真实 IP**；后台配置 TURN 后可开启「强制 TURN 中继」（`iceTransportPolicy=relay`）隐藏双方 IP（静态 TURN 凭据会下发给房间创建/加入者，请轮换并给 coturn 设配额）。取件码长度可在后台设置为 6–10 位（默认 6，存量码不受影响）；普通模式仍建议敏感内容使用高强度模式。
- **加密收件箱（Inbox，端到端）**：箱主浏览器生成 ECDH P-256 密钥对，公钥存服务器、私钥只在管理链接 fragment 里；投递者用临时 ECDH + AES-256-GCM 加密文件与文件名后投递，服务器全程只见密文。适合收敏感材料。
- **反向收集箱（Collect Box，明文）**：适合老师收作业、团队收材料——投递者写隔离（不可见他人文件，支持限制后缀/份数/附言），箱主凭私有管理链接查看、封箱或一键服务端流式打包 ZIP 下载。**注意：Collect 是明文投递，服务器可以读取提交内容**，与上面的加密收件箱不同；后缀限制只是体验约束、不是安全边界。
- **CLI 终端快传 + MCP 2.0 + Webhook**（CLI/MCP 为**明文**通道，服务器可读内容；CLI 默认关闭、需管理员在后台显式开启，MCP 默认要求 Bearer 令牌）：
  - `curl -T file https://host/upload/file.zip?format=code` 一行命令快传，`curl https://host/raw/CODE` 直接拉取（自动拦截 E2EE 密文且不消耗次数）。
  - Streamable HTTP `/mcp`（JSON-RPC `2025-03-26`）：提供 `share_text`、`share_file`、`share_parcel`、`pickup_code`（拒绝解密 E2EE）、`create_drop_slot`、`check_drop_slot`（支持长轮询等待人类投递）、`create_upload_ticket`（一次性流式 PUT 大文件票据）。
  - Webhook 支持飞书 / 钉钉 / Bark / 通用 JSON + `X-FCB-Signature` HMAC-SHA256 签名（签名含 `X-FCB-Timestamp` 时间戳防重放），内置严格 SSRF/DNS 防护与禁重定向；**不推送取件码/投递码与标题**，仅推送类型/大小等非敏感元数据。
- **深色模式、PWA 与离线二维码**：支持跟随系统 / 浅色 / 深色三态切换；安装 PWA 后可从手机系统相册/文件分享菜单直接寄件；寄件链接、高强度加密链接、P2P 房间与反向收集箱全部支持**纯本地离线生成标准 SVG 二维码**（不请求外部接口，零密钥泄漏风险），手机扫码即开。
- **公网防刷与生产级安全基线**：首次访问 `/admin` 向导初始化管理员密码（取消固定默认密码，保留 `data/reset-password.txt` 救援）、`TRUSTED_PROXIES` 反代头防伪造、出站 SSRF 防护、Cloudflare Turnstile 人机验证、单 IP 日次数与日流量限制、本机磁盘保底空间保护、多 Worker 清理文件锁、自适应 HTTPS Cookie。
- **5 语种独立语言包**：简体中文 / 繁體中文 / English / 日本語 / 한국어，前后台全部由 `/static/i18n/*.json` 驱动。

## 快速开始

方式一，Docker Compose（推荐，amd64/arm64 预构建镜像）：

```yaml
services:
  filecodebox:
    image: 52799chen/filecodebox:latest
    container_name: filecodebox
    restart: unless-stopped
    ports:
      - "127.0.0.1:3003:8000"  # only expose via reverse proxy; LAN-only NAS may use "3003:8000" + firewall
    volumes:
      - ./data:/data
    environment:
      - TZ=Asia/Shanghai
      # 若前面有 Nginx / Caddy 反代，请填入反代网段以正确识别真实 IP
      # - TRUSTED_PROXIES=127.0.0.1,172.16.0.0/12
```

> 升级/首次部署注意：容器以非 root（uid/gid 10001，不支持 PUID/PGID）运行。启动前先 `mkdir -p ./data && chown -R 10001:10001 ./data`（目录不存在时 Docker 以 root 创建、容器写不进去，不要依赖自动生成；也不要用 `chmod 777` 代替）。应用启动时会尝试把 data/blobs/tmp 收紧为 700、数据库文件 600，挂载盘拒绝 chmod 时仅告警不阻断启动，请自行核查属主。**数据目录必须在宿主机本地 SSD/NVMe（或 NAS 本地卷）上：SQLite WAL 不能放在 NFS/SMB/CIFS、云同步盘或 FUSE 上，也不要两个容器共享同一 data 目录。** 生产硬化（read_only/cap_drop/日志轮转/healthcheck/stop_grace_period）见仓库 `docker-compose.yml`，生产 nginx 示例见 `docs/INSTALL.md`。

启动后访问：
- 前台：`http://localhost:3003`
- 后台：`http://localhost:3003/admin` — **首次访问直接通过初始化向导设置管理员密码**（老版本升级会自动保留原有密码与全部存量密文）。

方式二，纯 Python（Python 3.10+）：

```bash
git clone https://github.com/ChenJay88/filecodebox.git
cd filecodebox
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
DATA_DIR=./data gunicorn -b 127.0.0.1:8000 -w 2 --threads 40 --timeout 1800 app:app
# 与 Docker 镜像一致：每 worker 40 线程。长连接各自有上限（SSE 默认
# 12/进程、MCP 长轮询 4/进程），占满后仍有充足线程处理普通访问。
# --timeout 1800 覆盖慢速 10GB 流式传输；不要加 --max-requests，
# 避免 worker 回收与长传输竞态。反代侧大文件请配
# proxy_request_buffering off 与足够大的 proxy_read/send_timeout。
```

## 终端快传（CLI）示例

```bash
# 上传文件并直接返回取件码（2 小时过期，最多取 3 次）
code=$(curl -fsS -T ./archive.zip \
  -H 'X-FCB-Expire-Style: hour' -H 'X-FCB-Expire-Value: 2' \
  -H 'X-FCB-Max-Downloads: 3' \
  'https://your-host/upload/archive.zip?format=code')

# 直接下载原文
curl -fsSLOJ "https://your-host/raw/$code"  # -J 按服务端 Content-Disposition 保存原始文件名
```

## MCP 2.0（AI Agent 接入）

在支持 Streamable HTTP MCP 的客户端添加地址 `https://your-host/mcp`。如开启了 `mcp_require_token` 或关闭了公开上传，请在后台「安全与反代网络」生成 API Bearer 令牌并配置 `Authorization: Bearer <token>`。**推荐使用作用域令牌**（后台可创建 `mcp` / `cli` / `admin` 作用域、带过期时间、可单独吊销）：`mcp` 令牌只能用 MCP、`cli` 令牌只能获得 CLI 上传特权，都不能访问后台 API；旧版单令牌仍为全量 admin 作用域。改密码或救援重置会吊销全部令牌。

## 目录结构

```text
app.py                  # Gunicorn / Flask 启动入口（兼容 app:app）
fcb/
  __init__.py           # 应用工厂、自适应 Secure Cookie、CSP 安全头
  config.py             # 默认配置、路径与常量
  db.py                 # SQLite WAL 连接与只增不删兼容迁移
  security.py           # 可信代理 IP、SSRF/DNS 校验、限流、Turnstile、令牌鉴权
  storage.py            # 本地 / S3(SigV4) / WebDAV / FTP·FTPS / SFTP 流式存储
  webhooks.py           # 异步 Webhook 分发（飞书/钉钉/Bark/JSON + HMAC）
  zip_stream.py         # 零依赖流式 ZIP 生成器
  cleanup.py            # 跨平台多 Worker 文件锁定时清理
  routes/               # public / admin / inbox / p2p / collect / cli / mcp 路由蓝图
static/                 # 零构建前端（index/admin/app/features/sw/manifest + 5 语言包）
tests/                  # pytest 全量自动化测试套件
```

## 更新与回滚

- 使用 `./update.sh` 更新会自动打包备份 `data/` 并拉取最新代码。
- 如需回滚至 v1.2.0 稳定基线，仓库已保留永久快照分支 `backup/v1.2.0` 与标签 `v1.2.0-backup`。

## License

MIT

## 运维说明

- 健康检查：`GET /healthz` 存活（进程在即 200，Docker HEALTHCHECK 用它）、`GET /api/health` 就绪（DB + tmp/blobs 可写）。
- 结构化日志：`FCB_LOG_FORMAT=json` 输出单行 JSON（字段白名单 + 令牌脱敏），`FCB_LOG_LEVEL=INFO` 可见请求日志（只记路由模板，不记取件码/票据）；默认 text/WARNING。Gunicorn access log 仍为文本。
- 路线图（未实现）：ASGI 迁移、可选 Redis、分片断点续传——当前以 2 worker × 40 线程 + 长连接分项上限（SSE 12/进程、MCP 长轮询 4/进程）承压。
