# 文件快递柜 · FileCodeBox

浏览器端加密的文件与文字传输工具：寄件人上传文件或文字，得到一个 6 位取件码；
取件人凭码取件，或打开取件链接直接下载。服务器只存密文。

线上实例：[wjkdg.com](https://wjkdg.com) / [filecodebox.com](https://filecodebox.com)

<img src="static/favicon.svg" width="96" alt="文件快递柜图标">

## 特性

- **端到端加密**：内容在浏览器里用 AES-256-GCM（WebCrypto）加密后才上传，服务器拿到的只有密文
- **取件码即钥匙**：加密密钥由取件码在浏览器里派生（新件使用内存型慢哈希 Argon2id，旧件的 PBKDF2 派生继续兼容），服务器不知道取件码就解不开；取件链接 `/#取件码` 打开即自动取件解密
- **文件与文字**：单文件默认最大 1 GB（后台可调，最高 10 GB；多文件打包时按总和计同一上限）、一次最多 30 个文件（自动打包），文字粘贴即传
- **有效期与阅后即焚**：1 小时 / 1 天 / 7 天 / 30 天到期自动清理，可选取走一次即销毁
- **多存储后端**：本机磁盘 / S3 兼容对象存储（AWS S3、Cloudflare R2、MinIO、阿里云 OSS、腾讯云 COS，后台带服务商预设）/ WebDAV（Nextcloud、群晖、Alist，支持 Basic/Digest 认证）/ FTP·FTPS / SFTP；全部流式存取（S3 大文件走 multipart 分片上传，突破单次 PUT 5 GB 上限；下载支持 Range 并行），每件记录自己的后端，切换默认存储不影响旧件取件
- **收件箱**：发一个投递链接向多人收文件，提交者在浏览器里用你的公钥（ECDH P-256）加密，私钥只在管理链接里，服务器只存密文；可设截止时间、单文件上限，管理页逐个下载解密、可封箱
- **后台管理**：件数/容量/磁盘概览，单文件大小、总件数、单 IP 日上传数、文字字数等限制可调，存储配置与连接测试，文件列表与删除
- **为长距离传输优化**：分片并行上传接口（4 MB 分片、多连接并发、单片重试）与 Range 并行下载
- **零数据库服务依赖**：Python + Flask + SQLite，Docker 一条命令部署
- **多语言界面**：简体中文 / 繁體中文 / English / 日本語 / 한국어，按浏览器语言自动匹配，右上角可手动切换并记住选择；移动端优先设计

## 快速开始

完整图文步骤见 [安装与使用文档](docs/INSTALL.md)（部署、反代配置、后台设置、五种存储后端的填法、备份升级、常见问题）。

方式一，Docker Compose（推荐，直接拉预构建镜像，amd64/arm64 都有）：

```yaml
services:
  filecodebox:
    image: 52799chen/filecodebox:latest
    container_name: filecodebox
    restart: unless-stopped
    ports:
      - "3003:8000"
    volumes:
      - ./data:/data
    environment:
      - TZ=Asia/Shanghai
```

保存为 `docker-compose.yml` 后执行 `docker compose up -d` 即可，不用下载源码。NAS 上把这段粘进 Docker 的 Compose 创建项目也能用。

- 前台：http://localhost:3003
- 后台：http://localhost:3003/admin — 默认密码 `admin123`，首次登录后必须修改才能进入后台

方式二，纯 Python（不用 Docker，Python 3.10+）：

```bash
git clone https://github.com/ChenJay88/filecodebox.git
cd filecodebox
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
DATA_DIR=./data gunicorn -b 127.0.0.1:8000 -w 2 --threads 4 --timeout 300 app:app
```

- 前台：http://localhost:8000（注意纯 Python 是 **8000** 端口，Docker Compose 对外才是 3003）
- 后台：http://localhost:8000/admin — 默认密码同样是 `admin123`，首次登录强制修改
- 临时试跑也可以 `DATA_DIR=./data python3 app.py`（同样监听 8000）；长期运行请用上面的 gunicorn，并用 systemd 等方式守护进程，详见安装文档

生产环境建议在前面加一层 nginx/Caddy 反向代理并启用 HTTPS
（WebCrypto 只在 HTTPS 或 localhost 下可用）。`client_max_body_size` 需不小于后台设置的文件上限。

## 安全模型

- 密钥派生（带版本号，存于每件的 `kdf` 字段）：v2 `Argon2id(code, salt="wjkdg.com:"+code, t=3, m=64MiB, p=1)`（argon2-browser，WASM）→ AES-256-GCM；v1 `PBKDF2-SHA256(..., 600000)` 仅用于打开旧件；IV 随机，密文格式为 `IV || ciphertext`
- 取件码空间为 31 个字符的 6 位组合；慢速 KDF 让离线爆破成本很高，但取件码本质上就是密码，请勿公开传播
- 旧版本（随机密钥放链接 `#CODE.key` 格式）的件仍可通过原链接取件，条目以 `kdf` 标志区分
- 后台密码以哈希存储（Werkzeug），登录失败按真实 IP 限速；各存储后端的密钥只存服务器数据库，后台页面只显示是否已设置

## 存储后端

在后台「存储设置」里配置并测试连接，然后切换「新上传默认存储」即可。
已存件的密文留在原后端，取件时按记录回源，不受切换影响。

| 后端 | 适用 | 说明 |
|---|---|---|
| 本机磁盘 | 默认，零配置 | 存在数据目录 `blobs/`，有磁盘空闲保护 |
| S3 兼容 | AWS S3 / Cloudflare R2 / MinIO / 阿里云 OSS / 腾讯云 COS | 后台有服务商预设；>64 MB 自动 multipart 分片上传 |
| WebDAV | Nextcloud / 群晖 / Alist 等 | Basic 与 Digest 认证、重定向都支持 |
| FTP / FTPS | 传统虚拟主机、NAS | 支持显式 TLS（AUTH TLS） |
| SFTP | 任意 SSH 服务器 | 密码认证；首次连接自动接受主机密钥 |

无论存到哪个后端，上传都先在本机临时目录拼装、取件时经本机流式转发
（不占内存），所以本机临时空间要够放下最大的单件。存储密钥只存服务器
数据库，后台只显示是否已设置，可单独清除。后续新增后端：在
`storage_save / storage_stream / storage_delete` 分发里加分支即可。

### Cloudflare R2 配置

免费额度：10GB 存储 + 每月 100 万次写入 / 1000 万次读取，下载免费（开通需绑支付方式，免费额度内不扣费）。快递柜存的是密文，桶无需公开访问。

1. Cloudflare 后台 → R2 → 创建桶（如 `wjkdg-storage`），保持私有。
2. R2 → 管理 API 令牌 → 创建令牌，权限「对象读和写」，范围限定该桶。
3. 快递柜后台 → 存储设置 → S3 兼容，选 Cloudflare R2 预设：Endpoint `https://<account_id>.r2.cloudflarestorage.com`，Region `auto`，Path-style 勾选，填桶名与密钥，测试连接后切换为默认存储。

## 图标

站点图标为手工绘制的 SVG（`static/favicon.svg`，快递柜柜格 + 锁孔），
PNG/ICO 为生成产物，不入库。在本地生成：

```bash
pip install Pillow
python tools/generate_icons.py
```

## 目录结构

```
app.py                  # 全部后端（API、存储层、后台接口）
static/index.html       # 前台（寄件/取件，含浏览器端加密）
static/admin.html       # 后台管理页
static/favicon.svg      # 图标源文件
tools/generate_icons.py # 由 SVG 几何生成 PNG/ICO 图标
Dockerfile / docker-compose.yml
data/                   # 运行时数据（SQLite、密文、初始密码），不入库
```

## 更新日志

### v1.2.0（2026-12-20）
- 项目更名 FileCodeBox，发布 GHCR / Docker Hub 预构建镜像（amd64/arm64），Compose 粘贴即部署
- 默认管理员密码 `admin123`，首次登录强制修改；忘记密码可用 `data/reset-password.txt` 重置
- 防刷：Cloudflare Turnstile 人机验证（后台可选）、每 IP 每日流量上限、取件码防扫限流
- S3 下载加速域名（R2 自定义域名走 CF 边缘，后台可选）
- 上传/取件优化：并发调整、进度不回退、一键下载全部、微信内提前提示用浏览器
- 后台补齐单个文件上限、文件数量等传输设置，前台同步生效

## 打赏支持

为爱发电，服务器和存储都是自费。如果这个工具帮到你，欢迎扫码打赏 ❤

| 微信 | 支付宝 |
|---|---|
| ![微信打赏](https://ceoimg.com/i/2026/12/20/a1oajr.png) | ![支付宝打赏](https://ceoimg.com/i/2026/12/20/a1idvr.jpg) |

## License

MIT

## 更新

```bash
chmod +x update.sh  # 首次需给执行权限
./update.sh         # 自动备份数据、拉新代码、重建容器
```
