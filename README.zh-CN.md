<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/server-hero-zh-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/server-hero-zh-light.svg">
    <img alt="Monis Server" src="docs/assets/server-hero-zh-light.svg" width="100%">
  </picture>
</p>

<p align="center">
  <a href="README.md">English</a> | <strong>简体中文</strong>
</p>

<p align="center">
  <a href="https://github.com/monislabs/coordinator/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/monislabs/coordinator/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/License-Apache_2.0-2563EB.svg"></a>
  <a href="go.mod"><img alt="Go 1.25+" src="https://img.shields.io/badge/Go-1.25+-00ADD8.svg"></a>
  <a href="https://monislabs.com"><img alt="Website" src="https://img.shields.io/badge/Website-monislabs.com-0F172A.svg"></a>
</p>

**Monis Server**（`monis-server`）是 **[Monis](https://monislabs.com)** 官方开源的自建信令与 STUN 寻址服务端，支持从 iPhone、iPad 或另一台 Mac 跨网络远程访问你的 Mac。

Monis 默认已内置即开即用的跨网连接服务，普通用户无需额外部署。如果你希望设备准入校验与跨网握手完全运行在自有云主机或企业内网中，只需将 **Monis Server** 部署到任意 Linux 服务器即可。服务端编译为单个静态 Go 二进制文件（常驻内存低于 `15 MB`），**绝不中转、解密或留存**任何桌面画面、音频、键鼠触控、终端会话、剪贴板或文件内容。

---

## 工作原理

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/server-architecture-zh-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/server-architecture-zh-light.svg">
    <img alt="Monis Server 架构图" src="docs/assets/server-architecture-zh-light.svg" width="100%">
  </picture>
</p>

- **画面与数据 100% 设备直连：** 完成公网地址发现后，桌面视频流、远端系统声音、触控与键鼠操作、原生 PTY 终端及共享文件全部在你的 Apple 设备之间通过端到端加密 WebRTC（`DTLS-SRTP` / `SCTP`）点对点直传。
- **默认关闭的白名单准入：** 未获授权的陌生设备无法接入 `/v1/ws`。只有持一次性短效连接码完成验证（或由管理员手动加入白名单）的设备才被允许参与握手。
- **后量子混合密码学保护：** 设备注册与信令消息采用 **NIST FIPS 204（`ML-DSA-65 + Ed25519`）** 双重数字签名；两端会话密钥通过 **NIST FIPS 203（`X25519MLKEM768`）** 与 `256 位` 本地配对密钥端到端派生。
- **裸公网 IP 与自有域名同样省心：** 无需购买域名也能安全启用 TLS 1.3。`quickstart` 会自动生成专用 P-256 根证书并内嵌至连接码中，Mac 与 iPhone 粘贴连接码即可完成证书锚定校验，无需在系统里手动安装描述文件；同时也原生支持 Let's Encrypt 等公共域名证书。

---

## 三步完成私有化部署

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/server-workflow-zh-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/server-workflow-zh-light.svg">
    <img alt="三步完成部署流程" src="docs/assets/server-workflow-zh-light.svg" width="100%">
  </picture>
</p>

### 环境要求与防火墙端口

任意具备可达 IP（公网 IPv4 / IPv6，或内网 / Tailscale 地址）的 Linux 云主机（`x86_64` 或 `arm64`，`512 MB` 以上内存即可）或 macOS 主机。请在云安全组或系统防火墙放行以下两个入站端口：

| 端口 | 协议 | 用途说明 |
| :--- | :--- | :--- |
| **`8443`** | **TCP** | TLS 1.2/1.3 WebSocket 信令握手（`/v1/ws`）及健康检查（`/healthz`） |
| **`3478`** | **UDP** | 内置零依赖 RFC 5389 STUN 服务，辅助设备完成 P2P 直连打洞 |

### 方式一：一行命令自动部署（Linux 云主机推荐）

自动完成二进制构建、生成 TLS 证书与 `/var/lib/monis-coordinator/config.json`、启用加固版 `systemd` 常驻服务（或自动回退至 Docker Compose）、检查 `/healthz` 存活，并在终端直接输出单行 **Mac 连接码**：

```bash
curl -fsSL https://monislabs.com/selfhost.sh | sudo bash
```

如需指定自定义域名或自定义端口：

```bash
curl -fsSL https://monislabs.com/selfhost.sh | sudo bash -s -- --host coord.example.com --port 8443 --stun-port 3478
```

### 方式二：Docker Compose 部署

容器默认以非特权用户（`65532:65532`）和只读根文件系统（`read_only: true`）运行：

```bash
git clone https://github.com/monislabs/coordinator.git monis-server
cd monis-server

# 1. 构建本地镜像
docker compose -f deploy/docker-compose.yml build

# 2. 初始化证书与配置并打印连接码（省略 --host 时自动探测公网 IPv4）
docker compose -f deploy/docker-compose.yml run --rm coordinator \
  quickstart --host YOUR_SERVER_IP

# 3. 后台启动并验证健康状态
docker compose -f deploy/docker-compose.yml up -d
curl -fsSk https://127.0.0.1:8443/healthz
```

### 方式三：源码编译运行（`Go 1.25+`）

```bash
git clone https://github.com/monislabs/coordinator.git monis-server
cd monis-server
make build

./bin/monis-server quickstart --state-dir /var/lib/monis-coordinator --host YOUR_SERVER_IP
./bin/monis-server serve --state-dir /var/lib/monis-coordinator
```

---

## 在客户端接入自建节点

1. **接入你的 Mac：**
   - 复制终端输出的整行 **`[Mac Connection Code]`**（形如 `{"version":1,"kind":"mac_server_invitation",...}`）。
   - 打开 **Mac 端 Monis -> 设置 -> 连接服务 -> 自建服务**，粘贴连接码并点击 **连接**。
2. **配对你的 iPhone 或 iPad：**
   - **扫码自动准入（推荐）：** Mac 接入成功后，点击 Mac 端 **添加设备**，直接用 **iPhone 或 iPad 端 Monis** 扫描屏幕上的配对码。Mac 会自动通过加密通道向自建节点签发客户端准入凭证，无需再回服务器敲命令。
   - **单独使用客户端连接码（可选）：** 如需异地提前为移动设备配置服务器，也可在 **iPhone / iPad 端 Monis -> 设置 -> 连接服务 -> 自建服务** 中粘贴 **`[iPhone / iPad Connection Code]`**（`client_server_invitation`）。

> **有效期提示：** 连接码为一次性单设备凭证，默认有效期 **9 分 50 秒**（`--ttl 590s`，上限 `10m`）。过期后可随时用下方 `monis-server invite` 重新生成。

---

## 日常运维命令速查

*（注：安装程序会同时提供 `monis-server` 与兼容别名 `monis-coordinator`。若使用 Docker Compose 部署，请在命令前加上 `sudo docker exec monis-coordinator`。）*

| 运维场景 | 命令 |
| :--- | :--- |
| 为新的 Mac 签发单次连接码 | `sudo monis-server invite --role host` |
| 为 iPhone / iPad 签发单次连接码 | `sudo monis-server invite --role client` |
| 查看或吊销未使用的连接码 | `sudo monis-server invite list`<br>`sudo monis-server invite revoke --invitation-id <id>` |
| 查看当前白名单中的所有设备 | `sudo monis-server allowlist list` |
| 立即移除并断开指定设备（在线热更新，免重启） | `sudo monis-server allowlist remove --device-id <64位hex设备ID>` |
| 离线校验配置权限与 TLS 证书链有效性 | `sudo monis-server validate --state-dir /var/lib/monis-coordinator` |
| 导出不含任何密钥的公开服务描述 JSON | `sudo monis-server export-profile --state-dir /var/lib/monis-coordinator --print-digest` |

### 接入自有域名证书（Let's Encrypt / ACME）

若使用自有域名并已配置公共 CA 证书，在 `quickstart` 与 `serve` 中传入 `--tls-cert` 与 `--tls-key` 即可；证书续期写入磁盘后会自动无感热加载：

```bash
sudo monis-server quickstart \
  --state-dir /var/lib/monis-coordinator \
  --host coord.example.com \
  --tls-cert /etc/letsencrypt/live/coord.example.com/fullchain.pem \
  --tls-key /etc/letsencrypt/live/coord.example.com/privkey.pem
```

---

## 安全架构速览

| 安全层级 | 核心机制 | 安全边界保障 |
| :--- | :--- | :--- |
| **端到端密钥建立** | `X25519MLKEM768`（NIST FIPS 203）+ `256 位` 配对密钥（`HKDF-SHA256`） | 抵御“先截获密文、未来量子计算解密”威胁 |
| **设备身份与信令** | `ML-DSA-65`（NIST FIPS 204）+ `Ed25519` 双重签名校验 | 全链路防篡改，首次验证后自动固化公钥防止降级攻击 |
| **音画与控制数据面** | 设备直连 WebRTC `DTLS-SRTP` / `SCTP`（SDP 指纹经 `HMAC-SHA256(sessionKey)` 端到端认证） | 即使信令节点完全失陷，也无法对媒体流实施中间人替换 |
| **传输层 TLS** | TLS 1.2/1.3 配合内嵌 P-256 根证书锚定（`pinned_ca_der`）或公共 CA | 裸公网 IP 与域名均执行严格的证书链与主机名校验 |
| **服务端状态落盘** | `0600` 原子替换 + `flock` 文件锁 + 单向 `SHA-256` 邀请校验值 | `config.json` 永不落盘明文邀请口令 |

完整密码学协议细节与安全漏洞上报方式请参阅 **[SECURITY.md](SECURITY.md)**。

---

## 目录结构

```text
.
├── cmd/
│   ├── monis-server/        # 主 CLI 入口
│   └── monis-coordinator/   # 向后兼容 CLI 别名入口
├── internal/
│   ├── auth/                # ML-DSA-65 + Ed25519 设备身份、挑战-响应双签名与 HKDF-SHA256 准入校验
│   ├── cli/                 # quickstart, serve, invite, allowlist, validate, export-profile 命令实现
│   ├── config/              # 0600 原子配置持久化、flock 文件锁、P-256 PKI 与叶子证书自动续期
│   ├── protocol/            # 规范化二进制签名转录、信令信封校验与 PublicServiceProfile
│   ├── rendezvous/          # 零知识光学配对寻址缓存（自动过期回收）
│   ├── server/              # TLS 1.2/1.3 WebSocket 协调服务（/v1/ws, /healthz）与多维限流
│   └── stun/                # 零依赖 RFC 5389 UDP STUN 响应器（:3478/udp）
├── deploy/                  # 生产级 Docker Compose 与加固版 systemd 服务单元
└── scripts/install.sh       # 支持幂等重跑的 Linux/macOS 一键安装脚本
```

## 相关链接与开源协议

- **Monis 官方网站：** [monislabs.com](https://monislabs.com)
- **客户端问题反馈与版本动态：** [github.com/monislabs/monis](https://github.com/monislabs/monis)
- **安全策略与漏洞上报：** [SECURITY.md](SECURITY.md)（`security@monislabs.com`）
- **开源协议：** [Apache License 2.0](LICENSE) — Copyright 2026 Monis Labs LLC.
