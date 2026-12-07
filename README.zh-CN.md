<img src="docs/assets/app-icon.png" width="64" height="64" alt="Monis Server">

# Monis Server

**[Monis Remote](https://github.com/monislabs/monis-remote/blob/main/README.zh-CN.md)** 官方开源的点对点信令与 RFC 5389 STUN 寻址服务端 —— 由 **[Monis Labs](https://github.com/monislabs)** 维护。

[![CI](https://github.com/monislabs/coordinator/actions/workflows/ci.yml/badge.svg)](https://github.com/monislabs/coordinator/actions/workflows/ci.yml) · [English](README.md) · **简体中文** · [Monis Remote](https://github.com/monislabs/monis-remote/blob/main/README.zh-CN.md) · [SECURITY.md](SECURITY.md) · [monislabs.com](https://monislabs.com/zh-hans/) · [X (@monislabs)](https://x.com/monislabs)

---

Monis 默认内置跨网连接服务，无需额外部署即可使用。若你希望设备准入与信令握手完全运行在自有云主机或企业内网中，可将 **Monis Server**（`monis-server`）独立部署于任意 Linux 服务器。

服务端编译为单个静态 Go 二进制文件（常驻内存 `< 15 MB`），仅负责经过签名的信令转发与 UDP 公网地址发现——**不中转、不解密、不留存**任何桌面画面、音频、键鼠触控、终端会话、剪贴板或文件数据。

## 架构说明

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-zh-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-zh-light.svg">
  <img alt="Monis Server 架构示意图" src="docs/assets/architecture-zh-light.svg" width="100%">
</picture>

- **数据面 100% 设备直连：** 完成 NAT 地址发现后，桌面画面、系统音频、键鼠触控、原生 PTY 终端与文件互传均通过端到端加密 WebRTC（`DTLS-SRTP` / `SCTP`）在你的设备之间直接传输。
- **默认关闭的白名单准入：** 未授权设备无法接入 `/v1/ws`，仅允许持一次性短效连接码通过核验（或管理员显式加入白名单）的设备参与握手。
- **后量子混合密码学认证：** 设备注册与信令信封采用 **NIST FIPS 204（`ML-DSA-65 + Ed25519`）** 双重签名；两端会话密钥通过 **NIST FIPS 203（`X25519MLKEM768`）** 与 `256 位` 配对密钥端到端派生。
- **支持裸公网 IP 与自有域名：** 无需购买域名也能启用严格校验的 TLS 1.3。`quickstart` 会自动生成专用 ECDSA P-256 根证书并锚定在连接码内，客户端粘贴即可验证，无需在 macOS 或 iOS 安装系统描述文件；同时原生支持 Let's Encrypt / ACME 证书。

## 快速部署

### 端口要求

任意具备可达地址（公网 IPv4 / IPv6，或内网 / Tailscale IP）的 Linux 主机（`x86_64` 或 `arm64`，`512 MB+` 内存）或 macOS 主机，放行以下两个入站端口：

| 端口 | 协议 | 用途 |
| :--- | :--- | :--- |
| **`8443`** | **TCP** | TLS 1.2/1.3 WebSocket 信令握手（`/v1/ws`）与健康检查（`/healthz`） |
| **`3478`** | **UDP** | 内置零依赖 RFC 5389 STUN 响应器，用于 P2P NAT 打洞寻址 |

### 方式一：Linux 一行命令安装（推荐）

自动完成构建、初始化 TLS 密钥与 `/var/lib/monis-coordinator/config.json`、配置加固版 `systemd` 服务（或回退至 Docker Compose）、检查 `/healthz` 并输出 **Mac 连接码**：

```bash
curl -fsSL https://monislabs.com/selfhost.sh | sudo bash
```

指定自定义域名或端口：

```bash
curl -fsSL https://monislabs.com/selfhost.sh | sudo bash -s -- --host coord.example.com --port 8443 --stun-port 3478
```

### 方式二：Docker Compose

默认以非特权用户 `65532:65532` 与只读根文件系统运行：

```bash
git clone https://github.com/monislabs/coordinator.git monis-server
cd monis-server

docker compose -f deploy/docker-compose.yml build
docker compose -f deploy/docker-compose.yml run --rm coordinator quickstart --host YOUR_SERVER_IP
docker compose -f deploy/docker-compose.yml up -d
curl -fsSk https://127.0.0.1:8443/healthz
```

### 方式三：源码编译（`Go 1.25+`）

```bash
git clone https://github.com/monislabs/coordinator.git monis-server
cd monis-server
make build

./bin/monis-server quickstart --state-dir /var/lib/monis-coordinator --host YOUR_SERVER_IP
./bin/monis-server serve --state-dir /var/lib/monis-coordinator
```

## 客户端接入

1. **接入被控 Mac：** 复制终端输出的单行 `[Mac Connection Code]`（`{"version":1,"kind":"mac_server_invitation",...}`），打开 **Mac 端 Monis -> 设置 -> 连接服务 -> 自建服务**，粘贴并点击 **连接**。
2. **配对 iPhone 或 iPad：**
   - **扫码自动准入（推荐）：** 在 Mac 端点击 **添加设备**，用 **iPhone 或 iPad 端 Monis** 扫描配对码，已入网的 Mac 会在配对时自动完成移动端白名单授权，无需再执行服务器命令。
   - **独立连接码准入（可选）：** 如需提前单独为移动设备配置服务器，可在 **iPhone / iPad 端 Monis -> 设置 -> 连接服务 -> 自建服务** 中粘贴 `[iPhone / iPad Connection Code]`（`client_server_invitation`）。

> 连接码为单次有效凭证，默认有效期 **9 分 50 秒**（`--ttl 590s`，上限 `10m`），过期后可通过 `monis-server invite` 重新签发。

## 常用运维命令

*（安装程序同时安装 `monis-server` 与兼容别名 `monis-coordinator`；Docker Compose 部署时在命令前加 `sudo docker exec monis-coordinator`。）*

| 操作 | 命令 |
| :--- | :--- |
| 签发新的 Mac 连接码 | `sudo monis-server invite --role host` |
| 签发新的 iPhone / iPad 连接码 | `sudo monis-server invite --role client` |
| 查看或吊销未使用的连接码 | `sudo monis-server invite list`<br>`sudo monis-server invite revoke --invitation-id <id>` |
| 查看白名单中的已准入设备 | `sudo monis-server allowlist list` |
| 立即移除设备并断开会话（热加载，免重启） | `sudo monis-server allowlist remove --device-id <64位hex设备ID>` |
| 离线校验配置权限与 TLS 证书链 | `sudo monis-server validate --state-dir /var/lib/monis-coordinator` |
| 导出不含私钥的公开服务描述 JSON | `sudo monis-server export-profile --state-dir /var/lib/monis-coordinator --print-digest` |

### 使用 Let's Encrypt / ACME 公共证书

在 `quickstart` 与 `serve` 时传入 `--tls-cert` 与 `--tls-key` 即可，磁盘证书续期后自动无感热更新：

```bash
sudo monis-server quickstart \
  --state-dir /var/lib/monis-coordinator \
  --host coord.example.com \
  --tls-cert /etc/letsencrypt/live/coord.example.com/fullchain.pem \
  --tls-key /etc/letsencrypt/live/coord.example.com/privkey.pem
```

## 安全边界速览

| 层级 | 机制 | 安全保障 |
| :--- | :--- | :--- |
| **端到端密钥协商** | `X25519MLKEM768`（NIST FIPS 203）+ `256 位` 配对密钥（`HKDF-SHA256`） | 抵御“先截获密文、日后量子解密”风险 |
| **设备身份与信令** | `ML-DSA-65`（NIST FIPS 204）+ `Ed25519` 双重签名 | 防篡改准入与 SDP/ICE 路由校验，自动固化公钥防降级 |
| **音画与控制通道** | 直连 WebRTC `DTLS-SRTP` / `SCTP`（SDP 指纹经 `HMAC-SHA256(sessionKey)` 认证） | 端到端加密，即使信令节点失陷也无法中间人劫持媒体流 |
| **传输层 TLS** | TLS 1.2/1.3 配合内嵌 P-256 根证书锚定（`pinned_ca_der`）或公共 CA | 裸公网 IP 与域名均执行严格证书链与 SAN 校验 |
| **服务端持久化** | `0600` 原子替换 + `flock` 排他锁 + 单向 `SHA-256` 邀请校验值 | `config.json` 不存储明文邀请密钥 |

完整密码学设计与漏洞上报流程见 **[SECURITY.md](SECURITY.md)**。

## 目录结构

```text
.
├── cmd/
│   ├── monis-server/        # 主 CLI 入口
│   └── monis-coordinator/   # 向后兼容 CLI 别名
├── internal/
│   ├── auth/                # ML-DSA-65 + Ed25519 设备身份、挑战-响应与 HKDF-SHA256 校验
│   ├── cli/                 # quickstart, serve, invite, allowlist, validate, export-profile 命令
│   ├── config/              # 0600 原子配置落盘、flock 文件锁、P-256 PKI 与证书自动续期
│   ├── protocol/            # 规范化二进制签名转录、信令信封校验与 PublicServiceProfile
│   ├── rendezvous/          # 零知识光学配对寻址缓存
│   ├── server/              # TLS 1.2/1.3 WebSocket 信令服务（/v1/ws, /healthz）与限流器
│   └── stun/                # 零依赖 RFC 5389 UDP STUN 响应器（:3478/udp）
├── deploy/                  # 加固版 Docker Compose 与 systemd 服务单元
└── scripts/install.sh       # 支持幂等重跑的 Linux/macOS 安装脚本
```

## 开源协议

[Apache License 2.0](LICENSE) — [Monis Remote](https://github.com/monislabs/monis-remote/blob/main/README.zh-CN.md) 开源基础设施组件 · 由 [Monis Labs](https://github.com/monislabs)（[@monislabs](https://x.com/monislabs)）维护 · © 2026 Monis Labs LLC · Albuquerque, NM.
