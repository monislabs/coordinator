# Monis Coordinator

[English](README.md) | [简体中文](README.zh-CN.md)

[![CI](https://github.com/monislabs/coordinator/actions/workflows/ci.yml/badge.svg)](https://github.com/monislabs/coordinator/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go 1.25+](https://img.shields.io/badge/Go-1.25+-00ADD8.svg)](go.mod)

**`monis-coordinator`** 是 **[Monis](https://monislabs.com)**（原生 macOS 被控端 + iOS/iPadOS 远控客户端）官方开源的自建点对点（P2P）信令与 STUN 打洞协调服务。

服务端编译为单一静态 Go 二进制文件（内存占用 `< 15 MB`），采用严格的**零媒体中继（Zero-Media-Relay）**架构与 **NIST FIPS 203 / FIPS 204 后量子混合密码学**：桌面画面、音频、触控与键鼠输入、原生 PTY 终端、剪贴板与文件传输全部在你的 Apple 设备之间通过端到端加密（DTLS-SRTP / SCTP，结合 `X25519MLKEM768` 混合密钥协商与 `ML-DSA-65 + Ed25519` 双签名校验）直连传输，绝不经过服务器中转。

---

## 架构概览

```
┌──────────────────┐         TLS 1.3 WSS (/v1/ws)         ┌──────────────────┐
│   Mac 端 Monis   │◄─ ML-DSA-65 + Ed25519 签名 SDP/ICE ─►│ iPhone 端 Monis  │
│    (Host 角色)   │         + UDP :3478 STUN             │  (Client 角色)   │
└────────┬─────────┘                                      └─────────┬────────┘
         │                                                          │
         └═══════════ 端到端加密 P2P 原生直连 (DTLS-SRTP) ═══════════┘
              (X25519MLKEM768 密钥建立 + VideoToolbox + 原生 PTY)
```

- **默认拒绝的后量子混合白名单准入（`ML-DSA-65 + Ed25519`）：** 只有通过一次性加密邀请码完成准入（或由管理员手动加入白名单）的设备才能在 `/v1/ws` 注册。已准入设备同时钉扎 32 字节 `Ed25519` 身份公钥与 1,952 字节 NIST FIPS 204 `ML-DSA-65` 后量子公钥，注册、主机签发邀请与信令信封全程执行双签名校验；两端会话与配对密钥采用 NIST FIPS 203 `X25519MLKEM768`（`ML-KEM-768 + X25519`）端到端派生。
- **裸公网 IP 与域名开箱即用（免手动装证书）：** 无需购买域名也能安全开启 TLS 1.3。`quickstart` 会自动生成专用的 P-256 根证书（`pinned_ca_der`）与 800 天服务端叶子证书并内嵌到连接码中，Mac 与 iPhone 粘贴连接码即可完成证书锚定校验，无需在系统里手动安装描述文件；同时也支持接入 Let's Encrypt 等公共域名证书。
- **内置零依赖 RFC 5389 UDP STUN（`:3478/udp`）：** 单进程内置 UDP 公网映射发现（`srflx`），无需额外部署其他组件；收到中继分配请求（`0x0003`）时立即返回 `403 Forbidden`，避免客户端 ICE 探测卡顿。
- **零知识光学配对寻址（Nebula Code）：** 支持在 4G/5G 蜂窝网络下直接扫描 Mac 屏幕上的星云码完成首次配对，服务端仅短暂缓存 ChaCha20-Poly1305 密文载荷，无法解密任何配对密钥。

---

## 环境要求与防火墙端口

支持任意具备公网 IPv4/IPv6（或内网/Tailscale 可达地址）的 Linux 云服务器（`x86_64` / `arm64`，512 MB 内存即可流畅运行）或 macOS 主机。

请在云厂商安全组或系统防火墙（`ufw` / `firewalld`）放行以下两个入站端口：

| 端口 | 协议 | 用途说明 |
| :--- | :--- | :--- |
| **`8443`** | **TCP** | TLS 1.2/1.3 WebSocket 信令服务（`/v1/ws`）及健康检查（`/healthz`） |
| **`3478`** | **UDP** | RFC 5389 STUN Binding 响应服务（辅助 P2P 直连打洞） |

---

## 快速部署

### 方式一：一行命令自动安装（Linux 云服务器推荐）

自动完成编译安装、生成 TLS 证书与 `/var/lib/monis-coordinator/config.json`、配置并启动加固版 `systemd` 常驻服务（或自动回退至 Docker Compose）、校验 `/healthz` 存活，并在终端直接输出可复制粘贴的 **Mac 连接码**：

```bash
curl -fsSL https://monislabs.com/selfhost.sh | sudo bash
```

或直接从 GitHub Raw 源安装：

```bash
curl -fsSL https://raw.githubusercontent.com/monislabs/coordinator/main/scripts/install.sh | sudo bash
```

如需指定自定义域名或自定义端口：

```bash
curl -fsSL https://monislabs.com/selfhost.sh | sudo bash -s -- --host coord.example.com --port 8443 --stun-port 3478
```

---

### 方式二：Docker Compose 部署

容器默认以非特权用户（`65532:65532`）和只读根文件系统（`read_only: true`）运行：

```bash
git clone https://github.com/monislabs/coordinator.git
cd coordinator

# 1. 本地构建容器镜像
docker compose -f deploy/docker-compose.yml build

# 2. 初始化持久化数据卷（生成证书与配置）并打印连接码
#    （请将 YOUR_SERVER_IP 替换为服务器公网 IP 或域名；省略 --host 时将自动探测公网 IPv4）
docker compose -f deploy/docker-compose.yml run --rm coordinator \
  quickstart --host YOUR_SERVER_IP

# 3. 后台启动服务
docker compose -f deploy/docker-compose.yml up -d

# 4. 验证运行状态
curl -fsSk https://127.0.0.1:8443/healthz
# {"status":"ok"}
```

---

### 方式三：源码编译运行（`Go 1.25+`）

```bash
git clone https://github.com/monislabs/coordinator.git
cd coordinator
make build

# 初始化状态目录并输出连接码
./bin/monis-coordinator quickstart \
  --state-dir /var/lib/monis-coordinator \
  --host YOUR_SERVER_IP

# 启动 WSS 信令协调器（:8443/tcp）与 STUN 响应器（:3478/udp）
./bin/monis-coordinator serve --state-dir /var/lib/monis-coordinator
```

---

## 在 Mac 与 iPhone / iPad 上接入自建服务器

1. **绑定你的 Mac：**
   - 复制终端输出的整行 **`[Mac Connection Code]`**（形如 `{"version":1,"kind":"mac_server_invitation",...}`）。
   - 打开 **Mac 端 Monis** -> **设置** -> **连接服务** -> **自建服务**，粘贴连接码并点按 **连接**。
2. **配对你的 iPhone 或 iPad：**
   - **扫码自动准入（推荐）：** Mac 接入成功后，点击 Mac 端的 **添加设备**，直接用 **iPhone / iPad 端 Monis** 扫描屏幕上的星云码——Mac 会通过已认证的 WSS 通道自动向自建服务器签发一次性客户端准入凭证，一步完成服务器准入与 6 位数字配对确认。
   - **使用客户端连接码单独准入（可选）：** 若需异地提前接入服务器，也可在 iPhone / iPad 端打开 **设置** -> **连接服务** -> **自建服务**，直接粘贴 **`[iPhone / iPad Connection Code]`**（`client_server_invitation`）。

> **有效期说明：** 连接码为一次性单设备凭证，默认有效期 **9 分 50 秒**（`--ttl 590s`，上限 `10m`）。过期后随时可通过下方 `invite` 命令重新签发。

---

## 日常运维与常用命令

### 签发新的连接码

```bash
# 为新的 Mac 签发连接码
sudo monis-coordinator invite --role host

# 为 iPhone / iPad 签发连接码
sudo monis-coordinator invite --role client

# 查看邀请码状态或吊销未使用的邀请码
sudo monis-coordinator invite list
sudo monis-coordinator invite revoke --invitation-id <32位十六进制ID>
```

*（如使用 Docker Compose 部署，在命令前加上 `sudo docker exec monis-coordinator` 即可。）*

### 管理设备白名单（支持在线热更新，免重启）

白名单与邀请记录采用 `flock` 文件锁与 `0600` 原子写入，移除设备后服务端会自动断开已吊销设备的在线连接，无需重启服务：

```bash
# 查看当前已准入的所有设备
sudo monis-coordinator allowlist list

# 按 64 位 SHA-256 device_id 移除并吊销设备
sudo monis-coordinator allowlist remove --device-id <64位十六进制device_id>

# 手动预置设备公钥（可同时指定 --pqc-public-key，或在设备首次通过双签名连接时自动钉扎 ML-DSA-65 公钥）
sudo monis-coordinator allowlist add --public-key <base64或64位hex公钥> [--pqc-public-key <base64>] --role host
```

### 使用自有域名证书（Let's Encrypt / ACME）

如果使用自有域名并已申请公共 CA 证书，可在 `quickstart` 与 `serve` 中传入 `--tls-cert` 与 `--tls-key`。此时配置文件会自动省略 `pinned_ca_der`，由客户端系统根证书库直接校验证书，且磁盘证书续期后会自动热加载：

```bash
sudo monis-coordinator quickstart \
  --state-dir /var/lib/monis-coordinator \
  --host coord.example.com \
  --tls-cert /etc/letsencrypt/live/coord.example.com/fullchain.pem \
  --tls-key /etc/letsencrypt/live/coord.example.com/privkey.pem
```

### 配置自检与公开配置导出

```bash
# 离线校验 config.json、目录原子写入权限以及 TLS 证书链/SAN 匹配性
sudo monis-coordinator validate --state-dir /var/lib/monis-coordinator

# 导出不含任何私钥或凭证的公开服务描述文件（PublicServiceProfile）
sudo monis-coordinator export-profile --state-dir /var/lib/monis-coordinator --print-digest
```

---

## 目录结构

```text
coordinator/
├── cmd/monis-coordinator/   # CLI 入口（quickstart, serve, invite, allowlist, validate, export-profile）
├── internal/
│   ├── auth/                # ML-DSA-65 + Ed25519 设备身份、挑战-响应双签名与 HKDF-SHA256 准入校验
│   ├── config/              # 0600 原子配置持久化、flock 文件锁、P-256 自签 PKI 与叶子证书自动续期
│   ├── protocol/            # 标准二进制签名编码、信令信封校验与 PublicServiceProfile
│   ├── rendezvous/          # 零知识星云码配对寻址内存存储（自动过期清理）
│   ├── server/              # TLS 1.2/1.3 WebSocket 协调服务（/v1/ws, /healthz）与多维限流
│   └── stun/                # 零依赖 RFC 5389 UDP STUN Binding 响应器（:3478/udp）
├── deploy/                  # 生产级 Docker Compose 与加固版 systemd 服务单元
└── scripts/install.sh       # 支持幂等重跑的 Linux/macOS 一键安装脚本
```

## 安全说明与开源协议

- 安全模型说明与漏洞上报请参阅 [SECURITY.md](SECURITY.md)（联系邮箱：`security@monislabs.com`）。
- Monis macOS 与 iOS 客户端问题反馈与更新追踪：[monislabs/monis](https://github.com/monislabs/monis)。
- 本仓库基于 [Apache License 2.0](LICENSE) 协议开源。Copyright 2026 Monis Labs LLC。
