# SEU VPN

基于 Python 的轻量级本地 VPN，使用 DH-2048 密钥协商 + AES-256-GCM 加密传输。

## 架构

```
客户端 TAP ──► tap_to_sock ──► [AES-GCM 加密] ──► TCP ──► [AES-GCM 解密] ──► sock_to_tap ──► 服务端 TAP
服务端 TAP ──► tap_to_clients ──► [路由+加密] ──► TCP ──► [解密] ──► client_to_tap ──► 客户端 TAP
```

握手流程：
```
Client                          Server
  │── client_pub + HMAC ────────►│  (PSK 身份认证)
  │◄─── server_pub + HMAC ───────│  (PSK 身份认证)
  │         DH-2048 共享密钥      │
  │◄─── 分配虚拟 IP ──────────────│  (10.8.0.x)
  │══════ AES-256-GCM 加密隧道 ═══│
```

## 文件结构

```
vpn_design/
├── crypto.py        # 加密模块：AES-256-GCM、HKDF、DH-2048
├── config.py        # 共享配置
├── vpn_server.py    # 多客户端 VPN 服务端
├── vpn_client.py    # VPN 客户端（含自动重连）
├── web_ui.py        # Flask 控制面板
├── templates/
│   └── index.html   # Web UI 页面
└── requirements.txt
```

## 安装

> **平台要求**：Linux 或 WSL2（需要 TUN/TAP 内核模块）

```bash
pip install -r requirements.txt
```
此外需要额外安装
```bash
 sudo apt install net-tools
```
## 使用

### 命令行

```bash
# 服务端（需要 root）
sudo python vpn_server.py

# 客户端（需要 root）
sudo python vpn_client.py
```
注意如果使用的虚拟环境，在sudo时候应该使用
```bash
sudo python解释器对应的位置 vpn_server.py

sudo python解释器对应的位置 vpn_client.py
```
其中python解释器对应位置可以通过
```
which python #或者
which python3
```
获得
### Web 控制面板

```bash
python web_ui.py
# 浏览器打开 http://127.0.0.1:5000
```

控制面板功能：
- 切换服务端 / 客户端模式
- 配置服务器地址和端口
- 一键启动 / 停止
- 实时日志查看

## 配置

编辑 `config.py` 修改默认参数：

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `SERVER_IP` | `127.0.0.1` | 服务器地址 |
| `SERVER_PORT` | `4433` | 监听端口 |
| `VPN_SERVER_IP` | `10.8.0.1` | 服务端虚拟 IP |
| `VPN_SUBNET` | `10.8.0.{}` | 客户端 IP 池 |

## 安全设计

| 功能 | 实现 |
|------|------|
| 身份认证 | HMAC-SHA256 + PSK |
| 密钥协商 | Diffie-Hellman 2048-bit (RFC 3526 Group 14) |
| 密钥派生 | HKDF-SHA256 |
| 数据加密 | AES-256-GCM（认证加密，防篡改） |
| 时序安全 | `hmac.compare_digest` 防侧信道攻击 |
| 公钥校验 | DH 公钥范围验证，防小子群攻击 |

## 依赖

- `cryptography` — AES-GCM / HKDF
- `pytap2` — TAP 虚拟网卡
- `flask` — Web 控制面板

## Web 控制面板使用指南

### 字段说明

**服务端模式**

| 字段 | 含义 |
|------|------|
| 端口 | 服务端监听的 TCP 端口，客户端必须连接到这个端口（默认 `4433`） |

**客户端模式**

| 字段 | 含义 |
|------|------|
| 服务器地址 | 运行服务端的机器的 IP 地址。若服务端和客户端在同一台机器上填 `127.0.0.1`，否则填服务端的局域网或公网 IP |
| 端口 | 必须与服务端配置的端口一致（默认 `4433`） |

### 启动顺序

**必须先启动服务端，再启动客户端。**

```
第一步：在服务端机器上
  1. 运行 python web_ui.py
  2. 浏览器打开 http://127.0.0.1:5000
  3. 选择「服务端」模式，确认端口（默认 4433）
  4. 点击「启动 VPN」，等待日志显示「监听端口 4433，等待连接...」

第二步：在客户端机器上
  1. 运行 python web_ui.py
  2. 浏览器打开 http://127.0.0.1:5000
  3. 选择「客户端」模式
  4. 填写服务器地址（服务端机器的 IP）和端口（4433）
  5. 点击「启动 VPN」，日志显示「连接成功！虚拟 IP: 10.8.0.x」即表示隧道建立
```

> 若在同一台机器上测试，两个终端分别运行服务端和客户端，服务器地址填 `127.0.0.1`。
