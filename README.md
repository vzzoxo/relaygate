<div align="center">
  <img src="public/logo.svg" width="88" height="88" alt="RelayGate Logo" />
  <h1>RelayGate</h1>
  <p><strong>Distributed Multi-Node TCP / UDP Traffic Relay &amp; Access Control Plane</strong></p>
  <p>轻量级分布式流量转发与远程主机管理控制台 · 开源自托管 · 暗/亮双主题 &amp; 移动端原生适配</p>

  <p>
    <img src="https://img.shields.io/badge/version-v2.2.0-0ea5e9?style=flat-square" alt="Version" />
    <img src="https://img.shields.io/badge/Node.js-22%2B-10b981?style=flat-square&logo=node.js&logoColor=white" alt="Node.js 22+" />
    <img src="https://img.shields.io/badge/architecture-Master%20%2B%20Agent-6366f1?style=flat-square" alt="Architecture" />
    <img src="https://img.shields.io/badge/encryption-AES--256--GCM-38bdf8?style=flat-square" alt="Encryption" />
    <img src="https://img.shields.io/badge/license-ISC-64748b?style=flat-square" alt="License" />
  </p>

  <p>
    <a href="#-界面预览">界面预览</a> ·
    <a href="#-架构设计">架构设计</a> ·
    <a href="#-核心特性">核心特性</a> ·
    <a href="#-快速部署">快速部署</a> ·
    <a href="#-环境变量参考">环境变量</a> ·
    <a href="#-安全与运维">安全与运维</a>
  </p>

  <br />
  <img src="docs/screenshots/overview-dark.png" alt="RelayGate 总览驾驶舱（暗色主题）" width="100%" />
</div>

---

## 简介

**RelayGate** 是一款采用 **Master 控制平面 + Relay Agent 分布式中继** 架构的开源流量转发管理面板。单台控制平面（自动 HTTPS）即可统一纳管多区域、多云厂商的公网中继节点，适用于公网流量中转、跨区加速、多级转发、内网穿透，以及 Linux SSH (`:22`) / Windows RDP (`:3389`) 集中访问管理。

> **核心设计原则**
> - 中继节点**无需开放任何管理端口**（出站 WSS 反向隧道连接控制平面）
> - 控制平面重启**不影响正在转发的业务流量**（规则持久化缓存于中继节点本地）
> - 所有敏感凭据采用 **AES-256-GCM 静态加密存储**，默认无外链依赖、纯自托管

---

## 📸 界面预览

> 以下截图均基于脱敏演示数据渲染。全新 **Obsidian Aurora（暗色）/ Porcelain Blueprint（亮色）** 设计体系，采用顶部工具 Dock + 水平胶囊导航栏 + 非对称 Bento 驾驶舱布局，完整适配桌面与手机端。

### 暗色 / 亮色双主题总览与实时拓扑
| Obsidian Aurora（暗色） | Porcelain Blueprint（亮色） |
| :---: | :---: |
| <img src="docs/screenshots/overview-dark.png" alt="暗色总览" /> | <img src="docs/screenshots/overview-light.png" alt="亮色总览" /> |

### 登录网关 · 转发规则 · 主机刀片卡片
| 登录页（氛围极光玻璃网关） | 转发规则（Flow Conduit 路由胶囊 & 配额条） |
| :---: | :---: |
| <img src="docs/screenshots/login.png" alt="登录页" /> | <img src="docs/screenshots/rules.png" alt="转发规则" /> |

<p align="center">
  <img src="docs/screenshots/nodes.png" alt="目标主机 Telemetry Blade 刀片卡片" width="100%" />
  <br />
  <sub>目标主机 Telemetry Blade 刀片卡片：Linux SSH（环形仪表、RTT、系统流量与转发状态）与 Windows RDP 免凭据管理</sub>
</p>

### 移动端原生适配（`390×844` · 竖向拓扑 & 底部导航栏 & 规则卡片化）
<p align="center">
  <img src="docs/screenshots/mobile-overview.png" alt="移动端总览" width="30%" />
  &nbsp;&nbsp;
  <img src="docs/screenshots/mobile-topology.png" alt="移动端竖向层级拓扑" width="30%" />
  &nbsp;&nbsp;
  <img src="docs/screenshots/mobile-rules.png" alt="移动端转发规则卡片" width="30%" />
</p>

---

## 🏗 架构设计

```mermaid
flowchart LR
    U["用户 / 浏览器<br/>(桌面 & 手机端)"] -- "HTTPS / WSS (443)" --> C["Caddy 反向代理<br/>(自动 HTTPS)"]
    C -- "127.0.0.1:8899" --> M["RelayGate Master<br/>(控制平面 / SQLite / 凭据库)"]

    A1["中继节点 #1<br/>Relay Agent"] -- "出站 WSS 反向隧道" --> C
    A2["中继节点 #2<br/>Relay Agent"] -- "出站 WSS 反向隧道" --> C
    AN["中继节点 #N<br/>Relay Agent"] -- "出站 WSS 反向隧道" --> C

    A1 -- "TCP / UDP" --> T1["目标主机 / 内网 IP / 域名"]
    A2 -- "SSH :22 / 端口扫描" --> T2["Linux 目标主机"]
    AN -- "RDP :3389 (TCP+UDP)" --> T3["Windows 目标主机"]
```

- **控制平面（Master）**：承载 Web 控制台、SQLite（`node:sqlite`）持久化、AES-256-GCM 凭据库、命令模板、操作审计与实时 WebSocket 推送，本身不跑业务转发流量。
- **转发端（Relay Agent）**：超轻量 Node.js 守护进程，通过 `Authorization: Bearer` 鉴权的加密 WSS 主动反向连接 Master；规则缓存于本地（`data/rules-cache.json`），断线自动指数退避重连且**业务不断流**。

---

## ✨ 核心特性

| 维度 | 能力说明 |
| :--- | :--- |
| **分布式转发** | Master + 多中继节点架构，端口冲突检测与自动推荐按中继节点独立隔离，支持 IPv4 / IPv6 / 域名目标 |
| **高性能引擎** | 内置零依赖 TCP / UDP 转发核心，UDP socket 默认 **4 MB 缓冲** + 一键 `sysctl` 内核调优（`rmem_max/wmem_max = 16 MB`）；支持最大并发 TCP / UDP 会话上限保护（防 FD 耗尽） |
| **可视化拓扑** | 三列蓝图实时拓扑（`控制平面 → 中继节点 → 目标主机`），动态流动链路、规则端口胶囊、按中继分组折叠与实时速率（`↓ / ↑ B/s`） |
| **规则流量配额** | 按规则设置双向流量上限（如 `200 GB`），达标即字节级瞬时断流暂停（旧版 Agent 由总控兜底暂停）；防误开保护，追加配额或重置流量后自动恢复 |
| **主机与中继探针** | 刀片式卡片 + `conic-gradient` 环形仪表，展示 OS / vCPU / 架构 / 运行时长 / 负载 / 内存+Swap / 磁盘 / 网卡实时与累计流量，以及 SSH RTT / TCP 连接数 |
| **稳定连接状态** | TCP 仅在握手完成前失败或超时才记录「目标连接失败」，避免 Windows RDP 断开/NLA 握手时的正常 `ECONNRESET` 误报，后续连接成功自动清除残留错误 |
| **高效批量操作** | 支持 **批量添加目标主机**（最多 50 台/批）、**扫描监听端口**、**同目标端口一键转发** 与 **多端口批量转发** |
| **远程访问** | 内置本地托管 `xterm.js` **Web SSH 终端**（自适应无底行遮挡、手机端全屏 `100dvh`、FinalShell 风格可折叠命令模板抽屉），Windows RDP 免 SSH 凭据一键转发 |
| **全局凭据与效率** | AES-256-GCM 加密凭据管理（密码 / `.pem` 私钥，切换认证自动清理旧密文），支持 **`Ctrl/Cmd + K` 快速指令面板** 与 **URL Hash 刷新保持当前页面** |
| **移动端原生体验** | `viewport-fit=cover` + iOS 安全区适配、输入框 `16px` 防缩放、底部 5 格拇指导航栏、转发规则自动卡片化、底部 Bottom Sheet 弹窗 |
| **企业级安全** | `deploy.sh` 一键集成 **Caddy 自动 HTTPS**、CSP / HSTS / `X-Frame-Options` / `Sec-Fetch-Site` CSRF 防护、IMDS 元数据地址阻断、`scrypt` 密码哈希、登录与改密限流、自动审计日志裁剪、systemd 最小权限加固 |

---

## 🚀 快速部署

支持 **Debian / Ubuntu / Amazon Linux 2 & 2023 / CentOS / RHEL / Rocky / AlmaLinux**，全程零交互全自动。

### 1. 部署控制平面 Master（推荐绑定域名 + 自动 HTTPS）

将域名（如 `panel.example.com`）A 记录解析到控制平面服务器公网 IP，并在防火墙 / 安全组放行 **`TCP 80` 与 `443`**：

```bash
curl -fsSL https://raw.githubusercontent.com/vzzoxo/relaygate/main/deploy.sh | sudo env DOMAIN=panel.example.com bash
```

> 部署完成后终端将输出 **`https://panel.example.com`**、**随机管理员账号与随机强密码**（初始密码写入数据库后立即从 `.env` 移除）。内部服务仅监听 `127.0.0.1:8899`，不直接暴露公网。

<details>
<summary>IP + 端口模式与无损升级说明</summary>

```bash
# 暂不绑定域名（IP + 端口模式）
curl -fsSL https://raw.githubusercontent.com/vzzoxo/relaygate/main/deploy.sh | sudo bash

# 自定义端口
curl -fsSL https://raw.githubusercontent.com/vzzoxo/relaygate/main/deploy.sh | sudo env PORT=9000 bash
```

重复执行上述命令即可**无损升级 Master 代码**，自动保留原有数据库、中继节点、目标主机、转发规则、账号密码以及已有 `DOMAIN` / HTTPS / `.env` 自定义变量。

</details>

### 2. 接入公网中继节点（Relay Agent）

登录控制台 → **「中继节点」→「+ 接入中继」**，复制生成的一键命令到对应中继服务器执行即可：

```bash
curl -fsSL 'https://panel.example.com/agent-install.sh' | sudo env MASTER_URL='https://panel.example.com' AGENT_TOKEN='<token>' bash
```

> Agent 自动完成 Node.js 22 安装（含 tarball SHA256 校验）、`sysctl` UDP 缓冲调优、拉取轻量组件并注册 `relaygate-agent.service` 开机自启。**无需开放任何管理端口**，仅需放行业务转发端口。

### 3. 原地无损升级 Relay Agent（不更换 Token）

在已接入的中继服务器上直接执行以下命令即可原地拉取最新组件并重启（耗时约 1 秒，自动从本地缓存恢复规则）：

```bash
sudo bash -c 'set -e; source /opt/relaygate-agent/.env; curl -fsSL -H "Authorization: Bearer ${AGENT_TOKEN}" "${MASTER_URL%/}/api/agent/bundle.tar.gz" | tar -xzf - -C /opt/relaygate-agent && systemctl restart relaygate-agent && systemctl status --no-pager relaygate-agent | head -n 10'
```

---

## ⚙️ 环境变量参考

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `HOST` | `0.0.0.0` | Master 内部监听地址（配置 `DOMAIN` 时自动设为 `127.0.0.1`） |
| `PORT` | `8899` | Master 内部监听端口 |
| `PUBLIC_URL` | 自动推导 | 对外访问根地址，用于生成 Agent 接入命令（如 `https://panel.example.com`） |
| `TRUST_PROXY` | `0` | 置于 Caddy / Nginx / Cloudflare 反向代理后时设为 `1` |
| `ADMIN_USER` / `ADMIN_PASS` | 随机生成 | 首次启动初始化管理员账号 |
| `MASTER_KEY` | 自动生成 | 凭据加密主密钥（默认保存于 `data/.master.key`） |
| `DATA_DIR` | `./data` | 数据库、主密钥与 Agent 规则缓存目录 |
| `SESSION_TTL_HOURS` | `168` | 登录会话有效期（小时，默认 7 天） |
| `UDP_BUFFER_BYTES` | `4194304` | 单个 UDP socket 收发缓冲区字节数（默认 4 MB） |
| `UDP_TIMEOUT_SEC` | `120` | UDP NAT 会话空闲超时秒数 |
| `MAX_UDP_SESSIONS` | `2000` | 单条规则最大并发 UDP 会话数（超限淘汰最久未活跃会话） |
| `MAX_TCP_CONNECTIONS` | `1000` | 单条规则最大并发 TCP 连接数 |
| `SSH_MAX_EXEC_BYTES` | `2097152` | SSH 远程采集/扫描命令最大输出缓存字节数（默认 2 MB） |
| `SSH_HOST_KEY_TOFU` | `0` | 设为 `1` 启用 SSH 主机指纹首次信任（TOFU）校验并保存至 `data/ssh-known-hosts.json` |
| `NO_COLOR` | 空 | 设为任意非空值时禁用一键脚本终端彩色输出 |

---

## 🔒 安全与运维

- **始终建议启用 HTTPS**：保护登录会话、凭据提交、Web SSH 终端与 Agent 通信隧道（Master 自动下发 `CSP`、`HSTS`、`X-Content-Type-Options`、`X-Frame-Options`）。
- **最小暴露面**：控制平面仅开放 `80` / `443`；中继节点仅放行业务端口；系统已自动拦截云元数据地址（`169.254.169.254` / `169.254.170.2` / `fd00:ec2::254` / `metadata.google.internal`）。
- **定期轮换 Token**：可在「中继节点」重置配对 Token，旧连接立即断开（轮换前会自动落盘最新流量统计）。
- **RDP 安全提示**：转发 Windows `3389` 时建议映射至非默认高位端口（如 `13389 → 3389`）或限制来源 IP。
- **常用运维命令**：
  ```bash
  # Master 控制平面
  systemctl status relaygate
  systemctl restart relaygate
  journalctl -u relaygate -f

  # Relay Agent 中继节点
  systemctl status relaygate-agent
  systemctl restart relaygate-agent
  journalctl -u relaygate-agent -f
  ```

### 数据备份与恢复

备份时请**同时保留 `panel.db` 与 `.master.key`**（缺失 `.master.key` 将无法解密已保存的 SSH 密码和私钥）：

```bash
tar -czf relaygate-backup-$(date +%F).tar.gz -C /opt/relaygate data .env
```

### 卸载

```bash
# 卸载 Master 控制平面（如需保留数据请先备份 data/）
systemctl disable --now relaygate
rm -f /etc/systemd/system/relaygate.service && systemctl daemon-reload
rm -rf /opt/relaygate

# 卸载 Relay Agent 中继节点
systemctl disable --now relaygate-agent
rm -f /etc/systemd/system/relaygate-agent.service /etc/sysctl.d/99-relaygate.conf && systemctl daemon-reload
rm -rf /opt/relaygate-agent
```

### 常见问题（FAQ）

- **Caddy 无法签发 HTTPS 证书？** 确认域名 A 记录已解析到总控公网 IP，且云安全组与本机防火墙已放行 `TCP 80` 和 `443`，执行 `journalctl -u caddy -n 50 --no-pager` 查看原因。
- **流量配额触发后如何恢复？** 在「转发规则」页点击该规则的「流量配额管理」图标，追加配额（如 `+100G`）超过当前用量，或点击「重置已用流量」，系统会自动恢复转发。
- **Windows 3389 转发需要填写 SSH 凭据吗？** 不需要；选择 Windows / RDP 类型后仅需填写目标 IP 与端口（默认 `3389`），点击「创建 RDP 转发」即可自动生成 `TCP+UDP` 双协议规则。
- **为什么之前更新了 Master，中继转发行为还是旧的？** 控制平面只负责下发配置与展示，实际 TCP/UDP 转发运行在各中继机的 `relaygate-agent` 上，请按上方「原地无损升级 Relay Agent」命令升级对应中继机。
- **控制平面重启会影响转发吗？** 不会；所有业务流量均在中继节点本地由 `relaygate-agent` 处理并持久化缓存，控制平面重启期间业务不断流。

---

## 🧪 本地开发与测试

```bash
npm install
npm start       # 启动控制平面 (http://localhost:8899)
npm test        # 运行全量端到端自动化测试（Master + Agent 反向隧道、TCP/UDP 转发、流量配额、批量导入、Token 轮换）
```

## 📁 目录结构

```text
├── docs/screenshots/      # README 高清界面截图（脱敏演示数据）
├── src/
│   ├── server.js          # Master 控制平面 HTTP + WebSocket 服务（CSP/HSTS/限流/Agent Bundle）
│   ├── agent.js           # 轻量级 Relay Agent（反向 WSS 隧道 + 本地规则缓存）
│   ├── config.js          # 环境变量、安全阈值与路径配置
│   ├── routes/            # auth / gateways / nodes / rules / credentials / scripts / system
│   └── services/          # db / crypto / auth / forwardCore / forwarder / agentHub / monitor / ssh / hostInfo
├── public/                # Obsidian Aurora / Porcelain Blueprint 单页控制台与本地 xterm.js
├── test/verify.js         # 端到端自动化测试
├── deploy.sh              # Master 零交互一键部署脚本（含 Caddy 自动 HTTPS 与 systemd 加固）
├── agent-install.sh       # Relay Agent 零交互一键接入脚本（含 SHA256 校验与 UDP 内核调优）
├── install.sh             # [Legacy] 旧版源码目录本地部署脚本
└── LICENSE                # ISC License
```

## License

Released under the [ISC License](LICENSE).
