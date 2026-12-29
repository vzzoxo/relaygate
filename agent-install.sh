#!/usr/bin/env bash
set -Eeuo pipefail

# ==============================================================================
#  RelayGate · 公网中继节点 Relay Agent — 全自动零交互一键接入脚本
#
#  用法（在 Master 总控面板点击「+ 接入中继」会自动生成完整命令）:
#    curl -fsSL https://panel.example.com/agent-install.sh | \
#      sudo env MASTER_URL="https://panel.example.com" AGENT_TOKEN="<token>" bash
# ==============================================================================

MASTER_URL="${MASTER_URL:-}"
AGENT_TOKEN="${AGENT_TOKEN:-}"
INSTALL_DIR="${INSTALL_DIR:-/opt/relaygate-agent}"
SERVICE_NAME="relaygate-agent"
TOTAL_STEPS=4
START_TS="$(date +%s)"

export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a
export npm_config_loglevel=error

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RESET=$'\033[0m' C_BOLD=$'\033[1m' C_DIM=$'\033[2m'
  C_CYAN=$'\033[38;5;45m' C_BLUE=$'\033[38;5;39m'
  C_GREEN=$'\033[38;5;48m' C_YELLOW=$'\033[38;5;214m'
  C_RED=$'\033[38;5;203m' C_WHITE=$'\033[38;5;255m'
else
  C_RESET="" C_BOLD="" C_DIM="" C_CYAN="" C_BLUE="" C_GREEN="" C_YELLOW="" C_RED="" C_WHITE=""
fi

step() { printf "%s[%s/%s]%s %s%s%s\n" "${C_CYAN}${C_BOLD}" "$1" "${TOTAL_STEPS}" "${C_RESET}" "${C_WHITE}${C_BOLD}" "$2" "${C_RESET}"; }
ok()   { printf "      %s✓%s %s\n" "${C_GREEN}${C_BOLD}" "${C_RESET}" "$*"; }
warn() { printf "      %s!%s %s\n" "${C_YELLOW}${C_BOLD}" "${C_RESET}" "$*"; }
fail() { printf "\n%s✗ 接入失败:%s %s\n\n" "${C_RED}${C_BOLD}" "${C_RESET}" "$*" >&2; exit 1; }

trap 'fail "第 ${LINENO} 行执行异常，请检查网络或 Token 是否正确。"' ERR

echo ""
printf "%s\n" "${C_BLUE}${C_BOLD}  RelayGate Relay Agent${C_RESET}  ${C_DIM}· 中继节点自动接入${C_RESET}"
echo ""

[ "$(id -u)" -eq 0 ] || fail "请使用 root 权限执行（加 sudo）。"
[ -n "${MASTER_URL}" ] || fail "缺少环境变量 MASTER_URL（请在总控面板复制完整接入命令）。"
[ -n "${AGENT_TOKEN}" ] || fail "缺少环境变量 AGENT_TOKEN（请在总控面板复制完整接入命令）。"
MASTER_URL="${MASTER_URL%/}"

install_base_pkgs() {
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq >/dev/null 2>&1 || true
    apt-get install -y -qq --no-install-recommends ca-certificates curl tar gzip xz-utils >/dev/null 2>&1
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q ca-certificates curl tar gzip xz >/dev/null 2>&1 || dnf install -y -q ca-certificates tar gzip xz >/dev/null 2>&1
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q ca-certificates curl tar gzip xz >/dev/null 2>&1
  fi
}

install_node22_tarball() {
  local arch
  case "$(uname -m)" in
    x86_64|amd64) arch="x64" ;;
    aarch64|arm64) arch="arm64" ;;
    *) fail "不支持的 CPU 架构: $(uname -m)" ;;
  esac
  local sums_txt ver expected_sha actual_sha
  sums_txt="$(curl -fsSL --max-time 15 "https://nodejs.org/dist/latest-v22.x/SHASUMS256.txt")"
  ver="$(echo "${sums_txt}" | grep -oE "node-v22\.[0-9]+\.[0-9]+-linux-${arch}\.tar\.xz" | head -n1 || true)"
  [ -n "${ver}" ] || fail "无法获取 Node.js 22 下载地址。"
  expected_sha="$(echo "${sums_txt}" | awk -v f="${ver}" '$2 == f {print $1}' | head -n1 || true)"
  local tmp_tar="/tmp/${ver}"
  curl -fsSL --max-time 120 "https://nodejs.org/dist/latest-v22.x/${ver}" -o "${tmp_tar}"
  if [ -n "${expected_sha}" ] && command -v sha256sum >/dev/null 2>&1; then
    actual_sha="$(sha256sum "${tmp_tar}" | awk '{print $1}')"
    if [ "${actual_sha}" != "${expected_sha}" ]; then
      rm -f "${tmp_tar}"
      fail "Node.js 下载包 SHA256 校验失败，已中止安装。"
    fi
  fi
  rm -rf /usr/local/lib/nodejs
  mkdir -p /usr/local/lib/nodejs
  tar -xJf "${tmp_tar}" -C /usr/local/lib/nodejs --strip-components=1
  rm -f "${tmp_tar}"
  ln -sf /usr/local/lib/nodejs/bin/node /usr/local/bin/node
  ln -sf /usr/local/lib/nodejs/bin/npm /usr/local/bin/npm
}

ensure_node22() {
  if command -v node >/dev/null 2>&1; then
    local major
    major="$(node -p "process.versions.node.split('.')[0]" 2>/dev/null || echo 0)"
    if [ "${major}" -ge 22 ]; then
      ok "已检测到 Node.js $(node -v)"
      return 0
    fi
  fi
  local ok_inst=0
  if command -v apt-get >/dev/null 2>&1; then
    curl -fsSL --max-time 30 https://deb.nodesource.com/setup_22.x | bash - >/dev/null 2>&1 && apt-get install -y -qq nodejs >/dev/null 2>&1 && ok_inst=1 || true
  elif command -v dnf >/dev/null 2>&1; then
    curl -fsSL --max-time 30 https://rpm.nodesource.com/setup_22.x | bash - >/dev/null 2>&1 && dnf install -y -q nodejs >/dev/null 2>&1 && ok_inst=1 || true
  elif command -v yum >/dev/null 2>&1; then
    curl -fsSL --max-time 30 https://rpm.nodesource.com/setup_22.x | bash - >/dev/null 2>&1 && yum install -y -q nodejs >/dev/null 2>&1 && ok_inst=1 || true
  fi
  if [ "${ok_inst}" -eq 0 ]; then
    warn "包管理器安装失败，自动切换官方二进制包..."
    install_node22_tarball
  fi
  ok "Node.js $(node -v) 安装完成"
}

step 1 "检查基础依赖与 Node.js 22..."
install_base_pkgs
ensure_node22
NODE_BIN="$(command -v node)"
NPM_BIN="$(command -v npm)"

step 2 "从总控拉取轻量 Agent 组件..."
TMP_DIR="$(mktemp -d /tmp/rg-agent-XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT

if ! curl -fsSL --max-time 45 -H "Authorization: Bearer ${AGENT_TOKEN}" "${MASTER_URL}/api/agent/bundle.tar.gz" -o "${TMP_DIR}/agent.tar.gz"; then
  fail "无法从总控 ${MASTER_URL} 拉取 Agent 组件，请检查地址与 Token。"
fi
mkdir -p "${INSTALL_DIR}/data"
chmod 700 "${INSTALL_DIR}/data"
tar -xzf "${TMP_DIR}/agent.tar.gz" -C "${INSTALL_DIR}"
ok "Agent 文件已部署到 ${INSTALL_DIR}"

step 3 "安装轻量运行依赖 (ws / ssh2)..."
cd "${INSTALL_DIR}"
"${NPM_BIN}" install --omit=dev --no-audit --no-fund --silent ws ssh2 >/dev/null 2>&1
ok "依赖安装完成"

step 4 "写入配置、调优 UDP 缓冲并启动 systemd 守护进程..."
# Non-destructive kernel UDP buffer tuning for high-throughput QUIC/Hysteria/game relays
rm -f /etc/sysctl.d/99-relaygate-udp.conf
cat > /etc/sysctl.d/99-relaygate.conf <<EOF
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 2097152
net.core.wmem_default = 2097152
EOF
sysctl -p /etc/sysctl.d/99-relaygate.conf >/dev/null 2>&1 || true

# Preserve custom environment options (e.g. UDP_BUFFER_BYTES, UDP_TIMEOUT_SEC) when re-running/upgrading
PRESERVED_EXTRA=""
if [ -f "${INSTALL_DIR}/.env" ]; then
  PRESERVED_EXTRA="$(grep -Ev '^(MASTER_URL|AGENT_TOKEN)=|^\s*$' "${INSTALL_DIR}/.env" || true)"
fi
{
  echo "MASTER_URL=${MASTER_URL}"
  echo "AGENT_TOKEN=${AGENT_TOKEN}"
  [ -n "${PRESERVED_EXTRA}" ] && echo "${PRESERVED_EXTRA}"
} > "${INSTALL_DIR}/.env"
chmod 600 "${INSTALL_DIR}/.env"

cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=RelayGate Forwarding Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${INSTALL_DIR}/.env
ExecStart=${NODE_BIN} ${INSTALL_DIR}/src/agent.js
Restart=always
RestartSec=3
LimitNOFILE=65535
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}" >/dev/null 2>&1
systemctl restart "${SERVICE_NAME}"
sleep 2

systemctl is-active --quiet "${SERVICE_NAME}" || {
  journalctl -u "${SERVICE_NAME}" -n 15 --no-pager >&2 || true
  fail "Agent 启动失败，请查看上方日志。"
}

ELAPSED="$(( $(date +%s) - START_TS ))"
ok "Agent 服务已启动（总耗时 ${ELAPSED}s）"

echo ""
printf "  %s╭────────────────────────────────────────────────────────────%s\n" "${C_BLUE}" "${C_RESET}"
printf "  %s│%s  %s✓  Relay Agent 接入成功！%s  %s(耗时 %ss)%s\n" "${C_BLUE}" "${C_RESET}" "${C_GREEN}${C_BOLD}" "${C_RESET}" "${C_DIM}" "${ELAPSED}" "${C_RESET}"
printf "  %s├────────────────────────────────────────────────────────────%s\n" "${C_BLUE}" "${C_RESET}"
printf "  %s│%s  总控地址  %s%s%s\n" "${C_BLUE}" "${C_RESET}" "${C_CYAN}${C_BOLD}" "${MASTER_URL}" "${C_RESET}"
printf "  %s│%s  运行状态  %s● active (running) · 开机自启%s\n" "${C_BLUE}" "${C_RESET}" "${C_GREEN}${C_BOLD}" "${C_RESET}"
printf "  %s│%s  实时日志  %sjournalctl -u %s -f%s\n" "${C_BLUE}" "${C_RESET}" "${C_CYAN}" "${SERVICE_NAME}" "${C_RESET}"
printf "  %s╰────────────────────────────────────────────────────────────%s\n" "${C_BLUE}" "${C_RESET}"
echo ""
printf "  %s提示:%s 回到总控面板「中继节点」页面即可看到该机器在线（无需开放任何管理端口）。\n\n" "${C_YELLOW}${C_BOLD}" "${C_RESET}"
