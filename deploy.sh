#!/usr/bin/env bash
set -Eeuo pipefail

# ==============================================================================
#  RelayGate · 多节点流量转发管理面板 — 全自动零交互一键部署脚本
#  支持系统: Debian / Ubuntu / Amazon Linux 2 & 2023 / CentOS / RHEL / Rocky / Alma
#
#  一键安装:
#    curl -fsSL https://raw.githubusercontent.com/vzzoxo/relaygate/main/deploy.sh | sudo bash
#
#  可选环境变量:
#    DOMAIN=panel.xxx.com  绑定域名并自动安装 Caddy 申请/续期 HTTPS 证书（推荐！）
#    PORT=9000             指定面板内部监听端口（默认 8899）
#    INSTALL_DIR=/opt/..   指定安装目录（默认 /opt/relaygate）
# ==============================================================================

REPO_OWNER="${REPO_OWNER:-vzzoxo}"
REPO_NAME="${REPO_NAME:-relaygate}"
REPO_BRANCH="${REPO_BRANCH:-main}"
TARBALL_URL="https://codeload.github.com/${REPO_OWNER}/${REPO_NAME}/tar.gz/refs/heads/${REPO_BRANCH}"
INSTALL_DIR="${INSTALL_DIR:-/opt/relaygate}"
SERVICE_NAME="relaygate"
REQUESTED_PORT="${PORT:-8899}"
DOMAIN="${DOMAIN:-}"
# Normalize accidentally pasted protocol/slash on DOMAIN (e.g. https://panel.example.com/)
DOMAIN="${DOMAIN#http://}"
DOMAIN="${DOMAIN#https://}"
DOMAIN="${DOMAIN%%/*}"
if [ -n "${DOMAIN}" ] && [[ ! "${DOMAIN}" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]; then
  echo "DOMAIN 格式无效: ${DOMAIN}" >&2
  exit 1
fi
TOTAL_STEPS=6
START_TS="$(date +%s)"

export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a
export npm_config_loglevel=error

# ---- ANSI Colors (auto-disable when NO_COLOR set or non-TTY) -----------------
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_CYAN=$'\033[38;5;45m'
  C_BLUE=$'\033[38;5;39m'
  C_INDIGO=$'\033[38;5;99m'
  C_GREEN=$'\033[38;5;48m'
  C_YELLOW=$'\033[38;5;214m'
  C_RED=$'\033[38;5;203m'
  C_WHITE=$'\033[38;5;255m'
else
  C_RESET="" C_BOLD="" C_DIM="" C_CYAN="" C_BLUE="" C_INDIGO="" C_GREEN="" C_YELLOW="" C_RED="" C_WHITE=""
fi

print_banner() {
  echo ""
  printf "%s\n" "${C_BLUE}${C_BOLD}  ____       _              ____       _       ${C_RESET}"
  printf "%s\n" "${C_CYAN}${C_BOLD} |  _ \\ ___ | | __ _ _   _ / ___| __ _| |_ ___ ${C_RESET}"
  printf "%s\n" "${C_CYAN}${C_BOLD} | |_) / _ \\| |/ _\` | | | | |  _ / _\` | __/ _ \\${C_RESET}"
  printf "%s\n" "${C_INDIGO}${C_BOLD} |  _ <  __/| | (_| | |_| | |_| | (_| | ||  __/${C_RESET}"
  printf "%s\n" "${C_INDIGO}${C_BOLD} |_| \\_\\___||_|\\__,_|\\__, |\\____|\\__,_|\\__\\___|${C_RESET}"
  printf "%s\n" "${C_DIM}                     |___/  多节点 TCP/UDP 流量转发面板 · 全自动部署${C_RESET}"
  echo ""
}

step() {
  local idx="$1"
  shift
  printf "%s[%s/%s]%s %s%s%s\n" "${C_CYAN}${C_BOLD}" "${idx}" "${TOTAL_STEPS}" "${C_RESET}" "${C_WHITE}${C_BOLD}" "$*" "${C_RESET}"
}

ok() {
  printf "      %s✓%s %s\n" "${C_GREEN}${C_BOLD}" "${C_RESET}" "$*"
}

warn() {
  printf "      %s!%s %s\n" "${C_YELLOW}${C_BOLD}" "${C_RESET}" "$*"
}

fail() {
  printf "\n%s✗ 部署失败:%s %s\n\n" "${C_RED}${C_BOLD}" "${C_RESET}" "$*" >&2
  exit 1
}

trap 'fail "第 ${LINENO} 行执行异常，请检查网络或系统环境后重试。"' ERR

# Pad line visually inside a 62-char content box (handles CJK width approximation cleanly)
box_line() {
  local label="$1"
  local value="$2"
  local color="${3:-$C_WHITE}"
  printf "  %s│%s  %s%-12s%s %s%s%s\n" "${C_BLUE}" "${C_RESET}" "${C_DIM}" "${label}" "${C_RESET}" "${color}${C_BOLD}" "${value}" "${C_RESET}"
}

# ---- Helper functions --------------------------------------------------------
rand_alnum() {
  local len="$1"
  head -c 512 /dev/urandom | LC_ALL=C tr -dc 'a-z0-9' | head -c "${len}" || true
}

rand_password() {
  local len="$1"
  head -c 1024 /dev/urandom | LC_ALL=C tr -dc 'A-HJ-NP-Za-km-z2-9!@#%^&*_=-' | head -c "${len}" || true
}

port_in_use() {
  local p="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -tuln 2>/dev/null | awk '{print $5}' | grep -qE "[:.]${p}$"
  elif command -v netstat >/dev/null 2>&1; then
    netstat -tuln 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${p}$"
  else
    return 1
  fi
}

pick_port() {
  local desired="$1"
  if ! port_in_use "${desired}"; then
    echo "${desired}"
    return 0
  fi
  local p
  for _ in $(seq 1 50); do
    p=$((10000 + RANDOM % 20000))
    if ! port_in_use "${p}"; then
      echo "${p}"
      return 0
    fi
  done
  echo "${desired}"
}

detect_public_ip() {
  local ip=""
  local token=""
  # AWS EC2 IMDSv2
  token="$(curl -fsS --max-time 1 -X PUT "http://169.254.169.254/latest/api/token" \
    -H "X-aws-ec2-metadata-token-ttl-seconds: 60" 2>/dev/null || true)"
  if [ -n "${token}" ]; then
    ip="$(curl -fsS --max-time 1 -H "X-aws-ec2-metadata-token: ${token}" \
      "http://169.254.169.254/latest/meta-data/public-ipv4" 2>/dev/null | tr -d '[:space:]' || true)"
  fi
  if [[ ! "${ip}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    for url in "https://checkip.amazonaws.com" "https://api.ipify.org" "https://ifconfig.me/ip" "https://api.ip.sb/ip"; do
      ip="$(curl -fsS --max-time 3 "${url}" 2>/dev/null | tr -d '[:space:]' || true)"
      if [[ "${ip}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        break
      fi
    done
  fi
  if [[ ! "${ip}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    ip="$(hostname -I 2>/dev/null | awk '{print $1}' || echo "127.0.0.1")"
  fi
  echo "${ip}"
}

install_base_pkgs() {
  local pkgs=()
  command -v curl >/dev/null 2>&1 || pkgs+=(curl)
  command -v tar >/dev/null 2>&1 || pkgs+=(tar)
  command -v gzip >/dev/null 2>&1 || pkgs+=(gzip)
  command -v xz >/dev/null 2>&1 || pkgs+=(xz-utils)

  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq >/dev/null 2>&1 || true
    apt-get install -y -qq --no-install-recommends ca-certificates curl tar gzip xz-utils >/dev/null 2>&1
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q ca-certificates curl tar gzip xz >/dev/null 2>&1 || dnf install -y -q ca-certificates tar gzip xz >/dev/null 2>&1
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q ca-certificates curl tar gzip xz >/dev/null 2>&1
  else
    [ "${#pkgs[@]}" -eq 0 ] || fail "无法自动安装基础依赖 (${pkgs[*]})，请先手动安装。"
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
  sums_txt="$(curl -fsSL --max-time 15 "https://nodejs.org/dist/latest-v22.x/SHASUMS256.txt" 2>/dev/null || true)"
  ver="$(echo "${sums_txt}" | grep -oE "node-v22\.[0-9]+\.[0-9]+-linux-${arch}\.tar\.xz" | head -n1 || true)"
  [ -n "${ver}" ] || fail "无法获取 Node.js 22 官方下载信息。"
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
  ln -sf /usr/local/lib/nodejs/bin/npx /usr/local/bin/npx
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

  local installed=0
  if command -v apt-get >/dev/null 2>&1; then
    if curl -fsSL --max-time 30 https://deb.nodesource.com/setup_22.x | bash - >/dev/null 2>&1; then
      if apt-get install -y -qq nodejs >/dev/null 2>&1; then
        installed=1
      fi
    fi
  elif command -v dnf >/dev/null 2>&1; then
    if curl -fsSL --max-time 30 https://rpm.nodesource.com/setup_22.x | bash - >/dev/null 2>&1; then
      if dnf install -y -q nodejs >/dev/null 2>&1; then
        installed=1
      fi
    fi
  elif command -v yum >/dev/null 2>&1; then
    if curl -fsSL --max-time 30 https://rpm.nodesource.com/setup_22.x | bash - >/dev/null 2>&1; then
      if yum install -y -q nodejs >/dev/null 2>&1; then
        installed=1
      fi
    fi
  fi

  if [ "${installed}" -eq 0 ]; then
    warn "包管理器安装 Node.js 22 失败，自动切换官方二进制包安装..."
    install_node22_tarball
  fi

  command -v node >/dev/null 2>&1 || fail "Node.js 22 安装失败。"
  local final_major
  final_major="$(node -p "process.versions.node.split('.')[0]" 2>/dev/null || echo 0)"
  [ "${final_major}" -ge 22 ] || fail "Node.js 版本过低 ($(node -v))，需要 >= 22。"
  ok "Node.js $(node -v) 安装完成"
}

install_caddy() {
  if ! command -v caddy >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      apt-get install -y -qq debian-keyring debian-archive-keyring apt-transport-https curl gnupg >/dev/null 2>&1 || true
      curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg >/dev/null 2>&1
      curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
      apt-get update -qq >/dev/null 2>&1
      apt-get install -y -qq caddy >/dev/null 2>&1
    elif command -v dnf >/dev/null 2>&1; then
      dnf install -y -q 'dnf-command(copr)' >/dev/null 2>&1 || true
      dnf copr enable -y @caddy/caddy >/dev/null 2>&1 || true
      dnf install -y -q caddy >/dev/null 2>&1
    elif command -v yum >/dev/null 2>&1; then
      yum install -y -q yum-plugin-copr >/dev/null 2>&1 || true
      yum copr enable -y @caddy/caddy >/dev/null 2>&1 || true
      yum install -y -q caddy >/dev/null 2>&1
    else
      fail "无法自动安装 Caddy，请手动安装 Caddy 并反代 127.0.0.1:${FINAL_PORT}"
    fi
  fi
  cat > /etc/caddy/Caddyfile <<EOF
${DOMAIN} {
    reverse_proxy 127.0.0.1:${FINAL_PORT}
}
EOF
  systemctl enable caddy >/dev/null 2>&1 || true
  systemctl restart caddy
  ok "Caddy 已配置域名 ${DOMAIN}（自动申请/续期 HTTPS 证书）"
}

open_local_firewall() {
  local port="$1"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    if [ -n "${DOMAIN}" ]; then
      ufw allow 80/tcp >/dev/null 2>&1 || true
      ufw allow 443/tcp >/dev/null 2>&1 || true
      ok "已在 ufw 防火墙放行 TCP 80 / 443"
    else
      ufw allow "${port}/tcp" >/dev/null 2>&1 || true
      ok "已在 ufw 防火墙放行 TCP ${port}"
    fi
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if [ -n "${DOMAIN}" ]; then
      firewall-cmd --permanent --add-service=http >/dev/null 2>&1 || true
      firewall-cmd --permanent --add-service=https >/dev/null 2>&1 || true
      firewall-cmd --reload >/dev/null 2>&1 || true
      ok "已在 firewalld 放行 HTTP(80) / HTTPS(443)"
    else
      firewall-cmd --permanent --add-port="${port}/tcp" >/dev/null 2>&1 || true
      firewall-cmd --reload >/dev/null 2>&1 || true
      ok "已在 firewalld 放行 TCP ${port}"
    fi
  fi
}

# ---- Main --------------------------------------------------------------------
print_banner

if [ "$(id -u)" -ne 0 ]; then
  fail "请使用 root 权限执行（例如：curl -fsSL https://raw.githubusercontent.com/${REPO_OWNER}/${REPO_NAME}/${REPO_BRANCH}/deploy.sh | sudo bash）"
fi

OS_NAME="Linux"
if [ -f /etc/os-release ]; then
  OS_NAME="$(grep -E '^PRETTY_NAME=' /etc/os-release | cut -d= -f2- | tr -d '"' || echo "Linux")"
fi
printf "  %s系统环境:%s %s (%s)\n\n" "${C_DIM}" "${C_RESET}" "${OS_NAME}" "$(uname -m)"

# Step 1: Base dependencies
step 1 "检查并安装基础依赖..."
install_base_pkgs
ok "基础工具就绪 (curl / tar / gzip / ca-certificates)"

# Step 2: Node.js 22
step 2 "检查并安装 Node.js 22 LTS..."
ensure_node22
NODE_BIN="$(command -v node)"
NPM_BIN="$(command -v npm)"

# Step 3: Download latest release
step 3 "拉取 RelayGate 最新代码..."
IS_UPGRADE=0
if [ -f "${INSTALL_DIR}/data/panel.db" ]; then
  IS_UPGRADE=1
fi

TMP_DIR="$(mktemp -d /tmp/relaygate-XXXXXX)"
cleanup_tmp() { rm -rf "${TMP_DIR}"; }
trap cleanup_tmp EXIT

curl -fsSL --max-time 60 "${TARBALL_URL}" -o "${TMP_DIR}/app.tar.gz"
mkdir -p "${TMP_DIR}/src"
tar -xzf "${TMP_DIR}/app.tar.gz" -C "${TMP_DIR}/src" --strip-components=1

mkdir -p "${INSTALL_DIR}/data"
chmod 700 "${INSTALL_DIR}/data"
cp -rf "${TMP_DIR}/src/." "${INSTALL_DIR}/"
ok "代码已部署到 ${INSTALL_DIR}$([ "${IS_UPGRADE}" -eq 1 ] && echo "（保留原有数据库与配置）" || echo "")"

# Step 4: Install npm production dependencies
step 4 "安装运行依赖..."
cd "${INSTALL_DIR}"
"${NPM_BIN}" install --omit=dev --no-audit --no-fund --silent >/dev/null 2>&1
mkdir -p "${INSTALL_DIR}/public/vendor/xterm"
if [ -f "${INSTALL_DIR}/node_modules/@xterm/xterm/lib/xterm.js" ]; then
  cp -f "${INSTALL_DIR}/node_modules/@xterm/xterm/css/xterm.css" \
        "${INSTALL_DIR}/node_modules/@xterm/xterm/lib/xterm.js" \
        "${INSTALL_DIR}/node_modules/@xterm/addon-fit/lib/addon-fit.js" \
        "${INSTALL_DIR}/public/vendor/xterm/"
fi
ok "依赖安装完成"

# Step 5: Configure port, credentials & systemd
step 5 "配置随机账号密码与 systemd 自启服务..."
FINAL_PORT="${REQUESTED_PORT}"
GEN_USER=""
GEN_PASS=""
EXISTING_PUBLIC_URL=""
EXISTING_TRUST_PROXY=""
EXISTING_HOST=""

if [ -f "${INSTALL_DIR}/.env" ]; then
  if [ -z "${PORT:-}" ]; then
    OLD_PORT="$(grep -E '^PORT=' "${INSTALL_DIR}/.env" | head -n1 | cut -d= -f2- | tr -d '[:space:]' || true)"
    [ -n "${OLD_PORT}" ] && FINAL_PORT="${OLD_PORT}"
  fi
  EXISTING_PUBLIC_URL="$(grep -E '^PUBLIC_URL=' "${INSTALL_DIR}/.env" | head -n1 | cut -d= -f2- | tr -d '[:space:]' || true)"
  EXISTING_TRUST_PROXY="$(grep -E '^TRUST_PROXY=' "${INSTALL_DIR}/.env" | head -n1 | cut -d= -f2- | tr -d '[:space:]' || true)"
  EXISTING_HOST="$(grep -E '^HOST=' "${INSTALL_DIR}/.env" | head -n1 | cut -d= -f2- | tr -d '[:space:]' || true)"
  # Preserve existing DOMAIN/HTTPS mode during upgrade when DOMAIN is not explicitly passed
  if [ -z "${DOMAIN}" ] && [[ "${EXISTING_PUBLIC_URL}" == https://* ]]; then
    EXISTING_DOMAIN="${EXISTING_PUBLIC_URL#https://}"
    EXISTING_DOMAIN="${EXISTING_DOMAIN%%/*}"
    if [ -n "${EXISTING_DOMAIN}" ]; then
      DOMAIN="${EXISTING_DOMAIN}"
      ok "检测到已有域名配置 ${DOMAIN}，升级将自动保留 HTTPS 与反向代理设置"
    fi
  fi
else
  FINAL_PORT="$(pick_port "${REQUESTED_PORT}")"
  if [ "${FINAL_PORT}" != "${REQUESTED_PORT}" ]; then
    warn "端口 ${REQUESTED_PORT} 已被占用，已自动切换至空闲端口 ${FINAL_PORT}"
  fi
fi

BIND_HOST="${EXISTING_HOST:-0.0.0.0}"
EXTRA_ENV_LINES=""
if [ -n "${DOMAIN}" ]; then
  BIND_HOST="127.0.0.1"
  EXTRA_ENV_LINES="TRUST_PROXY=1"$'\n'"PUBLIC_URL=https://${DOMAIN}"
else
  [ -n "${EXISTING_TRUST_PROXY}" ] && EXTRA_ENV_LINES="${EXTRA_ENV_LINES}TRUST_PROXY=${EXISTING_TRUST_PROXY}"$'\n'
  [ -n "${EXISTING_PUBLIC_URL}" ] && EXTRA_ENV_LINES="${EXTRA_ENV_LINES}PUBLIC_URL=${EXISTING_PUBLIC_URL}"$'\n'
  EXTRA_ENV_LINES="${EXTRA_ENV_LINES%$'\n'}"
fi

# Preserve any custom environment variables (e.g. MASTER_KEY, SESSION_TTL_HOURS, UDP_TIMEOUT_SEC, DATA_DIR)
PRESERVED_EXTRA=""
if [ -f "${INSTALL_DIR}/.env" ]; then
  PRESERVED_EXTRA="$(grep -Ev '^(HOST|PORT|TRUST_PROXY|PUBLIC_URL|ADMIN_USER|ADMIN_PASS)=|^\s*$' "${INSTALL_DIR}/.env" || true)"
fi

write_env_file() {
  local include_init_creds="${1:-0}"
  {
    echo "HOST=${BIND_HOST}"
    echo "PORT=${FINAL_PORT}"
    [ -n "${EXTRA_ENV_LINES}" ] && echo "${EXTRA_ENV_LINES}"
    [ -n "${PRESERVED_EXTRA}" ] && echo "${PRESERVED_EXTRA}"
    if [ "${include_init_creds}" -eq 1 ]; then
      echo "ADMIN_USER=${GEN_USER}"
      echo "ADMIN_PASS=${GEN_PASS}"
    fi
  } > "${INSTALL_DIR}/.env"
  chmod 600 "${INSTALL_DIR}/.env"
}

if [ "${IS_UPGRADE}" -eq 0 ]; then
  GEN_USER="${ADMIN_USER:-rg_$(rand_alnum 6)}"
  GEN_PASS="${ADMIN_PASS:-$(rand_password 18)}"
  write_env_file 1
else
  write_env_file 0
fi

cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=RelayGate Traffic Forwarding Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${INSTALL_DIR}/.env
ExecStart=${NODE_BIN} ${INSTALL_DIR}/src/server.js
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

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  systemctl enable "${SERVICE_NAME}" >/dev/null 2>&1
  systemctl restart "${SERVICE_NAME}"
else
  fail "当前系统未检测到 systemctl，无法注册 systemd 服务。"
fi
ok "服务 ${SERVICE_NAME} 已配置开机自启并启动"

# Step 6: Health check, cleanup init env password, detect public IP
step 6 "健康检查与公网地址探测..."
READY=0
for _ in $(seq 1 40); do
  if curl -fsS --max-time 2 "http://127.0.0.1:${FINAL_PORT}/api/health" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 0.5
done

if [ "${READY}" -ne 1 ]; then
  journalctl -u "${SERVICE_NAME}" -n 20 --no-pager >&2 || true
  fail "服务启动超时，请查看上方日志。"
fi

# Strip initial plaintext ADMIN_USER/ADMIN_PASS from .env after DB user is created
if [ "${IS_UPGRADE}" -eq 0 ]; then
  write_env_file 0
fi

if [ -n "${DOMAIN}" ]; then
  install_caddy
fi

open_local_firewall "${FINAL_PORT}"
PUBLIC_IP="$(detect_public_ip)"
ACCESS_URL="http://${PUBLIC_IP}:${FINAL_PORT}"
[ -n "${DOMAIN}" ] && ACCESS_URL="https://${DOMAIN}"
ELAPSED="$(( $(date +%s) - START_TS ))"
ok "健康检查通过，部署耗时 ${ELAPSED}s"

# ---- Pretty Summary Box ------------------------------------------------------
echo ""
printf "  %s╭────────────────────────────────────────────────────────────%s\n" "${C_BLUE}" "${C_RESET}"
printf "  %s│%s  %s✓  RelayGate 总控面板部署成功！%s  %s(总耗时 %ss)%s\n" "${C_BLUE}" "${C_RESET}" "${C_GREEN}${C_BOLD}" "${C_RESET}" "${C_DIM}" "${ELAPSED}" "${C_RESET}"
printf "  %s├────────────────────────────────────────────────────────────%s\n" "${C_BLUE}" "${C_RESET}"
box_line "访问地址" "${ACCESS_URL}" "${C_CYAN}"
if [ -n "${DOMAIN}" ]; then
  box_line "HTTPS 证书" "Caddy 自动签发 / 自动续期 (Let's Encrypt)" "${C_GREEN}"
fi
if [ "${IS_UPGRADE}" -eq 0 ]; then
  box_line "登录账号" "${GEN_USER}" "${C_GREEN}"
  box_line "登录密码" "${GEN_PASS}" "${C_YELLOW}"
else
  box_line "登录凭据" "已保留你原有的账号与密码" "${C_GREEN}"
fi
box_line "运行状态" "● active (running) · 开机自启" "${C_GREEN}"
box_line "安装目录" "${INSTALL_DIR}" "${C_WHITE}"
printf "  %s├────────────────────────────────────────────────────────────%s\n" "${C_BLUE}" "${C_RESET}"
printf "  %s│%s  %s常用管理命令%s\n" "${C_BLUE}" "${C_RESET}" "${C_DIM}" "${C_RESET}"
printf "  %s│%s    查看状态  %ssystemctl status %s%s\n" "${C_BLUE}" "${C_RESET}" "${C_CYAN}" "${SERVICE_NAME}" "${C_RESET}"
printf "  %s│%s    重启服务  %ssystemctl restart %s%s\n" "${C_BLUE}" "${C_RESET}" "${C_CYAN}" "${SERVICE_NAME}" "${C_RESET}"
printf "  %s│%s    实时日志  %sjournalctl -u %s -f%s\n" "${C_BLUE}" "${C_RESET}" "${C_CYAN}" "${SERVICE_NAME}" "${C_RESET}"
printf "  %s╰────────────────────────────────────────────────────────────%s\n" "${C_BLUE}" "${C_RESET}"
echo ""
if [ -n "${DOMAIN}" ]; then
  printf "  %s提示:%s 1. 请确认域名 %s%s%s 已解析到 %s，并在防火墙/安全组放行 %sTCP 80 & 443%s。\n" "${C_YELLOW}${C_BOLD}" "${C_RESET}" "${C_BOLD}" "${DOMAIN}" "${C_RESET}" "${PUBLIC_IP}" "${C_BOLD}" "${C_RESET}"
else
  printf "  %s提示:%s 1. 请在云安全组或系统防火墙放行 %sTCP %s%s（如需 HTTPS 可传 DOMAIN=域名）。\n" "${C_YELLOW}${C_BOLD}" "${C_RESET}" "${C_BOLD}" "${FINAL_PORT}" "${C_RESET}"
fi
if [ "${IS_UPGRADE}" -eq 0 ]; then
  printf "        2. 请立即保存上方随机账号密码，登录后可在「系统设置」修改，并在「中继节点」接入公网中转机。\n"
fi
echo ""
