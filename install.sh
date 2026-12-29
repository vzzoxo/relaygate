#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_NAME="relaygate"
PANEL_PORT="${PORT:-8899}"

# [LEGACY / LOCAL ONLY] 本脚本为旧版源码目录本地部署脚本（与 deploy.sh 存在重复逻辑，不含 Caddy HTTPS 与随机强凭据）。
# 生产环境请优先使用根目录 deploy.sh。

echo "=== 安装 RelayGate 流量转发管理面板 ==="
echo "安装目录: ${APP_DIR}"
echo "监听端口: ${PANEL_PORT}"

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 权限运行: sudo bash install.sh"
  exit 1
fi

install_node22() {
  if command -v node >/dev/null 2>&1; then
    local major
    major="$(node -p "process.versions.node.split('.')[0]" 2>/dev/null || echo 0)"
    if [ "${major}" -ge 22 ]; then
      echo "已检测到 Node.js $(node -v)，跳过安装。"
      return 0
    fi
  fi

  echo "正在安装 Node.js 22..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y
    apt-get install -y curl ca-certificates
    curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
    apt-get install -y nodejs
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y curl ca-certificates
    curl -fsSL https://rpm.nodesource.com/setup_22.x | bash -
    dnf install -y nodejs
  elif command -v yum >/dev/null 2>&1; then
    yum install -y curl ca-certificates
    curl -fsSL https://rpm.nodesource.com/setup_22.x | bash -
    yum install -y nodejs
  else
    echo "无法自动安装 Node.js 22，请手动安装 Node.js >= 22 后重试。"
    exit 1
  fi
}

install_node22

NODE_BIN="$(command -v node)"
echo "Node.js 路径: ${NODE_BIN} ($(node -v))"

cd "${APP_DIR}"
if [ ! -d "${APP_DIR}/node_modules" ]; then
  echo "正在安装依赖..."
  npm install --omit=dev --no-audit --no-fund
fi

# Ensure xterm vendor assets exist
mkdir -p "${APP_DIR}/public/vendor/xterm" "${APP_DIR}/data"
chmod 700 "${APP_DIR}/data"
if [ -f "${APP_DIR}/node_modules/@xterm/xterm/lib/xterm.js" ]; then
  cp -f "${APP_DIR}/node_modules/@xterm/xterm/css/xterm.css" \
        "${APP_DIR}/node_modules/@xterm/xterm/lib/xterm.js" \
        "${APP_DIR}/node_modules/@xterm/addon-fit/lib/addon-fit.js" \
        "${APP_DIR}/public/vendor/xterm/"
fi

# Write .env if not present
if [ ! -f "${APP_DIR}/.env" ]; then
  cat > "${APP_DIR}/.env" <<EOF
HOST=0.0.0.0
PORT=${PANEL_PORT}
# 如使用 Nginx/Caddy 反向代理并启用 HTTPS，请取消注释下面一行
# TRUST_PROXY=1
# 可选：自定义管理员初始密码或主密钥
# ADMIN_USER=admin
# ADMIN_PASS=
# MASTER_KEY=
EOF
  chmod 600 "${APP_DIR}/.env"
fi

cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=RelayGate Traffic Forwarding Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${APP_DIR}
EnvironmentFile=${APP_DIR}/.env
ExecStart=${NODE_BIN} ${APP_DIR}/src/server.js
Restart=always
RestartSec=3
LimitNOFILE=65535
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}"
systemctl restart "${SERVICE_NAME}"

sleep 2

echo ""
echo "=== 部署完成 ==="
systemctl --no-pager --full status "${SERVICE_NAME}" | head -n 12 || true
echo ""
if [ -f "${APP_DIR}/data/init-credentials.txt" ]; then
  cat "${APP_DIR}/data/init-credentials.txt"
fi
echo "请在防火墙或云安全组入站规则中放行面板端口 TCP ${PANEL_PORT}（以及后续创建的转发端口）。"
echo "管理命令: systemctl status|restart|stop ${SERVICE_NAME}"
echo "查看日志: journalctl -u ${SERVICE_NAME} -f"
