'use strict';

const fs = require('node:fs');
const { DatabaseSync } = require('node:sqlite');
const { DB_PATH, INIT_CRED_PATH } = require('../config');
const { hashPassword, generatePassword } = require('./crypto');

let db = null;

const DEFAULT_SSH_SCRIPTS = [
  {
    name: '系统信息概览',
    category: '系统监控',
    description: '查看系统版本、内核、运行时间、内存与磁盘空间',
    command: 'uname -a && (cat /etc/os-release | grep PRETTY_NAME || true) && uptime && free -h && df -h /',
    confirm_before_run: 0,
    sort_order: 10,
  },
  {
    name: '查看监听端口',
    category: '网络与端口',
    description: '列出当前机器所有 TCP/UDP 监听端口与对应进程',
    command: 'ss -tulpn 2>/dev/null || netstat -tulpn',
    confirm_before_run: 0,
    sort_order: 20,
  },
  {
    name: '内存占用 Top 10',
    category: '系统监控',
    description: '按内存占用从高到低显示前 10 个进程',
    command: 'ps aux --sort=-%mem | head -n 11',
    confirm_before_run: 0,
    sort_order: 30,
  },
  {
    name: 'CPU 占用 Top 10',
    category: '系统监控',
    description: '按 CPU 占用从高到低显示前 10 个进程',
    command: 'ps aux --sort=-%cpu | head -n 11',
    confirm_before_run: 0,
    sort_order: 40,
  },
  {
    name: '查看公网出口 IP',
    category: '网络与端口',
    description: '检测本机当前出站公网 IP 地址',
    command: 'curl -sS --max-time 5 https://checkip.amazonaws.com || curl -sS --max-time 5 https://api.ipify.org; echo',
    confirm_before_run: 0,
    sort_order: 50,
  },
  {
    name: '查看最近系统日志',
    category: '系统监控',
    description: '显示最近 50 条 systemd 日志',
    command: 'journalctl -n 50 --no-pager',
    confirm_before_run: 0,
    sort_order: 60,
  },
  {
    name: '更新系统软件包',
    category: '运维部署',
    description: '自动适配 Debian/Ubuntu (apt) 与 CentOS/AL (dnf/yum)',
    command: 'if command -v apt-get >/dev/null 2>&1; then apt-get update && apt-get upgrade -y; elif command -v dnf >/dev/null 2>&1; then dnf upgrade -y; elif command -v yum >/dev/null 2>&1; then yum update -y; fi',
    confirm_before_run: 1,
    sort_order: 70,
  },
  {
    name: '一键安装 Docker',
    category: '运维部署',
    description: '通过官方脚本安装并启用 Docker 服务',
    command: 'curl -fsSL https://get.docker.com | sh && systemctl enable --now docker && docker --version',
    confirm_before_run: 1,
    sort_order: 80,
  },
  {
    name: '开启 TCP BBR 加速',
    category: '网络与端口',
    description: '写入 sysctl 配置并启用 Linux BBR 拥塞控制算法',
    command: 'grep -q "net.ipv4.tcp_congestion_control=bbr" /etc/sysctl.conf || printf "\\nnet.core.default_qdisc=fq\\nnet.ipv4.tcp_congestion_control=bbr\\n" >> /etc/sysctl.conf && sysctl -p && sysctl net.ipv4.tcp_congestion_control',
    confirm_before_run: 1,
    sort_order: 90,
  },
  {
    name: '重启 SSH 服务',
    category: '运维部署',
    description: '修改 sshd_config 后重启 SSH 服务使其生效',
    command: 'systemctl restart sshd 2>/dev/null || systemctl restart ssh',
    confirm_before_run: 1,
    sort_order: 100,
  },
];

function initDb() {
  if (db) return db;
  db = new DatabaseSync(DB_PATH);
  try {
    fs.chmodSync(DB_PATH, 0o600);
  } catch (_) {}

  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      ip TEXT,
      user_agent TEXT,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS credentials (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      username TEXT NOT NULL DEFAULT 'root',
      auth_type TEXT NOT NULL DEFAULT 'password',
      password_enc TEXT DEFAULT '',
      private_key_enc TEXT DEFAULT '',
      passphrase_enc TEXT DEFAULT '',
      is_default INTEGER NOT NULL DEFAULT 0,
      notes TEXT DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS gateways (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      region TEXT DEFAULT '',
      public_host TEXT DEFAULT '',
      local_ip TEXT DEFAULT '',
      is_local INTEGER NOT NULL DEFAULT 0,
      token_hash TEXT UNIQUE,
      status TEXT NOT NULL DEFAULT 'offline',
      agent_version TEXT DEFAULT '',
      last_seen_at INTEGER DEFAULT 0,
      last_metrics_json TEXT DEFAULT '',
      notes TEXT DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS nodes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      host TEXT NOT NULL,
      ssh_port INTEGER NOT NULL DEFAULT 22,
      username TEXT NOT NULL DEFAULT 'ubuntu',
      auth_type TEXT NOT NULL DEFAULT 'password',
      password_enc TEXT DEFAULT '',
      private_key_enc TEXT DEFAULT '',
      passphrase_enc TEXT DEFAULT '',
      credential_id INTEGER,
      gateway_id INTEGER,
      node_type TEXT NOT NULL DEFAULT 'linux',
      tags TEXT DEFAULT '',
      notes TEXT DEFAULT '',
      status TEXT DEFAULT 'unknown',
      last_error TEXT DEFAULT '',
      last_checked_at INTEGER DEFAULT 0,
      last_metrics_json TEXT DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS ssh_scripts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT '自定义',
      command TEXT NOT NULL,
      description TEXT DEFAULT '',
      confirm_before_run INTEGER NOT NULL DEFAULT 0,
      sort_order INTEGER NOT NULL DEFAULT 100,
      is_builtin INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS rules (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      node_id INTEGER,
      gateway_id INTEGER,
      protocol TEXT NOT NULL DEFAULT 'tcp',
      listen_host TEXT NOT NULL DEFAULT '0.0.0.0',
      listen_port INTEGER NOT NULL,
      target_host TEXT NOT NULL,
      target_port INTEGER NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      bytes_in INTEGER NOT NULL DEFAULT 0,
      bytes_out INTEGER NOT NULL DEFAULT 0,
      traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
      quota_exceeded INTEGER NOT NULL DEFAULT 0,
      total_connections INTEGER NOT NULL DEFAULT 0,
      notes TEXT DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      action TEXT NOT NULL,
      target TEXT DEFAULT '',
      detail TEXT DEFAULT '',
      ip TEXT DEFAULT '',
      username TEXT DEFAULT '',
      created_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_rules_node_id ON rules(node_id);
    CREATE INDEX IF NOT EXISTS idx_rules_listen_port ON rules(listen_port);
    CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
    CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_logs(created_at DESC);
  `);

  runMigrations();
  ensureDefaultSettings();
  ensureDefaultScripts();
  ensureAdminUser();
  pruneAuditLogs();
  checkpointWal();
  return db;
}

function runMigrations() {
  const nodeCols = db.prepare('PRAGMA table_info(nodes)').all().map((c) => c.name);
  if (!nodeCols.includes('credential_id')) {
    db.exec('ALTER TABLE nodes ADD COLUMN credential_id INTEGER');
  }
  if (!nodeCols.includes('node_type')) {
    db.exec("ALTER TABLE nodes ADD COLUMN node_type TEXT NOT NULL DEFAULT 'linux'");
  }
  if (!nodeCols.includes('gateway_id')) {
    db.exec('ALTER TABLE nodes ADD COLUMN gateway_id INTEGER');
  }

  const ruleCols = db.prepare('PRAGMA table_info(rules)').all().map((c) => c.name);
  if (!ruleCols.includes('gateway_id')) {
    db.exec('ALTER TABLE rules ADD COLUMN gateway_id INTEGER');
  }
  if (!ruleCols.includes('traffic_limit_bytes')) {
    db.exec('ALTER TABLE rules ADD COLUMN traffic_limit_bytes INTEGER NOT NULL DEFAULT 0');
  }
  if (!ruleCols.includes('quota_exceeded')) {
    db.exec('ALTER TABLE rules ADD COLUMN quota_exceeded INTEGER NOT NULL DEFAULT 0');
  }

  // Pure Master mode: remove unused legacy local gateway if it has no nodes or rules
  const localGws = db.prepare('SELECT id FROM gateways WHERE is_local = 1').all();
  for (const lg of localGws) {
    const nCnt = db.prepare('SELECT COUNT(*) AS cnt FROM nodes WHERE gateway_id = ?').get(lg.id)?.cnt || 0;
    const rCnt = db.prepare('SELECT COUNT(*) AS cnt FROM rules WHERE gateway_id = ?').get(lg.id)?.cnt || 0;
    if (nCnt === 0 && rCnt === 0) {
      db.prepare('DELETE FROM gateways WHERE id = ?').run(lg.id);
    }
  }
  db.exec('CREATE INDEX IF NOT EXISTS idx_nodes_gateway_id ON nodes(gateway_id)');
  db.exec('CREATE INDEX IF NOT EXISTS idx_rules_gateway_id ON rules(gateway_id)');
}

function ensureDefaultSettings() {
  const now = Date.now();
  const defaults = {
    panel_name: 'RelayGate 流量转发面板',
    public_host: '',
    port_range_start: '10000',
    port_range_end: '60000',
    monitor_interval_min: '5',
  };
  const stmt = db.prepare(
    'INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)'
  );
  for (const [key, value] of Object.entries(defaults)) {
    stmt.run(key, value, now);
  }
}

function ensureDefaultScripts() {
  const seeded = db.prepare('SELECT value FROM settings WHERE key = ?').get('scripts_seeded');
  if (seeded && seeded.value === '1') return;

  const existingCount = db.prepare('SELECT COUNT(*) AS cnt FROM ssh_scripts').get()?.cnt || 0;
  const now = Date.now();
  if (existingCount === 0) {
    const stmt = db.prepare(
      `INSERT INTO ssh_scripts (name, category, command, description, confirm_before_run, sort_order, is_builtin, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`
    );
    for (const s of DEFAULT_SSH_SCRIPTS) {
      stmt.run(s.name, s.category, s.command, s.description, s.confirm_before_run, s.sort_order, now, now);
    }
  }
  db.prepare(
    'INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at'
  ).run('scripts_seeded', '1', now);
}

function ensureAdminUser() {
  const row = db.prepare('SELECT COUNT(*) AS cnt FROM users').get();
  if (row && row.cnt > 0) return;

  const username = (process.env.ADMIN_USER || 'admin').trim();
  const password = process.env.ADMIN_PASS || generatePassword(16);
  const now = Date.now();
  db.prepare(
    'INSERT INTO users (username, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?)'
  ).run(username, hashPassword(password), now, now);

  if (!process.env.ADMIN_PASS) {
    const content = [
      'RelayGate 流量转发面板 - 初始管理员账号（请登录后尽快修改密码并删除此文件）',
      `用户名: ${username}`,
      `密码: ${password}`,
      `生成时间: ${new Date(now).toISOString()}`,
      '',
    ].join('\n');
    fs.writeFileSync(INIT_CRED_PATH, content, { mode: 0o600 });
    console.log('\n====================================================');
    console.log(' 首次启动已生成管理员账号 (已保存至 data/init-credentials.txt)');
    console.log(`   用户名: ${username}`);
    console.log(`   密  码: ${password}`);
    console.log('====================================================\n');
  } else {
    console.log(`已使用环境变量 ADMIN_USER (${username}) 初始化管理员账号。`);
  }
}

function getDb() {
  return db || initDb();
}

function getSetting(key, fallback = '') {
  const row = getDb().prepare('SELECT value FROM settings WHERE key = ?').get(key);
  return row ? row.value : fallback;
}

function getAllSettings() {
  const rows = getDb().prepare('SELECT key, value FROM settings').all();
  const out = {};
  for (const r of rows) out[r.key] = r.value;
  return out;
}

function setSetting(key, value) {
  const now = Date.now();
  getDb()
    .prepare(
      'INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at'
    )
    .run(key, String(value), now);
}

function logAudit(action, { target = '', detail = '', ip = '', username = '' } = {}) {
  try {
    getDb()
      .prepare(
        'INSERT INTO audit_logs (action, target, detail, ip, username, created_at) VALUES (?, ?, ?, ?, ?, ?)'
      )
      .run(String(action), String(target), String(detail), String(ip), String(username), Date.now());
  } catch (err) {
    console.error('Audit log error:', err.message);
  }
}

function pruneAuditLogs(maxRows = 5000) {
  try {
    const row = getDb().prepare('SELECT COUNT(*) AS cnt FROM audit_logs').get();
    if (row && row.cnt > maxRows) {
      getDb()
        .prepare(
          'DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY id DESC LIMIT ?)'
        )
        .run(maxRows);
    }
  } catch (_) {}
}

function checkpointWal() {
  try {
    getDb().exec('PRAGMA wal_checkpoint(TRUNCATE);');
  } catch (_) {}
}

module.exports = {
  initDb,
  getDb,
  getSetting,
  getAllSettings,
  setSetting,
  logAudit,
  pruneAuditLogs,
  checkpointWal,
};
