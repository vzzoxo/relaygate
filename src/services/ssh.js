'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { Client } = require('ssh2');
const { decryptSecret } = require('./crypto');

const MAX_EXEC_OUTPUT_BYTES = Number(process.env.SSH_MAX_EXEC_BYTES || 2 * 1024 * 1024);
const SSH_HOST_KEY_TOFU = process.env.SSH_HOST_KEY_TOFU === '1' || process.env.SSH_HOST_KEY_TOFU === 'true';
const KNOWN_HOSTS_PATH = path.join(path.resolve(process.env.DATA_DIR || path.join(__dirname, '..', '..', 'data')), 'ssh-known-hosts.json');

function verifyHostKeyTofu(host, port, keyBuf) {
  const fp = crypto.createHash('sha256').update(keyBuf).digest('base64');
  const keyId = `${host}:${port}`;
  try {
    let map = {};
    if (fs.existsSync(KNOWN_HOSTS_PATH)) {
      map = JSON.parse(fs.readFileSync(KNOWN_HOSTS_PATH, 'utf8')) || {};
    }
    if (!map[keyId]) {
      map[keyId] = fp;
      fs.writeFileSync(KNOWN_HOSTS_PATH, JSON.stringify(map, null, 2), { mode: 0o600 });
      return true;
    }
    return map[keyId] === fp;
  } catch {
    return true;
  }
}

const KNOWN_SERVICES = {
  21: 'FTP',
  22: 'SSH',
  23: 'Telnet',
  25: 'SMTP',
  53: 'DNS',
  80: 'HTTP',
  110: 'POP3',
  143: 'IMAP',
  443: 'HTTPS',
  445: 'SMB',
  1433: 'SQL Server',
  1521: 'Oracle',
  2375: 'Docker',
  2376: 'Docker TLS',
  3000: 'Web App',
  3306: 'MySQL',
  3389: 'RDP',
  5000: 'Web App',
  5432: 'PostgreSQL',
  5672: 'RabbitMQ',
  6379: 'Redis',
  8000: 'HTTP Alt',
  8080: 'HTTP Proxy',
  8443: 'HTTPS Alt',
  8888: 'Panel/Web',
  9000: 'App/PHP-FPM',
  9090: 'Prometheus',
  9200: 'Elasticsearch',
  11211: 'Memcached',
  27017: 'MongoDB',
};

function buildConnectConfig(node, timeoutMs = 10000) {
  const cfg = {
    host: node.host,
    port: Number(node.ssh_port ?? node.sshPort ?? 22),
    username: node.username || 'ubuntu',
    readyTimeout: timeoutMs,
    keepaliveInterval: 15000,
    keepaliveCountMax: 3,
  };
  if (SSH_HOST_KEY_TOFU) {
    cfg.hostVerifier = (keyBuf) => verifyHostKeyTofu(cfg.host, cfg.port, keyBuf);
  }

  const authType = node.auth_type ?? node.authType ?? 'password';
  if (authType === 'key') {
    const privateKey = node.privateKey !== undefined ? node.privateKey : decryptSecret(node.private_key_enc);
    if (!privateKey) {
      throw new Error('该节点未配置 SSH 私钥');
    }
    cfg.privateKey = privateKey;
    const passphrase = node.passphrase !== undefined ? node.passphrase : decryptSecret(node.passphrase_enc);
    if (passphrase) cfg.passphrase = passphrase;
  } else {
    const password = node.password !== undefined ? node.password : decryptSecret(node.password_enc);
    if (!password) {
      throw new Error('该节点未配置 SSH 密码');
    }
    cfg.password = password;
  }
  return cfg;
}

function formatSshError(err) {
  if (!err) return '未知 SSH 错误';
  const msg = err.message || String(err);
  if (err.level === 'client-authentication' || /All configured authentication methods failed/i.test(msg)) {
    return 'SSH 认证失败，请检查用户名、密码或私钥是否正确';
  }
  if (err.code === 'ECONNREFUSED') return '连接被拒绝，请确认目标 IP/域名和 SSH 端口正确且 sshd 已启动';
  if (err.code === 'ETIMEDOUT' || /Timed out/i.test(msg)) return '连接超时，请检查网络路由、防火墙或安全组是否放行 SSH 端口';
  if (err.code === 'EHOSTUNREACH' || err.code === 'ENETUNREACH') return '网络不可达，请确认转发机与目标节点之间网络已打通';
  if (/Cannot parse privateKey/i.test(msg)) return '私钥格式无效，请检查是否粘贴了完整的 OpenSSH/PEM 私钥及口令';
  return msg;
}

function connectClient(node, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    let cfg;
    try {
      cfg = buildConnectConfig(node, timeoutMs);
    } catch (err) {
      return reject(err);
    }
    const conn = new Client();
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      conn.end();
      reject(new Error('SSH 连接超时'));
    }, timeoutMs + 2000);

    conn.once('ready', () => {
      clearTimeout(timer);
      if (settled) {
        conn.end();
        return;
      }
      settled = true;
      resolve(conn);
    });

    conn.once('error', (err) => {
      clearTimeout(timer);
      if (settled) return;
      settled = true;
      reject(new Error(formatSshError(err)));
    });

    try {
      conn.connect(cfg);
    } catch (err) {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        reject(new Error(formatSshError(err)));
      }
    }
  });
}

function execCommand(conn, command, timeoutMs = 12000) {
  return new Promise((resolve, reject) => {
    let stdout = '';
    let stderr = '';
    let done = false;

    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      reject(new Error('远程命令执行超时'));
    }, timeoutMs);

    conn.exec(command, (err, stream) => {
      if (err) {
        clearTimeout(timer);
        if (!done) {
          done = true;
          reject(err);
        }
        return;
      }
      stream.on('data', (chunk) => {
        if (stdout.length < MAX_EXEC_OUTPUT_BYTES) {
          stdout += chunk.toString('utf8').slice(0, MAX_EXEC_OUTPUT_BYTES - stdout.length);
        }
      });
      stream.stderr.on('data', (chunk) => {
        if (stderr.length < MAX_EXEC_OUTPUT_BYTES) {
          stderr += chunk.toString('utf8').slice(0, MAX_EXEC_OUTPUT_BYTES - stderr.length);
        }
      });
      stream.on('close', (code) => {
        clearTimeout(timer);
        if (!done) {
          done = true;
          resolve({ code: code ?? 0, stdout, stderr });
        }
      });
    });
  });
}

async function fetchNodeMetrics(node) {
  const start = Date.now();
  const conn = await connectClient(node, 10000);
  try {
    const cmd = `sh -c '
echo "===HOSTNAME==="; hostname 2>/dev/null
echo "===OS==="; (grep -E "^PRETTY_NAME=" /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d "\\"" || uname -sr)
echo "===KERNEL==="; uname -r 2>/dev/null
echo "===ARCH==="; uname -m 2>/dev/null
echo "===CPUS==="; nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1
echo "===UPTIME==="; awk "{print int(\\$1)}" /proc/uptime 2>/dev/null || echo 0
echo "===LOAD==="; awk "{print \\$1, \\$2, \\$3}" /proc/loadavg 2>/dev/null || echo "0 0 0"
echo "===MEM==="; awk "/^MemTotal:/{t=\\$2} /^MemAvailable:/{a=\\$2} /^MemFree:/{f=\\$2} /^SwapTotal:/{st=\\$2} /^SwapFree:/{sf=\\$2} END{if(a==0)a=f; print t*1024, (t-a)*1024, a*1024, st*1024, (st-sf)*1024}" /proc/meminfo 2>/dev/null
echo "===DISK==="; df -B1 / 2>/dev/null | awk "NR==2{print \\$2, \\$3, \\$4}"
echo "===CPU_STAT_1==="; head -n1 /proc/stat 2>/dev/null
echo "===NET_1==="; awk "NR>2 && \\$1 !~ /^(lo|docker|br-|veth|virbr|tun|tap)/{rx+=\\$2; tx+=\\$10} END{print rx+0, tx+0}" /proc/net/dev 2>/dev/null
sleep 0.3
echo "===CPU_STAT_2==="; head -n1 /proc/stat 2>/dev/null
echo "===NET_2==="; awk "NR>2 && \\$1 !~ /^(lo|docker|br-|veth|virbr|tun|tap)/{rx+=\\$2; tx+=\\$10} END{print rx+0, tx+0}" /proc/net/dev 2>/dev/null
echo "===SOCKS==="; awk "NR>1{c++} END{print c+0}" /proc/net/tcp /proc/net/tcp6 2>/dev/null || echo 0
'`;
    const { stdout } = await execCommand(conn, cmd, 12000);
    const sections = parseSections(stdout);

    const parseCpuLine = (line) => {
      const nums = String(line || '').trim().split(/\s+/).slice(1).map(Number);
      if (nums.length < 4 || nums.some(Number.isNaN)) return null;
      const idle = nums[3] + (nums[4] || 0);
      const total = nums.reduce((a, b) => a + b, 0);
      return { idle, total };
    };

    const s1 = parseCpuLine(sections.CPU_STAT_1);
    const s2 = parseCpuLine(sections.CPU_STAT_2);
    let cpuPercent = 0;
    if (s1 && s2 && s2.total > s1.total) {
      cpuPercent = Math.round(((s2.total - s1.total - (s2.idle - s1.idle)) / (s2.total - s1.total)) * 1000) / 10;
    }

    const memParts = (sections.MEM || '').trim().split(/\s+/).map(Number);
    const memTotal = memParts[0] || 0;
    const memUsed = memParts[1] || 0;
    const memAvail = memParts[2] || 0;
    const swapTotal = memParts[3] || 0;
    const swapUsed = memParts[4] || 0;
    const memPercent = memTotal > 0 ? Math.round((memUsed / memTotal) * 1000) / 10 : 0;

    const diskParts = (sections.DISK || '').trim().split(/\s+/).map(Number);
    const diskTotal = diskParts[0] || 0;
    const diskUsed = diskParts[1] || 0;
    const diskAvail = diskParts[2] || 0;
    const diskPercent = diskTotal > 0 ? Math.round((diskUsed / diskTotal) * 1000) / 10 : 0;

    const net1 = (sections.NET_1 || '0 0').trim().split(/\s+/).map(Number);
    const net2 = (sections.NET_2 || '0 0').trim().split(/\s+/).map(Number);
    const rxBytes = net2[0] || net1[0] || 0;
    const txBytes = net2[1] || net1[1] || 0;
    const rxSpeed = net2[0] >= net1[0] ? Math.round((net2[0] - net1[0]) / 0.3) : 0;
    const txSpeed = net2[1] >= net1[1] ? Math.round((net2[1] - net1[1]) / 0.3) : 0;
    const tcpConns = Number((sections.SOCKS || '0').trim()) || 0;
    const loadAvg = (sections.LOAD || '0 0 0').trim().split(/\s+/).map((n) => Math.round((Number(n) || 0) * 100) / 100);

    return {
      latencyMs: Date.now() - start,
      hostname: (sections.HOSTNAME || '').trim(),
      os: (sections.OS || '').trim(),
      kernel: (sections.KERNEL || '').trim(),
      arch: (sections.ARCH || '').trim(),
      cpus: Number((sections.CPUS || '1').trim()) || 1,
      uptimeSec: Number((sections.UPTIME || '0').trim()) || 0,
      cpuPercent: Math.max(0, Math.min(100, cpuPercent)),
      loadAvg,
      mem: { total: memTotal, used: memUsed, free: memAvail, percent: memPercent, swapTotal, swapUsed },
      disk: { total: diskTotal, used: diskUsed, free: diskAvail, percent: diskPercent },
      net: { rxBytes, txBytes, rxSpeed, txSpeed },
      tcpConns,
      checkedAt: Date.now(),
    };
  } finally {
    conn.end();
  }
}

function parseSections(text) {
  const out = {};
  let current = null;
  for (const line of String(text || '').split(/\r?\n/)) {
    const m = line.match(/^===([A-Z0-9_]+)===$/);
    if (m) {
      current = m[1];
      out[current] = '';
    } else if (current) {
      out[current] += (out[current] ? '\n' : '') + line;
    }
  }
  return out;
}

function parseSsOutput(text) {
  const ports = [];
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('Netid') || line.startsWith('State')) continue;
    const cols = line.split(/\s+/);
    if (cols.length < 5) continue;
    const netid = cols[0].toLowerCase();
    const proto = netid.startsWith('udp') ? 'udp' : netid.startsWith('tcp') ? 'tcp' : null;
    if (!proto) continue;

    // ss -tulpn: Netid State Recv-Q Send-Q Local_Address:Port Peer_Address:Port Process
    const localAddr = cols[4] || '';
    const m = localAddr.match(/:(\d+)$/);
    if (!m) continue;
    const port = Number(m[1]);
    const bind = localAddr.slice(0, -(m[1].length + 1));

    let processName = '';
    const procMatch = line.match(/\(\("([^"]+)"/);
    if (procMatch) processName = procMatch[1];

    ports.push({ proto, bind, port, process: processName });
  }
  return ports;
}

function parseNetstatOutput(text) {
  const ports = [];
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || !/^(tcp|udp)/i.test(line)) continue;
    const cols = line.split(/\s+/);
    const proto = cols[0].toLowerCase().startsWith('udp') ? 'udp' : 'tcp';
    const localAddr = cols[3] || '';
    const m = localAddr.match(/:(\d+)$/);
    if (!m) continue;
    const port = Number(m[1]);
    const bind = localAddr.slice(0, -(m[1].length + 1));
    let processName = '';
    const last = cols[cols.length - 1] || '';
    if (last.includes('/')) {
      processName = last.split('/').slice(1).join('/').replace(/:$/, '');
    }
    ports.push({ proto, bind, port, process: processName });
  }
  return ports;
}

function parseProcNet(text, proto) {
  const ports = [];
  for (const raw of String(text || '').split(/\r?\n/).slice(1)) {
    const cols = raw.trim().split(/\s+/);
    if (cols.length < 4) continue;
    const state = cols[3];
    if (proto === 'tcp' && state !== '0A') continue; // LISTEN
    const [hexIp, hexPort] = cols[1].split(':');
    const port = parseInt(hexPort, 16);
    if (!port || Number.isNaN(port)) continue;
    let bind = '0.0.0.0';
    if (hexIp && hexIp.length === 8) {
      const octets = [
        parseInt(hexIp.slice(6, 8), 16),
        parseInt(hexIp.slice(4, 6), 16),
        parseInt(hexIp.slice(2, 4), 16),
        parseInt(hexIp.slice(0, 2), 16),
      ];
      bind = octets.join('.');
    } else if (hexIp && hexIp.length === 32) {
      bind = hexIp === '00000000000000000000000000000000' ? '::' : '[ipv6]';
    }
    ports.push({ proto, bind, port, process: '' });
  }
  return ports;
}

async function scanNodePorts(node) {
  const conn = await connectClient(node, 10000);
  try {
    const cmd = `sh -c '
if command -v ss >/dev/null 2>&1; then
  echo "===FORMAT_SS==="
  ss -tulpn 2>/dev/null || ss -tuln 2>/dev/null
elif command -v netstat >/dev/null 2>&1; then
  echo "===FORMAT_NETSTAT==="
  netstat -tulpn 2>/dev/null || netstat -tuln 2>/dev/null
else
  echo "===FORMAT_PROC_TCP==="
  cat /proc/net/tcp 2>/dev/null
  echo "===FORMAT_PROC_TCP6==="
  cat /proc/net/tcp6 2>/dev/null
  echo "===FORMAT_PROC_UDP==="
  cat /proc/net/udp 2>/dev/null
fi
'`;
    const { stdout } = await execCommand(conn, cmd, 12000);
    let raw = [];
    if (stdout.includes('===FORMAT_SS===')) {
      raw = parseSsOutput(stdout.split('===FORMAT_SS===')[1]);
    } else if (stdout.includes('===FORMAT_NETSTAT===')) {
      raw = parseNetstatOutput(stdout.split('===FORMAT_NETSTAT===')[1]);
    } else {
      const sec = parseSections(stdout);
      raw = [
        ...parseProcNet(sec.FORMAT_PROC_TCP, 'tcp'),
        ...parseProcNet(sec.FORMAT_PROC_TCP6, 'tcp'),
        ...parseProcNet(sec.FORMAT_PROC_UDP, 'udp'),
      ];
    }

    // Deduplicate by proto + port
    const map = new Map();
    for (const item of raw) {
      const key = `${item.proto}:${item.port}`;
      const existing = map.get(key);
      const isLocalOnly = item.bind === '127.0.0.1' || item.bind === '::1' || item.bind.startsWith('127.');
      if (!existing) {
        map.set(key, {
          proto: item.proto,
          port: item.port,
          binds: [item.bind],
          process: item.process || '',
          service: KNOWN_SERVICES[item.port] || '',
          localOnly: isLocalOnly,
        });
      } else {
        if (!existing.binds.includes(item.bind)) existing.binds.push(item.bind);
        if (!existing.process && item.process) existing.process = item.process;
        if (!isLocalOnly) existing.localOnly = false;
      }
    }

    return Array.from(map.values())
      .sort((a, b) => a.port - b.port || a.proto.localeCompare(b.proto))
      .map((item) => ({
        ...item,
        bind: item.binds.join(', '),
      }));
  } finally {
    conn.end();
  }
}

async function attachWebSSH(ws, node, { cols = 100, rows = 30 } = {}) {
  const safeSend = (payload) => {
    if (ws.readyState === 1) {
      ws.send(JSON.stringify(payload));
    }
  };

  let conn = null;
  let stream = null;
  let closed = false;

  const cleanup = () => {
    if (closed) return;
    closed = true;
    try { if (stream) stream.end(); } catch (_) {}
    try { if (conn) conn.end(); } catch (_) {}
  };

  ws.on('close', cleanup);
  ws.on('error', cleanup);

  safeSend({ type: 'status', message: `正在连接 ${node.username}@${node.host}:${node.ssh_port || 22} ...` });

  try {
    conn = await connectClient(node, 12000);
  } catch (err) {
    safeSend({ type: 'error', message: err.message });
    ws.close(1011, 'SSH connect failed');
    return;
  }

  if (closed) {
    conn.end();
    return;
  }

  conn.on('end', () => {
    safeSend({ type: 'status', message: 'SSH 连接已断开' });
    cleanup();
    if (ws.readyState === 1) ws.close(1000, 'SSH ended');
  });
  conn.on('error', (err) => {
    safeSend({ type: 'error', message: formatSshError(err) });
    cleanup();
    if (ws.readyState === 1) ws.close(1011, 'SSH error');
  });

  conn.shell({ term: 'xterm-256color', cols: Number(cols) || 100, rows: Number(rows) || 30 }, (err, sh) => {
    if (err) {
      safeSend({ type: 'error', message: `打开终端失败: ${err.message}` });
      cleanup();
      if (ws.readyState === 1) ws.close(1011, 'Shell error');
      return;
    }
    stream = sh;
    safeSend({ type: 'ready' });

    sh.on('data', (data) => {
      safeSend({ type: 'data', data: data.toString('utf8') });
    });

    sh.stderr.on('data', (data) => {
      safeSend({ type: 'data', data: data.toString('utf8') });
    });

    sh.on('close', () => {
      safeSend({ type: 'exit', message: '会话已结束' });
      cleanup();
      if (ws.readyState === 1) ws.close(1000, 'Shell closed');
    });

    ws.on('message', (raw) => {
      let msg;
      try {
        msg = JSON.parse(raw.toString('utf8'));
      } catch {
        return;
      }
      if (!stream || closed) return;
      if (msg.type === 'data' && typeof msg.data === 'string') {
        stream.write(msg.data);
      } else if (msg.type === 'resize') {
        const r = Math.max(5, Math.min(200, Number(msg.rows) || 30));
        const c = Math.max(10, Math.min(400, Number(msg.cols) || 100));
        try { stream.setWindow(r, c, 0, 0); } catch (_) {}
      } else if (msg.type === 'ping') {
        safeSend({ type: 'pong' });
      }
    });
  });
}

module.exports = {
  fetchNodeMetrics,
  scanNodePorts,
  attachWebSSH,
};
