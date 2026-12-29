'use strict';

const http = require('node:http');
const path = require('node:path');
const fs = require('node:fs');
const { spawn } = require('node:child_process');
const express = require('express');
const { WebSocketServer } = require('ws');
const { HOST, PORT, ROOT_DIR } = require('./config');
const { initDb, getDb, logAudit } = require('./services/db');
const { getSessionFromRequest, getClientIp, isHttpsRequest } = require('./services/auth');
const forwarder = require('./services/forwarder');
const agentHub = require('./services/agentHub');
const monitor = require('./services/monitor');
const { getHostMetrics } = require('./services/hostInfo');
const { attachWebSSH } = require('./services/ssh');

const authRoutes = require('./routes/auth');
const gatewayRoutes = require('./routes/gateways');
const nodeRoutes = require('./routes/nodes');
const ruleRoutes = require('./routes/rules');
const credentialRoutes = require('./routes/credentials');
const scriptRoutes = require('./routes/scripts');
const systemRoutes = require('./routes/system');

initDb();

const app = express();
app.disable('x-powered-by');

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
  );
  if (isHttpsRequest(req)) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  next();
});

app.use(express.json({ limit: '2mb' }));

// Same-origin check for browser state-changing requests
app.use('/api', (req, res, next) => {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  if (req.headers['sec-fetch-site'] === 'cross-site') {
    return res.status(403).json({ error: '跨域请求被拒绝' });
  }
  const origin = req.headers.origin;
  if (origin) {
    try {
      const originHost = new URL(origin).host;
      if (originHost !== req.headers.host) {
        return res.status(403).json({ error: '跨域请求被拒绝' });
      }
    } catch {
      return res.status(403).json({ error: '无效的请求来源' });
    }
  }
  next();
});

app.get('/api/health', (req, res) => {
  res.json({ ok: true, time: Date.now(), role: 'master' });
});

// Public installer script for Relay Agents (contains no secrets)
app.get('/agent-install.sh', (req, res) => {
  const scriptPath = path.join(ROOT_DIR, 'agent-install.sh');
  if (!fs.existsSync(scriptPath)) {
    return res.status(404).send('agent-install.sh not found');
  }
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.sendFile(scriptPath);
});

// Token-authenticated lightweight Agent bundle download directly from Master
app.get('/api/agent/bundle.tar.gz', (req, res) => {
  const authHeader = req.headers.authorization || '';
  const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const gw = agentHub.authenticateToken(bearer);
  if (!gw) {
    return res.status(401).json({ error: '无效的 Agent Token' });
  }
  res.setHeader('Content-Type', 'application/gzip');
  res.setHeader('Content-Disposition', 'attachment; filename="relaygate-agent.tar.gz"');
  const tar = spawn('tar', [
    '-czf', '-',
    '-C', ROOT_DIR,
    'package.json',
    'src/agent.js',
    'src/services/forwardCore.js',
    'src/services/hostInfo.js',
    'src/services/ssh.js',
    'src/services/crypto.js',
    'src/config.js',
  ]);
  tar.stdout.pipe(res);
  tar.stderr.on('data', (d) => console.error('tar agent bundle stderr:', d.toString()));
  tar.on('error', () => {
    if (!res.headersSent) res.status(500).end();
    else res.destroy();
  });
  tar.on('close', (code) => {
    if (code !== 0 && code !== null) {
      console.error(`tar agent bundle exited with code ${code}`);
      if (!res.headersSent) res.status(500).end();
      else res.destroy();
    }
  });
  req.on('close', () => {
    if (!res.writableEnded && !tar.killed) {
      try { tar.kill('SIGTERM'); } catch (_) {}
    }
  });
});

app.use('/api/auth', authRoutes);
app.use('/api/gateways', gatewayRoutes);
app.use('/api/nodes', nodeRoutes);
app.use('/api/rules', ruleRoutes);
app.use('/api/credentials', credentialRoutes);
app.use('/api/scripts', scriptRoutes);
app.use('/api/system', systemRoutes);

app.use(express.static(path.join(ROOT_DIR, 'public'), {
  etag: true,
  maxAge: '1h',
}));

app.use('/api', (req, res) => {
  res.status(404).json({ error: 'API 接口不存在' });
});

app.use((req, res) => {
  res.sendFile(path.join(ROOT_DIR, 'public', 'index.html'));
});

app.use((err, req, res, next) => {
  console.error('Unhandled API error:', err);
  if (res.headersSent) return next(err);
  res.status(500).json({ error: '服务器内部错误' });
});

const server = http.createServer(app);
const liveWss = new WebSocketServer({ noServer: true, maxPayload: 256 * 1024 });
const sshWss = new WebSocketServer({ noServer: true, maxPayload: 1 * 1024 * 1024 });
const agentWss = new WebSocketServer({ noServer: true, maxPayload: 4 * 1024 * 1024 });

server.on('upgrade', (req, socket, head) => {
  let url;
  try {
    url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  } catch {
    socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
    socket.destroy();
    return;
  }

  // Machine-to-machine outbound Agent reverse tunnel (authenticated via Authorization Bearer header only)
  if (url.pathname === '/ws/agent') {
    const authHeader = req.headers.authorization || '';
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const gw = agentHub.authenticateToken(bearer);
    if (!gw) {
      socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
      socket.destroy();
      return;
    }
    agentWss.handleUpgrade(req, socket, head, (ws) => {
      agentWss.emit('connection', ws, req, gw);
    });
    return;
  }

  // Browser WebSockets: enforce same-origin & session cookie
  const origin = req.headers.origin;
  if (origin) {
    try {
      if (new URL(origin).host !== req.headers.host) {
        socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
        socket.destroy();
        return;
      }
    } catch {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      socket.destroy();
      return;
    }
  }

  const session = getSessionFromRequest(req);
  if (!session) {
    socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
    socket.destroy();
    return;
  }

  if (url.pathname === '/ws/live') {
    liveWss.handleUpgrade(req, socket, head, (ws) => {
      liveWss.emit('connection', ws, req, session);
    });
    return;
  }

  const sshMatch = url.pathname.match(/^\/ws\/ssh\/(\d+)$/);
  if (sshMatch) {
    const nodeId = Number(sshMatch[1]);
    const cols = Number(url.searchParams.get('cols')) || 100;
    const rows = Number(url.searchParams.get('rows')) || 30;
    sshWss.handleUpgrade(req, socket, head, (ws) => {
      sshWss.emit('connection', ws, req, session, nodeId, cols, rows);
    });
    return;
  }

  socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
  socket.destroy();
});

agentWss.on('connection', (ws, req, gw) => {
  const ip = getClientIp(req);
  console.log(`转发机 Agent 已上线: ${gw.name} (#${gw.id}) from ${ip}`);
  logAudit('gateway.online', { target: gw.name, ip, username: 'agent' });
  agentHub.handleConnection(ws, gw, ip);
});

async function buildLiveSnapshot() {
  const hostMetrics = getHostMetrics();
  const rules = getDb().prepare('SELECT * FROM rules ORDER BY id DESC').all();
  const nodeMap = ruleRoutes.getNodeMap();
  const gwMap = ruleRoutes.getGatewayMap();
  const gateways = await gatewayRoutes.listSerializedGateways({ localHostMetrics: hostMetrics });
  return {
    type: 'snapshot',
    time: Date.now(),
    host: hostMetrics,
    gateways,
    gatewaysSummary: {
      total: gateways.length,
      online: gateways.filter((g) => g.status === 'online').length,
      offline: gateways.filter((g) => g.status !== 'online').length,
    },
    forwardSummary: agentHub.getTotalStats(),
    exposedPorts: agentHub.getExposedPortsSummary(),
    rules: rules.map((r) => ruleRoutes.serializeRule(r, nodeMap, gwMap)),
  };
}

liveWss.on('connection', async (ws) => {
  try {
    const snap = await buildLiveSnapshot();
    if (ws.readyState === 1) ws.send(JSON.stringify(snap));
  } catch (_) {}
});

const broadcastTimer = setInterval(async () => {
  if (liveWss.clients.size === 0) return;
  let payload;
  try {
    payload = JSON.stringify(await buildLiveSnapshot());
  } catch (_) {
    return;
  }
  for (const ws of liveWss.clients) {
    if (ws.readyState === 1) {
      ws.send(payload);
    }
  }
}, 2000);
broadcastTimer.unref();

sshWss.on('connection', (ws, req, session, nodeId, cols, rows) => {
  const db = getDb();
  const node = db.prepare('SELECT * FROM nodes WHERE id = ?').get(nodeId);
  if (!node) {
    ws.send(JSON.stringify({ type: 'error', message: '节点不存在' }));
    ws.close(1008, 'Node not found');
    return;
  }
  const gw = db.prepare('SELECT * FROM gateways WHERE id = ?').get(Number(node.gateway_id || 1));

  logAudit('ssh.open', {
    target: `${node.name} (${node.username}@${node.host}:${node.ssh_port})`,
    detail: gw && !gw.is_local ? `经由转发机「${gw.name}」` : 'Master 本机直连',
    ip: getClientIp(req),
    username: session.username,
  });

  if (gw && !gw.is_local) {
    agentHub.openRemoteSSH(ws, gw.id, node, { cols, rows });
  } else {
    attachWebSSH(ws, node, { cols, rows });
  }
});

forwarder.startEngine();
agentHub.start();
monitor.restartScheduler();

server.listen(PORT, HOST, () => {
  console.log(`RelayGate 总控面板 (Master) 已启动: http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}`);
});

let shuttingDown = false;
async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`收到 ${signal}，正在保存流量统计并优雅关闭...`);
  clearInterval(broadcastTimer);
  for (const ws of liveWss.clients) {
    try { ws.close(); } catch (_) {}
  }
  for (const ws of sshWss.clients) {
    try { ws.close(); } catch (_) {}
  }
  monitor.stopScheduler();
  agentHub.stop();
  await forwarder.stopEngine();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref();
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
