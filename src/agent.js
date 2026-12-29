'use strict';

const fs = require('node:fs');
const path = require('node:path');
const WebSocket = require('ws');
const ForwardCore = require('./services/forwardCore');
const { getHostMetrics, detectPublicIp } = require('./services/hostInfo');
const { fetchNodeMetrics, scanNodePorts, attachWebSSH } = require('./services/ssh');

const AGENT_VERSION = '2.2.0';
const MASTER_URL = (process.env.MASTER_URL || '').trim().replace(/\/+$/, '');
const AGENT_TOKEN = (process.env.AGENT_TOKEN || '').trim();
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, '..', 'data'));
const RULES_CACHE_PATH = path.join(DATA_DIR, 'rules-cache.json');
const UDP_TIMEOUT_MS = Number(process.env.UDP_TIMEOUT_SEC || 120) * 1000;

if (!MASTER_URL || !AGENT_TOKEN) {
  console.error('缺少环境变量 MASTER_URL 或 AGENT_TOKEN');
  process.exit(1);
}

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
}

function buildAgentWsUrl(masterUrl) {
  const u = new URL(masterUrl);
  u.protocol = u.protocol === 'https:' || u.protocol === 'wss:' ? 'wss:' : 'ws:';
  u.pathname = '/ws/agent';
  u.search = '';
  return u.toString();
}

const WS_URL = buildAgentWsUrl(MASTER_URL);
const core = new ForwardCore({
  udpSessionTimeoutMs: UDP_TIMEOUT_MS,
  onQuotaExceeded: (rt) => {
    console.warn(`规则 #${rt.id} 已达流量配额上限 (${rt.bytesIn + rt.bytesOut} / ${rt.trafficLimitBytes} bytes)，已自动暂停`);
    const target = cachedRules.find((r) => Number(r.id) === Number(rt.id));
    if (target) {
      target.enabled = 0;
      target.quota_exceeded = 1;
      target.bytes_in = rt.bytesIn;
      target.bytes_out = rt.bytesOut;
      target.total_connections = rt.totalConnections;
    }
    saveRulesCache(cachedRules);
    sendJson({
      type: 'rule.quota_exceeded',
      ruleId: rt.id,
      bytesIn: rt.bytesIn,
      bytesOut: rt.bytesOut,
      totalConnections: rt.totalConnections,
    });
  },
});
let cachedRules = [];
let activeWs = null;
let reconnectAttempt = 0;
let shuttingDown = false;
const sshSessions = new Map(); // sessionId -> virtualWs adapter

function loadRulesCache() {
  try {
    if (!fs.existsSync(RULES_CACHE_PATH)) return [];
    const data = JSON.parse(fs.readFileSync(RULES_CACHE_PATH, 'utf8'));
    return Array.isArray(data) ? data : [];
  } catch (err) {
    console.error('读取本地规则缓存失败:', err.message);
    return [];
  }
}

function saveRulesCache(rules) {
  try {
    const withStats = rules.map((r) => {
      const rt = core.getRuntime(r.id);
      return {
        ...r,
        bytes_in: rt ? rt.bytesIn : Number(r.bytes_in || 0),
        bytes_out: rt ? rt.bytesOut : Number(r.bytes_out || 0),
        total_connections: rt ? rt.totalConnections : Number(r.total_connections || 0),
      };
    });
    fs.writeFileSync(RULES_CACHE_PATH, JSON.stringify(withStats, null, 2), { mode: 0o600 });
  } catch (err) {
    console.error('保存本地规则缓存失败:', err.message);
  }
}

async function applyRules(nextRules) {
  const nextMap = new Map(nextRules.map((r) => [Number(r.id), r]));
  const prevMap = new Map(cachedRules.map((r) => [Number(r.id), r]));

  // Stop removed or disabled rules
  for (const prev of cachedRules) {
    const id = Number(prev.id);
    const next = nextMap.get(id);
    if (!next || !next.enabled) {
      await core.stopRule(id, true);
    }
  }

  // Start new or changed enabled rules
  for (const next of nextRules) {
    const id = Number(next.id);
    if (!next.enabled) continue;
    const prev = prevMap.get(id);
    const rt = core.getRuntime(id);
    if (prev && rt && rt.status !== 'error' && ForwardCore.ruleConfigEquals(prev, next)) {
      if (Number(prev.traffic_limit_bytes || 0) !== Number(next.traffic_limit_bytes || 0)) {
        core.updateRuleLimit(id, next.traffic_limit_bytes);
      }
      continue;
    }
    try {
      const res = await core.startRule(next);
      if (!res.ok) {
        console.warn(`规则 #${id} (${next.name}) 启动异常: ${res.error}`);
      } else {
        console.log(`规则 #${id} (${next.name}) 已运行: ${next.protocol.toUpperCase()} :${next.listen_port} -> ${next.target_host}:${next.target_port}`);
      }
    } catch (err) {
      console.error(`规则 #${id} 启动失败:`, err.message);
    }
  }

  cachedRules = nextRules;
  saveRulesCache(cachedRules);
}

function sendJson(obj) {
  if (activeWs && activeWs.readyState === 1) {
    activeWs.send(JSON.stringify(obj));
  }
}

function createVirtualWs(sessionId) {
  const handlers = { message: [], close: [], error: [] };
  const vws = {
    readyState: 1,
    on(event, fn) {
      if (handlers[event]) handlers[event].push(fn);
    },
    send(rawStr) {
      let msg;
      try { msg = JSON.parse(rawStr); } catch { return; }
      if (msg.type === 'ready') sendJson({ type: 'ssh.ready', sessionId });
      else if (msg.type === 'status') sendJson({ type: 'ssh.status', sessionId, message: msg.message });
      else if (msg.type === 'data') sendJson({ type: 'ssh.data', sessionId, data: msg.data });
      else if (msg.type === 'error') sendJson({ type: 'ssh.error', sessionId, message: msg.message });
      else if (msg.type === 'exit') sendJson({ type: 'ssh.exit', sessionId, message: msg.message });
    },
    close() {
      if (vws.readyState === 3) return;
      vws.readyState = 3;
      sshSessions.delete(sessionId);
      for (const fn of handlers.close) fn();
    },
    _emitMessage(obj) {
      const str = JSON.stringify(obj);
      for (const fn of handlers.message) fn(Buffer.from(str, 'utf8'));
    },
  };
  return vws;
}

async function handleRpc(msg) {
  const { reqId, method, params } = msg;
  try {
    let data = null;
    if (method === 'node.check') {
      data = await fetchNodeMetrics(params.node);
    } else if (method === 'node.scan_ports') {
      data = { ports: await scanNodePorts(params.node) };
    } else if (method === 'rule.probe') {
      data = await ForwardCore.testTcpTarget(params.host, params.port);
    } else if (method === 'detect_public_ip') {
      data = { ip: await detectPublicIp(true) };
    } else {
      throw new Error(`未知 RPC 方法: ${method}`);
    }
    sendJson({ type: 'rpc.res', reqId, ok: true, data });
  } catch (err) {
    sendJson({ type: 'rpc.res', reqId, ok: false, error: err.message });
  }
}

async function connect() {
  if (shuttingDown) return;
  console.log(`正在连接总控 Master: ${WS_URL}`);
  const ws = new WebSocket(WS_URL, {
    headers: { Authorization: `Bearer ${AGENT_TOKEN}` },
    handshakeTimeout: 10000,
    maxPayload: 2 * 1024 * 1024,
  });
  activeWs = ws;

  let statsTimer = null;

  ws.on('open', async () => {
    reconnectAttempt = 0;
    console.log('✓ 已成功连接至总控 Master');
    const publicIp = await detectPublicIp(false).catch(() => '');
    sendJson({
      type: 'hello',
      version: AGENT_VERSION,
      publicIp,
      host: getHostMetrics(),
      rules: core.getAllStatsArray(),
    });
    statsTimer = setInterval(() => {
      sendJson({
        type: 'stats',
        host: getHostMetrics(),
        rules: core.getAllStatsArray(),
      });
    }, 2000);
    statsTimer.unref();
  });

  ws.on('message', async (raw) => {
    let msg;
    try { msg = JSON.parse(raw.toString('utf8')); } catch { return; }
    if (msg.type === 'rules.sync' && Array.isArray(msg.rules)) {
      await applyRules(msg.rules);
      sendJson({ type: 'stats', host: getHostMetrics(), rules: core.getAllStatsArray() });
    } else if (msg.type === 'rules.reset_traffic') {
      core.resetRuleTraffic(msg.ruleId);
      saveRulesCache(cachedRules);
      sendJson({ type: 'stats', host: getHostMetrics(), rules: core.getAllStatsArray() });
    } else if (msg.type === 'rpc.req') {
      handleRpc(msg);
    } else if (msg.type === 'ssh.open' && msg.sessionId) {
      const vws = createVirtualWs(msg.sessionId);
      sshSessions.set(msg.sessionId, vws);
      attachWebSSH(vws, msg.node, { cols: msg.cols, rows: msg.rows });
    } else if (msg.type === 'ssh.data' && msg.sessionId) {
      const vws = sshSessions.get(msg.sessionId);
      if (vws) vws._emitMessage({ type: 'data', data: msg.data });
    } else if (msg.type === 'ssh.resize' && msg.sessionId) {
      const vws = sshSessions.get(msg.sessionId);
      if (vws) vws._emitMessage({ type: 'resize', cols: msg.cols, rows: msg.rows });
    } else if (msg.type === 'ssh.close' && msg.sessionId) {
      const vws = sshSessions.get(msg.sessionId);
      if (vws) vws.close();
    }
  });

  const cleanup = () => {
    if (statsTimer) {
      clearInterval(statsTimer);
      statsTimer = null;
    }
    if (activeWs === ws) activeWs = null;
    for (const vws of Array.from(sshSessions.values())) {
      vws.close();
    }
    sshSessions.clear();
  };

  ws.on('close', (code, reason) => {
    cleanup();
    if (shuttingDown) return;
    reconnectAttempt += 1;
    const delay = Math.min(15000, 1000 * Math.pow(1.6, reconnectAttempt - 1));
    console.warn(`与总控断开 (code=${code} ${reason || ''})，${Math.round(delay / 1000)}s 后重连...`);
    setTimeout(connect, delay).unref();
  });

  ws.on('error', (err) => {
    console.error('WebSocket 连接错误:', err.message);
  });
}

// Start locally cached forwarding rules immediately even before connecting to Master!
(async () => {
  const initial = loadRulesCache();
  if (initial.length > 0) {
    console.log(`正在从本地缓存恢复 ${initial.length} 条转发规则...`);
    await applyRules(initial);
  }
  const cacheTimer = setInterval(() => saveRulesCache(cachedRules), 15000);
  cacheTimer.unref();

  connect();
})();

async function shutdown(sig) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`收到 ${sig}，正在保存规则缓存并关闭...`);
  saveRulesCache(cachedRules);
  if (activeWs) try { activeWs.close(); } catch (_) {}
  await core.stopAll();
  process.exit(0);
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
