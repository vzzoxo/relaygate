'use strict';

const express = require('express');
const { getDb, logAudit } = require('../services/db');
const { generateToken, hashToken } = require('../services/crypto');
const { getClientIp, requireAuth } = require('../services/auth');
const { getHostMetrics, detectPublicIp } = require('../services/hostInfo');
const agentHub = require('../services/agentHub');
const { PUBLIC_URL, AGENT_VERSION, TRUST_PROXY } = require('../config');

const router = express.Router();
router.use(requireAuth);

function shellQuote(val) {
  return `'${String(val).replace(/'/g, `'\\''`)}'`;
}

function resolveMasterUrl(req) {
  if (PUBLIC_URL) return PUBLIC_URL;
  const proto = (req.socket?.encrypted || (TRUST_PROXY && req.headers['x-forwarded-proto'] === 'https')) ? 'https' : 'http';
  const rawHost = String(req.headers.host || '127.0.0.1:8899').trim();
  const host = /^[a-zA-Z0-9._:\[\]-]+$/.test(rawHost) ? rawHost : '127.0.0.1:8899';
  return `${proto}://${host}`;
}

function buildInstallCommand(masterUrl, rawToken) {
  return `curl -fsSL ${shellQuote(`${masterUrl}/agent-install.sh`)} | sudo env MASTER_URL=${shellQuote(masterUrl)} AGENT_TOKEN=${shellQuote(rawToken)} bash`;
}

function serializeGateway(row, statsMap = new Map(), nodeCountMap = new Map(), portsMap = new Map(), localHostMetrics = null, localPublicIp = '') {
  const online = agentHub.isGatewayOnline(row);
  const metrics = row.is_local ? localHostMetrics : agentHub.getGatewayLiveMetrics(row);
  const st = statsMap.get(row.id) || { activeRules: 0, totalRules: 0, errorRules: 0, activeConnections: 0, bytesIn: 0, bytesOut: 0, speedIn: 0, speedOut: 0 };
  const ports = portsMap.get(row.id) || { tcp: [], udp: [] };
  return {
    id: row.id,
    name: row.name,
    region: row.region || '',
    publicHost: row.public_host || (row.is_local ? localPublicIp : ''),
    localIp: row.local_ip || metrics?.localIps?.[0]?.address || '',
    isLocal: Boolean(row.is_local),
    status: row.is_local ? 'online' : (online ? 'online' : 'offline'),
    agentVersion: row.is_local ? AGENT_VERSION : (row.agent_version || ''),
    lastSeenAt: row.is_local ? Date.now() : (row.last_seen_at || 0),
    metrics,
    nodeCount: nodeCountMap.get(row.id) || 0,
    ruleCount: st.totalRules,
    activeRuleCount: st.activeRules,
    errorRuleCount: st.errorRules,
    activeConnections: st.activeConnections,
    bytesIn: st.bytesIn,
    bytesOut: st.bytesOut,
    speedIn: st.speedIn || 0,
    speedOut: st.speedOut || 0,
    exposedPorts: ports,
    notes: row.notes || '',
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

async function listSerializedGateways({ localHostMetrics = null } = {}) {
  const db = getDb();
  const rows = db.prepare('SELECT * FROM gateways ORDER BY is_local ASC, id ASC').all();
  const gwLocalMap = new Map(rows.map((g) => [Number(g.id), Boolean(g.is_local)]));
  const hasLocal = rows.some((g) => Boolean(g.is_local));
  const nodeCounts = db.prepare('SELECT gateway_id, COUNT(*) AS cnt FROM nodes WHERE gateway_id IS NOT NULL GROUP BY gateway_id').all();
  const nodeCountMap = new Map(nodeCounts.map((r) => [Number(r.gateway_id), Number(r.cnt)]));

  const rules = db.prepare('SELECT id, gateway_id, protocol, listen_port, enabled, bytes_in, bytes_out, quota_exceeded, total_connections FROM rules').all();
  const statsMap = new Map();
  const portsMap = new Map();

  for (const r of rules) {
    const gwId = Number(r.gateway_id || 1);
    if (!statsMap.has(gwId)) {
      statsMap.set(gwId, { activeRules: 0, totalRules: 0, errorRules: 0, activeConnections: 0, bytesIn: 0, bytesOut: 0, speedIn: 0, speedOut: 0 });
    }
    if (!portsMap.has(gwId)) {
      portsMap.set(gwId, { tcp: new Set(), udp: new Set() });
    }
    const st = statsMap.get(gwId);
    const rs = agentHub.getRuleStats(r, gwLocalMap.has(gwId) ? gwLocalMap.get(gwId) : true);
    st.totalRules += 1;
    if (rs.status === 'running') st.activeRules += 1;
    if (rs.status === 'error' || rs.status === 'offline') st.errorRules += 1;
    st.activeConnections += rs.active_connections;
    st.bytesIn += rs.bytes_in;
    st.bytesOut += rs.bytes_out;
    st.speedIn += Number(rs.speed_in || 0);
    st.speedOut += Number(rs.speed_out || 0);

    if (r.enabled) {
      const p = String(r.protocol || 'tcp').toLowerCase();
      if (p === 'tcp' || p === 'both') portsMap.get(gwId).tcp.add(Number(r.listen_port));
      if (p === 'udp' || p === 'both') portsMap.get(gwId).udp.add(Number(r.listen_port));
    }
  }

  const finalPortsMap = new Map();
  for (const [k, v] of portsMap.entries()) {
    finalPortsMap.set(k, {
      tcp: Array.from(v.tcp).sort((a, b) => a - b),
      udp: Array.from(v.udp).sort((a, b) => a - b),
    });
  }

  const hostMetrics = hasLocal ? (localHostMetrics || getHostMetrics()) : null;
  const localPublicIp = hasLocal ? await detectPublicIp(false).catch(() => '') : '';

  return rows.map((row) => serializeGateway(row, statsMap, nodeCountMap, finalPortsMap, hostMetrics, localPublicIp));
}

router.get('/', async (req, res) => {
  const gateways = await listSerializedGateways();
  res.json({ gateways, masterUrl: resolveMasterUrl(req) });
});

router.post('/', (req, res) => {
  const name = String(req.body?.name || '').trim();
  const region = String(req.body?.region || '').trim();
  const publicHost = String(req.body?.publicHost || '').trim();
  const notes = String(req.body?.notes || '').trim();
  if (!name) return res.status(400).json({ error: '请填写转发机名称（如：relay-tokyo-01）' });
  if (publicHost && /[\s\/\\]/.test(publicHost)) {
    return res.status(400).json({ error: '公网地址格式不正确' });
  }

  const rawToken = generateToken(24);
  const tokenHash = hashToken(rawToken);
  const now = Date.now();
  const db = getDb();

  const result = db
    .prepare(
      `INSERT INTO gateways (name, region, public_host, is_local, token_hash, status, notes, created_at, updated_at)
       VALUES (?, ?, ?, 0, ?, 'offline', ?, ?, ?)`
    )
    .run(name, region, publicHost, tokenHash, notes, now, now);

  const created = db.prepare('SELECT * FROM gateways WHERE id = ?').get(result.lastInsertRowid);
  const masterUrl = resolveMasterUrl(req);
  const installCommand = buildInstallCommand(masterUrl, rawToken);

  logAudit('gateway.create', {
    target: `${name}${region ? ` [${region}]` : ''}`,
    ip: getClientIp(req),
    username: req.user.username,
  });

  res.status(201).json({
    gateway: serializeGateway(created),
    agentToken: rawToken,
    masterUrl,
    installCommand,
  });
});

router.put('/:id', (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const existing = db.prepare('SELECT * FROM gateways WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '转发机不存在' });

  const name = String(req.body?.name ?? existing.name).trim();
  const region = String(req.body?.region ?? existing.region).trim();
  const publicHost = String(req.body?.publicHost ?? existing.public_host).trim();
  const notes = String(req.body?.notes ?? existing.notes).trim();
  if (!name) return res.status(400).json({ error: '转发机名称不能为空' });
  if (publicHost && /[\s\/\\]/.test(publicHost)) {
    return res.status(400).json({ error: '公网地址格式不正确' });
  }

  db.prepare('UPDATE gateways SET name=?, region=?, public_host=?, notes=?, updated_at=? WHERE id=?')
    .run(name, region, publicHost, notes, Date.now(), id);

  logAudit('gateway.update', {
    target: name,
    ip: getClientIp(req),
    username: req.user.username,
  });

  const updated = db.prepare('SELECT * FROM gateways WHERE id = ?').get(id);
  res.json({ gateway: serializeGateway(updated) });
});

router.post('/:id/reset-token', (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const existing = db.prepare('SELECT * FROM gateways WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '转发机不存在' });
  if (existing.is_local) return res.status(400).json({ error: 'Master 本机网关无需配对 Token' });

  const rawToken = generateToken(24);
  const tokenHash = hashToken(rawToken);
  db.prepare('UPDATE gateways SET token_hash=?, status=?, updated_at=? WHERE id=?')
    .run(tokenHash, 'offline', Date.now(), id);

  agentHub.disconnectGateway(id, 'Token rotated', { flushStats: true });

  const masterUrl = resolveMasterUrl(req);
  const installCommand = buildInstallCommand(masterUrl, rawToken);

  logAudit('gateway.reset_token', {
    target: existing.name,
    ip: getClientIp(req),
    username: req.user.username,
  });

  res.json({
    ok: true,
    agentToken: rawToken,
    masterUrl,
    installCommand,
  });
});

router.delete('/:id', (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const existing = db.prepare('SELECT * FROM gateways WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '转发机不存在' });

  agentHub.disconnectGateway(id, 'Gateway deleted', { flushStats: false });
  db.prepare('DELETE FROM rules WHERE gateway_id = ?').run(id);
  db.prepare('DELETE FROM nodes WHERE gateway_id = ?').run(id);
  db.prepare('DELETE FROM gateways WHERE id = ?').run(id);

  logAudit('gateway.delete', {
    target: existing.name,
    ip: getClientIp(req),
    username: req.user.username,
  });
  res.json({ ok: true });
});

module.exports = router;
module.exports.listSerializedGateways = listSerializedGateways;
module.exports.resolveMasterUrl = resolveMasterUrl;
