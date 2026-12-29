'use strict';

const express = require('express');
const { getDb, logAudit } = require('../services/db');
const { getClientIp, requireAuth } = require('../services/auth');
const localForwarder = require('../services/forwarder');
const agentHub = require('../services/agentHub');
const { isBlockedMetadataHost } = require('../config');

const router = express.Router();
router.use(requireAuth);

function getNodeMap() {
  const rows = getDb().prepare('SELECT id, name, host, username, ssh_port, gateway_id FROM nodes').all();
  return new Map(rows.map((r) => [r.id, r]));
}

function getGatewayMap() {
  const rows = getDb().prepare('SELECT id, name, public_host, is_local, status FROM gateways').all();
  return new Map(rows.map((r) => [r.id, r]));
}

function isLocalGateway(gwId) {
  const gw = getDb().prepare('SELECT is_local FROM gateways WHERE id = ?').get(Number(gwId));
  return !gw || Boolean(gw.is_local);
}

const BYTES_PER_GB = 1024 * 1024 * 1024;

function formatBytesBrief(bytes) {
  const n = Number(bytes || 0);
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB', 'PB'];
  let v = n;
  let i = -1;
  do { v /= 1024; i += 1; } while (v >= 1024 && i < units.length - 1);
  return `${v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)} ${units[i]}`;
}

function parseTrafficLimitBytes(body) {
  if (body?.trafficLimitBytes !== undefined && body.trafficLimitBytes !== null && body.trafficLimitBytes !== '') {
    const val = Math.round(Number(body.trafficLimitBytes));
    if (!Number.isFinite(val) || val < 0) return { error: '流量配额必须为非负整数（字节）' };
    return { value: val };
  }
  if (body?.trafficLimitGb !== undefined && body.trafficLimitGb !== null && body.trafficLimitGb !== '') {
    const gb = Number(body.trafficLimitGb);
    if (!Number.isFinite(gb) || gb < 0) return { error: '流量配额必须为大于等于 0 的数字（0 表示不限）' };
    return { value: Math.round(gb * BYTES_PER_GB) };
  }
  return { value: undefined };
}

function serializeRule(row, nodeMap = new Map(), gwMap = new Map()) {
  const gwId = row.gateway_id ? Number(row.gateway_id) : 1;
  const gw = gwMap.get(gwId);
  const gwIsLocal = gw ? Boolean(gw.is_local) : null;
  const stats = agentHub.getRuleStats(row, gwIsLocal);
  const node = row.node_id ? nodeMap.get(row.node_id) : null;
  const bytesIn = Number(stats.bytes_in || 0);
  const bytesOut = Number(stats.bytes_out || 0);
  const trafficUsedBytes = bytesIn + bytesOut;
  const trafficLimitBytes = Number(row.traffic_limit_bytes || 0);
  const quotaExceeded = Boolean(row.quota_exceeded || stats.quota_exceeded);
  return {
    id: row.id,
    name: row.name,
    nodeId: row.node_id || null,
    nodeName: node ? node.name : null,
    nodeUsername: node ? node.username : null,
    gatewayId: gwId,
    gatewayName: gw ? gw.name : null,
    gatewayPublicHost: gw ? (gw.public_host || '') : '',
    gatewayIsLocal: gw ? Boolean(gw.is_local) : true,
    protocol: row.protocol,
    listenHost: row.listen_host,
    listenPort: row.listen_port,
    targetHost: row.target_host,
    targetPort: row.target_port,
    enabled: Boolean(row.enabled),
    notes: row.notes || '',
    status: quotaExceeded && !row.enabled ? 'quota_exceeded' : stats.status,
    activeConnections: stats.active_connections,
    bytesIn,
    bytesOut,
    trafficUsedBytes,
    trafficLimitBytes,
    quotaExceeded,
    speedIn: Number(stats.speed_in || 0),
    speedOut: Number(stats.speed_out || 0),
    totalConnections: stats.total_connections,
    lastError: quotaExceeded && !row.enabled ? '已达流量配额上限，已自动暂停' : stats.last_error,
    startedAt: stats.started_at,
    protocolsActive: stats.protocols_active,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function validateRuleInput(body) {
  const db = getDb();
  const nodeId = body?.nodeId ? Number(body.nodeId) : null;
  let node = null;
  if (nodeId) {
    node = db.prepare('SELECT id, name, host, ssh_port, gateway_id FROM nodes WHERE id = ?').get(nodeId);
    if (!node) return { error: '所选目标节点不存在' };
  }

  let gatewayId = body?.gatewayId ? Number(body.gatewayId) : (node?.gateway_id || localForwarder.getLocalGatewayId());
  if (!gatewayId) return { error: '请先在「转发机」页面添加至少一台转发机' };
  const gw = db.prepare('SELECT id FROM gateways WHERE id = ?').get(gatewayId);
  if (!gw) return { error: '所选转发机（网关）不存在' };

  const protocol = String(body?.protocol || 'tcp').toLowerCase();
  if (!['tcp', 'udp', 'both'].includes(protocol)) {
    return { error: '协议仅支持 tcp、udp 或 both' };
  }

  const listenHost = String(body?.listenHost || '0.0.0.0').trim() || '0.0.0.0';
  const listenPort = Number(body?.listenPort);
  const targetHost = String(body?.targetHost || (node ? node.host : '')).trim();
  const targetPort = Number(body?.targetPort);
  const name = String(body?.name || (node ? `${node.name}:${targetPort}` : `${targetHost}:${targetPort}`)).trim();
  const enabled = body?.enabled === undefined ? true : Boolean(body.enabled);
  const notes = String(body?.notes || '').trim();

  if (!Number.isInteger(listenPort) || listenPort < 1 || listenPort > 65535) {
    return { error: '公网监听端口必须是 1-65535 之间的整数' };
  }
  if (!targetHost || /[\s\/\\]/.test(targetHost)) {
    return { error: '请填写有效的目标 IP 或域名' };
  }
  if (isBlockedMetadataHost(targetHost)) {
    return { error: '禁止转发至云元数据地址' };
  }
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
    return { error: '目标端口必须是 1-65535 之间的整数' };
  }

  const limitParsed = parseTrafficLimitBytes(body);
  if (limitParsed.error) return { error: limitParsed.error };
  const trafficLimitBytes = limitParsed.value !== undefined ? limitParsed.value : 0;

  return {
    data: { name, nodeId, gatewayId, protocol, listenHost, listenPort, targetHost, targetPort, enabled, notes, trafficLimitBytes },
  };
}

function checkRuleConflict(gatewayId, protocol, listenPort, listenHost, excludeId = null) {
  const existing = getDb()
    .prepare('SELECT id, name, protocol, listen_host, listen_port FROM rules WHERE gateway_id = ? AND listen_port = ?')
    .all(Number(gatewayId), listenPort);
  for (const r of existing) {
    if (excludeId && r.id === excludeId) continue;
    const protoOverlap = protocol === 'both' || r.protocol === 'both' || protocol === r.protocol;
    const hostOverlap =
      listenHost === '0.0.0.0' ||
      r.listen_host === '0.0.0.0' ||
      listenHost === '::' ||
      r.listen_host === '::' ||
      listenHost === r.listen_host;
    if (protoOverlap && hostOverlap) {
      return `该转发机上监听端口 ${listenPort} (${protocol.toUpperCase()}) 与规则「${r.name}」冲突`;
    }
  }
  return null;
}

async function applyRuleChange(ruleRow, enabled) {
  if (isLocalGateway(ruleRow.gateway_id)) {
    if (enabled) return localForwarder.startRule(ruleRow);
    await localForwarder.stopRule(ruleRow.id);
    return { ok: true, error: '' };
  }
  const synced = agentHub.syncGatewayRules(ruleRow.gateway_id);
  if (enabled && !synced) {
    return { ok: true, error: '已保存，等待该转发机 Agent 上线后自动生效' };
  }
  return { ok: true, error: '' };
}

router.get('/suggest-port', (req, res) => {
  const base = req.query.base ? Number(req.query.base) : null;
  const gatewayId = req.query.gatewayId ? Number(req.query.gatewayId) : null;
  const port = localForwarder.suggestFreePort(base, gatewayId);
  res.json({ port });
});

router.get('/', (req, res) => {
  const rules = getDb().prepare('SELECT * FROM rules ORDER BY id DESC').all();
  const nodeMap = getNodeMap();
  const gwMap = getGatewayMap();
  res.json({
    rules: rules.map((r) => serializeRule(r, nodeMap, gwMap)),
    exposedPorts: agentHub.getExposedPortsSummary(),
  });
});

router.post('/quick-ssh', async (req, res) => {
  const nodeId = Number(req.body?.nodeId);
  const db = getDb();
  const node = db.prepare('SELECT * FROM nodes WHERE id = ?').get(nodeId);
  if (!node) return res.status(404).json({ error: '节点不存在' });

  const gwId = node.gateway_id || localForwarder.getLocalGatewayId();
  const existing = db
    .prepare(
      "SELECT * FROM rules WHERE (node_id = ? OR (gateway_id = ? AND target_host = ?)) AND target_port = ? AND (protocol = 'tcp' OR protocol = 'both') LIMIT 1"
    )
    .get(node.id, gwId, node.host, node.ssh_port || 22);
  if (existing) {
    return res.json({
      ok: true,
      alreadyExists: true,
      rule: serializeRule(existing, getNodeMap(), getGatewayMap()),
    });
  }

  const preferredBase = 10022 + Math.max(0, node.id - 1);
  let listenPort = req.body?.listenPort ? Number(req.body.listenPort) : localForwarder.suggestFreePort(preferredBase, gwId);
  if (!listenPort) listenPort = localForwarder.suggestFreePort(10000, gwId);
  if (!listenPort) return res.status(400).json({ error: '没有可用的空闲端口' });

  const conflict = checkRuleConflict(gwId, 'tcp', listenPort, '0.0.0.0');
  if (conflict) return res.status(409).json({ error: conflict });

  const now = Date.now();
  const name = `${node.name} SSH`;
  const result = db
    .prepare(
      `INSERT INTO rules (name, node_id, gateway_id, protocol, listen_host, listen_port, target_host, target_port, enabled, notes, created_at, updated_at)
       VALUES (?, ?, ?, 'tcp', '0.0.0.0', ?, ?, ?, 1, '一键创建的 SSH 转发规则', ?, ?)`
    )
    .run(name, node.id, gwId, listenPort, node.host, node.ssh_port || 22, now, now);

  const ruleRow = db.prepare('SELECT * FROM rules WHERE id = ?').get(result.lastInsertRowid);
  const startRes = await applyRuleChange(ruleRow, true);

  logAudit('rule.quick_ssh', {
    target: `${name} (${listenPort} -> ${node.host}:${node.ssh_port || 22})`,
    detail: startRes.ok ? (startRes.error || '已启动') : startRes.error,
    ip: getClientIp(req),
    username: req.user.username,
  });

  res.status(201).json({
    ok: startRes.ok,
    error: startRes.error || undefined,
    rule: serializeRule(ruleRow, getNodeMap(), getGatewayMap()),
  });
});

router.post('/quick-rdp', async (req, res) => {
  const nodeId = Number(req.body?.nodeId);
  const db = getDb();
  const node = db.prepare('SELECT * FROM nodes WHERE id = ?').get(nodeId);
  if (!node) return res.status(404).json({ error: '节点不存在' });

  const gwId = node.gateway_id || localForwarder.getLocalGatewayId();
  const targetPort = Number(node.ssh_port || 3389);
  const existing = db
    .prepare(
      'SELECT * FROM rules WHERE (node_id = ? OR (gateway_id = ? AND target_host = ?)) AND target_port = ? LIMIT 1'
    )
    .get(node.id, gwId, node.host, targetPort);
  if (existing) {
    return res.json({
      ok: true,
      alreadyExists: true,
      rule: serializeRule(existing, getNodeMap(), getGatewayMap()),
    });
  }

  const preferredBase = 13389 + Math.max(0, node.id - 1);
  let listenPort = req.body?.listenPort ? Number(req.body.listenPort) : localForwarder.suggestFreePort(preferredBase, gwId);
  if (!listenPort) listenPort = localForwarder.suggestFreePort(10000, gwId);
  if (!listenPort) return res.status(400).json({ error: '没有可用的空闲端口' });

  const conflict = checkRuleConflict(gwId, 'both', listenPort, '0.0.0.0');
  if (conflict) return res.status(409).json({ error: conflict });

  const now = Date.now();
  const name = `${node.name} RDP`;
  const result = db
    .prepare(
      `INSERT INTO rules (name, node_id, gateway_id, protocol, listen_host, listen_port, target_host, target_port, enabled, notes, created_at, updated_at)
       VALUES (?, ?, ?, 'both', '0.0.0.0', ?, ?, ?, 1, '一键创建的远程桌面转发规则', ?, ?)`
    )
    .run(name, node.id, gwId, listenPort, node.host, targetPort, now, now);

  const ruleRow = db.prepare('SELECT * FROM rules WHERE id = ?').get(result.lastInsertRowid);
  const startRes = await applyRuleChange(ruleRow, true);

  logAudit('rule.quick_rdp', {
    target: `${name} (${listenPort} -> ${node.host}:${targetPort})`,
    detail: startRes.ok ? (startRes.error || '已启动') : startRes.error,
    ip: getClientIp(req),
    username: req.user.username,
  });

  res.status(201).json({
    ok: startRes.ok,
    error: startRes.error || undefined,
    rule: serializeRule(ruleRow, getNodeMap(), getGatewayMap()),
  });
});

router.post('/', async (req, res) => {
  const parsed = validateRuleInput(req.body);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const d = parsed.data;

  const conflict = checkRuleConflict(d.gatewayId, d.protocol, d.listenPort, d.listenHost);
  if (conflict) return res.status(409).json({ error: conflict });

  const now = Date.now();
  const db = getDb();
  const result = db
    .prepare(
      `INSERT INTO rules (name, node_id, gateway_id, protocol, listen_host, listen_port, target_host, target_port, enabled, traffic_limit_bytes, quota_exceeded, notes, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`
    )
    .run(
      d.name,
      d.nodeId,
      d.gatewayId,
      d.protocol,
      d.listenHost,
      d.listenPort,
      d.targetHost,
      d.targetPort,
      d.enabled ? 1 : 0,
      d.trafficLimitBytes,
      d.notes,
      now,
      now
    );

  const ruleRow = db.prepare('SELECT * FROM rules WHERE id = ?').get(result.lastInsertRowid);
  const startRes = await applyRuleChange(ruleRow, d.enabled);

  logAudit('rule.create', {
    target: `${d.name} (${d.protocol.toUpperCase()} :${d.listenPort} -> ${d.targetHost}:${d.targetPort})`,
    detail: d.enabled ? (startRes.error || '已启动') : '已创建(停用)',
    ip: getClientIp(req),
    username: req.user.username,
  });

  res.status(201).json({
    ok: startRes.ok,
    warning: startRes.error || undefined,
    rule: serializeRule(ruleRow, getNodeMap(), getGatewayMap()),
  });
});

router.put('/:id', async (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const existing = db.prepare('SELECT * FROM rules WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '规则不存在' });

  const parsed = validateRuleInput({
    name: existing.name,
    nodeId: existing.node_id,
    gatewayId: existing.gateway_id,
    protocol: existing.protocol,
    listenHost: existing.listen_host,
    listenPort: existing.listen_port,
    targetHost: existing.target_host,
    targetPort: existing.target_port,
    notes: existing.notes,
    enabled: Boolean(existing.enabled),
    trafficLimitBytes: existing.traffic_limit_bytes || 0,
    ...req.body,
  });
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const d = parsed.data;

  // Guard: cannot keep/enable a rule whose traffic already reached the new limit
  const liveStats = agentHub.getRuleStats(existing);
  const usedBytes = Number(liveStats.bytes_in || 0) + Number(liveStats.bytes_out || 0);
  const stillOverQuota = d.trafficLimitBytes > 0 && usedBytes >= d.trafficLimitBytes;
  if (d.enabled && stillOverQuota && !existing.enabled) {
    return res.status(400).json({
      error: `当前已用流量 ${formatBytesBrief(usedBytes)} 已达到上限 ${formatBytesBrief(d.trafficLimitBytes)}，请先增加配额或重置流量后再启用`,
    });
  }
  const nextEnabled = stillOverQuota ? 0 : (d.enabled ? 1 : 0);
  const nextQuotaExceeded = stillOverQuota ? 1 : 0;

  const conflict = checkRuleConflict(d.gatewayId, d.protocol, d.listenPort, d.listenHost, id);
  if (conflict) return res.status(409).json({ error: conflict });

  const oldGwId = Number(existing.gateway_id);
  const onlyLimitChanged =
    oldGwId === d.gatewayId &&
    existing.protocol === d.protocol &&
    existing.listen_host === d.listenHost &&
    Number(existing.listen_port) === Number(d.listenPort) &&
    existing.target_host === d.targetHost &&
    Number(existing.target_port) === Number(d.targetPort) &&
    Boolean(existing.enabled) === Boolean(nextEnabled);

  db.prepare(
    `UPDATE rules SET name=?, node_id=?, gateway_id=?, protocol=?, listen_host=?, listen_port=?, target_host=?, target_port=?, enabled=?, traffic_limit_bytes=?, quota_exceeded=?, notes=?, updated_at=? WHERE id=?`
  ).run(
    d.name,
    d.nodeId,
    d.gatewayId,
    d.protocol,
    d.listenHost,
    d.listenPort,
    d.targetHost,
    d.targetPort,
    nextEnabled,
    d.trafficLimitBytes,
    nextQuotaExceeded,
    d.notes,
    Date.now(),
    id
  );

  // If moved across gateways, stop/sync old gateway too
  if (oldGwId !== d.gatewayId) {
    if (isLocalGateway(oldGwId)) await localForwarder.stopRule(id);
    else agentHub.syncGatewayRules(oldGwId);
  }

  const updated = db.prepare('SELECT * FROM rules WHERE id = ?').get(id);
  let startRes = { ok: true, error: '' };
  if (onlyLimitChanged && isLocalGateway(updated.gateway_id)) {
    localForwarder.updateRuleLimit(id, d.trafficLimitBytes);
  } else {
    startRes = await applyRuleChange(updated, Boolean(nextEnabled));
  }

  logAudit('rule.update', {
    target: `${d.name} (${d.protocol.toUpperCase()} :${d.listenPort} -> ${d.targetHost}:${d.targetPort})`,
    detail: stillOverQuota
      ? `已达流量上限 (${formatBytesBrief(usedBytes)} / ${formatBytesBrief(d.trafficLimitBytes)})，保持暂停`
      : (nextEnabled ? (startRes.error || '已更新并运行') : '已更新(停用)'),
    ip: getClientIp(req),
    username: req.user.username,
  });

  res.json({
    ok: startRes.ok,
    warning: stillOverQuota
      ? `新配额仍低于当前已用流量 (${formatBytesBrief(usedBytes)})，规则已自动暂停`
      : (startRes.error || undefined),
    rule: serializeRule(updated, getNodeMap(), getGatewayMap()),
  });
});

router.post('/:id/toggle', async (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const existing = db.prepare('SELECT * FROM rules WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '规则不存在' });

  const nextEnabled = req.body?.enabled !== undefined ? Boolean(req.body.enabled) : !existing.enabled;
  if (nextEnabled) {
    const liveStats = agentHub.getRuleStats(existing);
    const usedBytes = Number(liveStats.bytes_in || 0) + Number(liveStats.bytes_out || 0);
    const limitBytes = Number(existing.traffic_limit_bytes || 0);
    if (limitBytes > 0 && usedBytes >= limitBytes) {
      return res.status(400).json({
        error: `该规则流量已达上限 (${formatBytesBrief(usedBytes)} / ${formatBytesBrief(limitBytes)})，请先增加配额或重置流量后再启用`,
      });
    }
  }
  db.prepare('UPDATE rules SET enabled = ?, quota_exceeded = CASE WHEN ? = 1 THEN 0 ELSE quota_exceeded END, updated_at = ? WHERE id = ?')
    .run(nextEnabled ? 1 : 0, nextEnabled ? 1 : 0, Date.now(), id);
  const updated = db.prepare('SELECT * FROM rules WHERE id = ?').get(id);
  const startRes = await applyRuleChange(updated, nextEnabled);

  logAudit(nextEnabled ? 'rule.start' : 'rule.stop', {
    target: `${updated.name} (:${updated.listen_port})`,
    detail: startRes.error || '',
    ip: getClientIp(req),
    username: req.user.username,
  });

  res.json({
    ok: startRes.ok,
    warning: startRes.error || undefined,
    rule: serializeRule(updated, getNodeMap(), getGatewayMap()),
  });
});

router.post('/:id/restart', async (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const existing = db.prepare('SELECT * FROM rules WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '规则不存在' });

  const liveStats = agentHub.getRuleStats(existing);
  const usedBytes = Number(liveStats.bytes_in || 0) + Number(liveStats.bytes_out || 0);
  const limitBytes = Number(existing.traffic_limit_bytes || 0);
  if (limitBytes > 0 && usedBytes >= limitBytes) {
    return res.status(400).json({
      error: `该规则流量已达上限 (${formatBytesBrief(usedBytes)} / ${formatBytesBrief(limitBytes)})，请先增加配额或重置流量后再启用`,
    });
  }

  db.prepare('UPDATE rules SET enabled = 1, quota_exceeded = 0, updated_at = ? WHERE id = ?').run(Date.now(), id);
  const updated = db.prepare('SELECT * FROM rules WHERE id = ?').get(id);
  const startRes = await applyRuleChange(updated, true);

  logAudit('rule.restart', {
    target: `${updated.name} (:${updated.listen_port})`,
    detail: startRes.error || '',
    ip: getClientIp(req),
    username: req.user.username,
  });

  res.json({
    ok: startRes.ok,
    warning: startRes.error || undefined,
    rule: serializeRule(updated, getNodeMap(), getGatewayMap()),
  });
});

router.post('/:id/add-quota', async (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const existing = db.prepare('SELECT * FROM rules WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '规则不存在' });

  const currentLimit = Number(existing.traffic_limit_bytes || 0);
  if (currentLimit <= 0) {
    return res.status(400).json({ error: '当前规则为不限流量模式，如需限制请先在编辑或配额弹窗中设置上限' });
  }

  let addBytes = 0;
  if (req.body?.addBytes !== undefined && req.body.addBytes !== null && req.body.addBytes !== '') {
    addBytes = Math.round(Number(req.body.addBytes));
  } else if (req.body?.addGb !== undefined && req.body.addGb !== null && req.body.addGb !== '') {
    addBytes = Math.round(Number(req.body.addGb) * BYTES_PER_GB);
  }
  if (!Number.isFinite(addBytes) || addBytes <= 0) {
    return res.status(400).json({ error: '增加的流量必须大于 0' });
  }

  const autoEnable = req.body?.autoEnable !== undefined ? Boolean(req.body.autoEnable) : true;
  const newLimit = currentLimit + addBytes;
  const liveStats = agentHub.getRuleStats(existing);
  const usedBytes = Number(liveStats.bytes_in || 0) + Number(liveStats.bytes_out || 0);
  const stillOverQuota = usedBytes >= newLimit;
  const shouldResume = autoEnable && !existing.enabled && Boolean(existing.quota_exceeded) && !stillOverQuota;
  const nextEnabled = shouldResume ? 1 : Number(existing.enabled);
  const nextQuotaExceeded = stillOverQuota ? 1 : 0;

  db.prepare(
    'UPDATE rules SET traffic_limit_bytes = ?, quota_exceeded = ?, enabled = ?, updated_at = ? WHERE id = ?'
  ).run(newLimit, nextQuotaExceeded, nextEnabled, Date.now(), id);

  const updated = db.prepare('SELECT * FROM rules WHERE id = ?').get(id);
  let startRes = { ok: true, error: '' };
  if (shouldResume) {
    startRes = await applyRuleChange(updated, true);
  } else if (isLocalGateway(updated.gateway_id)) {
    localForwarder.updateRuleLimit(id, newLimit);
  } else {
    agentHub.syncGatewayRules(updated.gateway_id);
  }

  logAudit('rule.add_quota', {
    target: `${updated.name} (:${updated.listen_port})`,
    detail: `+${formatBytesBrief(addBytes)}，新上限 ${formatBytesBrief(newLimit)}${shouldResume ? '，已自动恢复转发' : ''}`,
    ip: getClientIp(req),
    username: req.user.username,
  });

  res.json({
    ok: startRes.ok,
    resumed: shouldResume,
    warning: stillOverQuota
      ? `已增加配额至 ${formatBytesBrief(newLimit)}，但仍未超过当前已用流量 (${formatBytesBrief(usedBytes)})，规则保持暂停`
      : (startRes.error || undefined),
    rule: serializeRule(updated, getNodeMap(), getGatewayMap()),
  });
});

router.post('/:id/reset-traffic', async (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const existing = db.prepare('SELECT * FROM rules WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '规则不存在' });

  const autoEnable = req.body?.autoEnable !== undefined ? Boolean(req.body.autoEnable) : true;
  const shouldResume = autoEnable && !existing.enabled && Boolean(existing.quota_exceeded);

  if (isLocalGateway(existing.gateway_id)) {
    localForwarder.resetRuleTraffic(id);
  } else {
    agentHub.resetRemoteRuleTraffic(existing.gateway_id, id);
  }

  let startRes = { ok: true, error: '' };
  if (shouldResume) {
    db.prepare('UPDATE rules SET enabled = 1, quota_exceeded = 0, updated_at = ? WHERE id = ?').run(Date.now(), id);
    const resumedRow = db.prepare('SELECT * FROM rules WHERE id = ?').get(id);
    startRes = await applyRuleChange(resumedRow, true);
  }

  const updated = db.prepare('SELECT * FROM rules WHERE id = ?').get(id);
  logAudit('rule.reset_traffic', {
    target: `${updated.name} (:${updated.listen_port})`,
    detail: shouldResume ? '已清零并自动恢复转发' : '已清零流量计数',
    ip: getClientIp(req),
    username: req.user.username,
  });
  res.json({
    ok: true,
    resumed: shouldResume,
    warning: startRes.error || undefined,
    rule: serializeRule(updated, getNodeMap(), getGatewayMap()),
  });
});

router.post('/:id/probe', async (req, res) => {
  const id = Number(req.params.id);
  const row = getDb().prepare('SELECT * FROM rules WHERE id = ?').get(id);
  if (!row) return res.status(404).json({ error: '规则不存在' });

  if (row.protocol === 'udp') {
    return res.json({ ok: true, note: 'UDP 为无连接协议，请通过实际客户端验证连通性' });
  }
  try {
    const result = isLocalGateway(row.gateway_id)
      ? await localForwarder.testTcpTarget(row.target_host, row.target_port)
      : await agentHub.sendRpc(row.gateway_id, 'rule.probe', { host: row.target_host, port: row.target_port }, 10000);
    res.json(result);
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message });
  }
});

router.post('/batch', async (req, res) => {
  const action = String(req.body?.action || '');
  const ids = Array.isArray(req.body?.ids) ? req.body.ids.map(Number).filter(Boolean) : [];
  const db = getDb();

  let targetRows = [];
  if (ids.length > 0) {
    const placeholders = ids.map(() => '?').join(',');
    targetRows = db.prepare(`SELECT * FROM rules WHERE id IN (${placeholders})`).all(...ids);
  } else {
    targetRows = db.prepare('SELECT * FROM rules').all();
  }

  if (action !== 'start' && action !== 'stop') {
    return res.status(400).json({ error: '不支持的批量操作' });
  }

  const nextEnabled = action === 'start' ? 1 : 0;
  const affectedRemoteGws = new Set();
  let skippedQuota = 0;
  for (const r of targetRows) {
    if (nextEnabled) {
      const liveStats = agentHub.getRuleStats(r);
      const usedBytes = Number(liveStats.bytes_in || 0) + Number(liveStats.bytes_out || 0);
      const limitBytes = Number(r.traffic_limit_bytes || 0);
      if (limitBytes > 0 && usedBytes >= limitBytes) {
        skippedQuota += 1;
        continue;
      }
    }
    db.prepare('UPDATE rules SET enabled = ?, quota_exceeded = CASE WHEN ? = 1 THEN 0 ELSE quota_exceeded END, updated_at = ? WHERE id = ?')
      .run(nextEnabled, nextEnabled, Date.now(), r.id);
    if (isLocalGateway(r.gateway_id)) {
      if (nextEnabled) await localForwarder.startRule({ ...r, enabled: 1, quota_exceeded: 0 });
      else await localForwarder.stopRule(r.id);
    } else {
      affectedRemoteGws.add(Number(r.gateway_id));
    }
  }
  for (const gwId of affectedRemoteGws) {
    agentHub.syncGatewayRules(gwId);
  }

  logAudit(`rule.batch_${action}`, {
    detail: `影响 ${targetRows.length - skippedQuota} 条规则${skippedQuota > 0 ? `（跳过 ${skippedQuota} 条超额规则）` : ''}`,
    ip: getClientIp(req),
    username: req.user.username,
  });

  const all = db.prepare('SELECT * FROM rules ORDER BY id DESC').all();
  res.json({ ok: true, skippedQuota, rules: all.map((r) => serializeRule(r, getNodeMap(), getGatewayMap())) });
});

router.delete('/:id', async (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const existing = db.prepare('SELECT * FROM rules WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '规则不存在' });

  db.prepare('DELETE FROM rules WHERE id = ?').run(id);
  if (isLocalGateway(existing.gateway_id)) {
    await localForwarder.stopRule(id);
  } else {
    agentHub.syncGatewayRules(existing.gateway_id);
  }

  logAudit('rule.delete', {
    target: `${existing.name} (${existing.protocol.toUpperCase()} :${existing.listen_port} -> ${existing.target_host}:${existing.target_port})`,
    ip: getClientIp(req),
    username: req.user.username,
  });
  res.json({ ok: true });
});

module.exports = router;
module.exports.serializeRule = serializeRule;
module.exports.getNodeMap = getNodeMap;
module.exports.getGatewayMap = getGatewayMap;
