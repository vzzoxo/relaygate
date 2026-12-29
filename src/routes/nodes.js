'use strict';

const express = require('express');
const { getDb, logAudit } = require('../services/db');
const { encryptSecret } = require('../services/crypto');
const { getClientIp, requireAuth } = require('../services/auth');
const { fetchNodeMetrics, scanNodePorts } = require('../services/ssh');
const agentHub = require('../services/agentHub');
const { isBlockedMetadataHost } = require('../config');

const router = express.Router();
router.use(requireAuth);

function getCredentialMap() {
  const rows = getDb().prepare('SELECT id, name FROM credentials').all();
  return new Map(rows.map((r) => [r.id, r.name]));
}

function getGatewayMap() {
  const rows = getDb().prepare('SELECT id, name, public_host, is_local, status FROM gateways').all();
  return new Map(rows.map((r) => [r.id, r]));
}

function getDefaultGatewayId() {
  const db = getDb();
  const remote = db.prepare('SELECT id FROM gateways WHERE is_local = 0 ORDER BY id ASC LIMIT 1').get();
  if (remote) return remote.id;
  const any = db.prepare('SELECT id FROM gateways ORDER BY id ASC LIMIT 1').get();
  return any ? any.id : null;
}

function serializeNode(row, ruleCountMap = new Map(), credMap = new Map(), gwMap = new Map()) {
  let metrics = null;
  if (row.last_metrics_json) {
    try { metrics = JSON.parse(row.last_metrics_json); } catch (_) {}
  }
  const credId = row.credential_id ? Number(row.credential_id) : null;
  const gwId = row.gateway_id ? Number(row.gateway_id) : null;
  const gw = gwId ? gwMap.get(gwId) : null;
  const nodeType = row.node_type === 'windows' || Number(row.ssh_port) === 3389 ? 'windows' : 'linux';
  return {
    id: row.id,
    name: row.name,
    host: row.host,
    nodeType,
    sshPort: row.ssh_port,
    username: row.username,
    authType: row.auth_type,
    credentialId: credId,
    credentialName: credId ? (credMap.get(credId) || null) : null,
    gatewayId: gwId,
    gatewayName: gw ? gw.name : null,
    gatewayPublicHost: gw ? (gw.public_host || '') : '',
    gatewayIsLocal: gw ? Boolean(gw.is_local) : true,
    hasPassword: Boolean(row.password_enc),
    hasPrivateKey: Boolean(row.private_key_enc),
    hasPassphrase: Boolean(row.passphrase_enc),
    tags: row.tags || '',
    notes: row.notes || '',
    status: row.status || 'unknown',
    lastError: row.last_error || '',
    lastCheckedAt: row.last_checked_at || 0,
    metrics,
    ruleCount: ruleCountMap.get(row.id) || 0,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function resolveCredentialRow(credentialId) {
  if (!credentialId) return null;
  return getDb().prepare('SELECT * FROM credentials WHERE id = ?').get(Number(credentialId)) || null;
}

function validateNodeInput(body, isUpdate = false) {
  const name = String(body?.name || '').trim();
  const host = String(body?.host || '').trim();
  const rawType = String(body?.nodeType ?? body?.node_type ?? '').toLowerCase();
  const rawPort = body?.sshPort ?? body?.ssh_port;
  const nodeType = rawType === 'windows' ? 'windows' : (rawType === 'linux' ? 'linux' : (Number(rawPort) === 3389 ? 'windows' : 'linux'));
  const sshPort = Number(rawPort ?? (nodeType === 'windows' ? 3389 : 22));
  const credentialId = body?.credentialId ? Number(body.credentialId) : null;
  const gatewayId = body?.gatewayId ? Number(body.gatewayId) : getDefaultGatewayId();
  let cred = null;

  if (!gatewayId) return { error: '请先在「转发机」页面添加至少一台转发机' };
  const gw = getDb().prepare('SELECT id FROM gateways WHERE id = ?').get(gatewayId);
  if (!gw) return { error: '所选转发机（网关）不存在' };

  if (credentialId && nodeType !== 'windows') {
    cred = resolveCredentialRow(credentialId);
    if (!cred) return { error: '所选凭据模板不存在' };
  }

  const defaultUser = nodeType === 'windows' ? 'Administrator' : (cred ? cred.username : 'ubuntu');
  const username = String(body?.username || defaultUser).trim();
  const authType = String(body?.authType ?? body?.auth_type ?? (cred ? cred.auth_type : 'password')).toLowerCase();

  if (!name) return { error: '请填写节点名称（如：Web-节点-1）' };
  if (!host) return { error: '请填写目标 IP 或域名' };
  if (/[\s\/\\]/.test(host)) return { error: 'IP 或主机名格式不正确' };
  if (isBlockedMetadataHost(host)) return { error: '禁止指向云元数据地址' };
  if (!Number.isInteger(sshPort) || sshPort < 1 || sshPort > 65535) {
    return { error: '端口必须是 1-65535 之间的整数' };
  }
  if (nodeType === 'linux') {
    if (!username) return { error: '请填写 SSH 用户名' };
    if (authType !== 'password' && authType !== 'key') {
      return { error: '认证方式仅支持 password 或 key' };
    }
    if (!isUpdate && !cred) {
      if (authType === 'password' && !body?.password) {
        return { error: '使用密码认证时请填写 SSH 密码，或选择已保存的凭据模板' };
      }
      if (authType === 'key' && !body?.privateKey) {
        return { error: '使用私钥认证时请粘贴或上传 SSH 私钥，或选择已保存的凭据模板' };
      }
    }
  }
  return {
    data: {
      name,
      host,
      nodeType,
      sshPort,
      username,
      authType: nodeType === 'windows' ? 'password' : authType,
      credentialId: cred ? cred.id : null,
      gatewayId,
      credRow: cred,
      password: body?.password !== undefined ? String(body.password) : undefined,
      privateKey: body?.privateKey !== undefined ? String(body.privateKey) : undefined,
      passphrase: body?.passphrase !== undefined ? String(body.passphrase) : undefined,
      tags: String(body?.tags || '').trim(),
      notes: String(body?.notes || '').trim(),
      saveAsCredential: nodeType === 'linux' && Boolean(body?.saveAsCredential),
      credentialName: String(body?.credentialName || '').trim(),
      credentialIsDefault: Boolean(body?.credentialIsDefault),
    },
  };
}

async function execFetchMetrics(gatewayId, nodeObj) {
  const gw = getDb().prepare('SELECT * FROM gateways WHERE id = ?').get(Number(gatewayId));
  if (!gw || gw.is_local) {
    return fetchNodeMetrics(nodeObj);
  }
  const plainNode = nodeObj.password !== undefined || nodeObj.privateKey !== undefined
    ? {
        host: nodeObj.host,
        sshPort: Number(nodeObj.ssh_port ?? nodeObj.sshPort ?? 22),
        username: nodeObj.username || 'root',
        authType: nodeObj.auth_type ?? nodeObj.authType ?? 'password',
        password: nodeObj.password || '',
        privateKey: nodeObj.privateKey || '',
        passphrase: nodeObj.passphrase || '',
      }
    : agentHub.buildPlainNodeForAgent(nodeObj);
  return agentHub.sendRpc(gw.id, 'node.check', { node: plainNode }, 15000);
}

async function execScanPorts(gatewayId, nodeRow) {
  const gw = getDb().prepare('SELECT * FROM gateways WHERE id = ?').get(Number(gatewayId));
  if (!gw || gw.is_local) {
    return scanNodePorts(nodeRow);
  }
  const plainNode = agentHub.buildPlainNodeForAgent(nodeRow);
  const res = await agentHub.sendRpc(gw.id, 'node.scan_ports', { node: plainNode }, 15000);
  return res.ports || [];
}

async function refreshNodeStatus(nodeRow) {
  if (nodeRow.node_type === 'windows') {
    return { ok: true, skipped: true, status: 'rdp' };
  }
  const db = getDb();
  const now = Date.now();
  try {
    const metrics = await execFetchMetrics(nodeRow.gateway_id, nodeRow);
    db.prepare(
      'UPDATE nodes SET status = ?, last_error = ?, last_checked_at = ?, last_metrics_json = ?, updated_at = ? WHERE id = ?'
    ).run('online', '', now, JSON.stringify(metrics), now, nodeRow.id);
    return { ok: true, status: 'online', metrics };
  } catch (err) {
    db.prepare(
      'UPDATE nodes SET status = ?, last_error = ?, last_checked_at = ?, updated_at = ? WHERE id = ?'
    ).run('offline', err.message, now, now, nodeRow.id);
    return { ok: false, status: 'offline', error: err.message };
  }
}

router.get('/', (req, res) => {
  const db = getDb();
  const nodes = db.prepare('SELECT * FROM nodes ORDER BY gateway_id ASC, id ASC').all();
  const counts = db.prepare('SELECT node_id, COUNT(*) AS cnt FROM rules WHERE node_id IS NOT NULL GROUP BY node_id').all();
  const map = new Map(counts.map((c) => [c.node_id, c.cnt]));
  const credMap = getCredentialMap();
  const gwMap = getGatewayMap();
  res.json({ nodes: nodes.map((n) => serializeNode(n, map, credMap, gwMap)) });
});

router.get('/:id', (req, res) => {
  const id = Number(req.params.id);
  const row = getDb().prepare('SELECT * FROM nodes WHERE id = ?').get(id);
  if (!row) return res.status(404).json({ error: '节点不存在' });
  const cnt = getDb().prepare('SELECT COUNT(*) AS cnt FROM rules WHERE node_id = ?').get(id)?.cnt || 0;
  res.json({ node: serializeNode(row, new Map([[id, cnt]]), getCredentialMap(), getGatewayMap()) });
});

router.post('/test-draft', async (req, res) => {
  const parsed = validateNodeInput({ ...req.body, name: req.body?.name || 'temp' }, false);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const d = parsed.data;
  const mockNode = {
    host: d.host,
    ssh_port: d.sshPort,
    username: d.username,
    auth_type: d.authType,
  };
  if (d.authType === 'password') {
    if (d.password) mockNode.password = d.password;
    else mockNode.password_enc = d.credRow?.password_enc || '';
  } else {
    if (d.privateKey) {
      mockNode.privateKey = d.privateKey;
      mockNode.passphrase = d.passphrase || '';
    } else {
      mockNode.private_key_enc = d.credRow?.private_key_enc || '';
      mockNode.passphrase_enc = d.passphrase ? '' : (d.credRow?.passphrase_enc || '');
      if (d.passphrase) mockNode.passphrase = d.passphrase;
    }
  }
  try {
    const metrics = await execFetchMetrics(d.gatewayId, mockNode);
    res.json({ ok: true, metrics });
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message });
  }
});

router.post('/batch', async (req, res) => {
  const db = getDb();
  const gatewayId = req.body?.gatewayId ? Number(req.body.gatewayId) : getDefaultGatewayId();
  if (!gatewayId) return res.status(400).json({ error: '请先在「中继节点」页面接入至少一台转发机' });
  const gw = db.prepare('SELECT id, name FROM gateways WHERE id = ?').get(gatewayId);
  if (!gw) return res.status(400).json({ error: '所选中继节点不存在' });

  const nodeType = req.body?.nodeType === 'windows' ? 'windows' : 'linux';
  const sshPort = Number(req.body?.sshPort ?? (nodeType === 'windows' ? 3389 : 22));
  if (!Number.isInteger(sshPort) || sshPort < 1 || sshPort > 65535) {
    return res.status(400).json({ error: '端口必须是 1-65535 之间的整数' });
  }
  const rawEntries = Array.isArray(req.body?.entries) ? req.body.entries : [];
  if (!rawEntries.length) return res.status(400).json({ error: '请至少填写一行主机信息' });
  if (rawEntries.length > 50) return res.status(400).json({ error: '单次最多批量添加 50 台主机' });

  const credentialId = nodeType === 'linux' && req.body?.credentialId ? Number(req.body.credentialId) : null;
  let cred = null;
  if (credentialId) {
    cred = resolveCredentialRow(credentialId);
    if (!cred) return res.status(400).json({ error: '所选凭据模板不存在' });
  }

  let username = String(req.body?.username || (nodeType === 'windows' ? 'Administrator' : (cred ? cred.username : 'root'))).trim();
  let authType = nodeType === 'windows' ? 'password' : String(req.body?.authType || (cred ? cred.auth_type : 'password')).toLowerCase();
  let passwordEnc = '';
  let privateKeyEnc = '';
  let passphraseEnc = '';

  if (nodeType === 'linux') {
    if (cred) {
      username = cred.username;
      authType = cred.auth_type;
      passwordEnc = cred.password_enc;
      privateKeyEnc = cred.private_key_enc;
      passphraseEnc = cred.passphrase_enc;
    } else if (authType === 'password') {
      if (!req.body?.password) return res.status(400).json({ error: '请选择默认凭据模板或填写 SSH 密码' });
      passwordEnc = encryptSecret(req.body.password);
    } else {
      if (!req.body?.privateKey) return res.status(400).json({ error: '请选择默认凭据模板或提供 SSH 私钥' });
      privateKeyEnc = encryptSecret(req.body.privateKey);
      passphraseEnc = req.body?.passphrase ? encryptSecret(req.body.passphrase) : '';
    }
  }

  const now = Date.now();
  const createdIds = [];
  const failed = [];
  const insertStmt = db.prepare(
    `INSERT INTO nodes (name, host, ssh_port, username, auth_type, password_enc, private_key_enc, passphrase_enc, credential_id, gateway_id, node_type, tags, notes, status, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', ?, ?, ?)`
  );

  for (let i = 0; i < rawEntries.length; i++) {
    const item = rawEntries[i] || {};
    const host = String(item.host || '').trim();
    const rawName = String(item.name || '').trim();
    const name = rawName || `${gw.name}-${i + 1}`;
    if (!host || /[\s\/\\]/.test(host) || isBlockedMetadataHost(host)) {
      failed.push({ line: i + 1, host, error: isBlockedMetadataHost(host) ? '禁止指向云元数据地址' : '地址格式无效' });
      continue;
    }
    const info = insertStmt.run(
      name, host, sshPort, username, authType,
      passwordEnc, privateKeyEnc, passphraseEnc,
      credentialId, gatewayId, nodeType,
      nodeType === 'windows' ? 'rdp' : 'unknown',
      now, now
    );
    createdIds.push(Number(info.lastInsertRowid));
  }

  if (nodeType === 'linux' && req.body?.autoCheck !== false && createdIds.length > 0) {
    const placeholders = createdIds.map(() => '?').join(',');
    const rows = db.prepare(`SELECT * FROM nodes WHERE id IN (${placeholders})`).all(...createdIds);
    await Promise.all(rows.map((r) => refreshNodeStatus(r)));
  }

  logAudit('node.batch_create', {
    target: `${gw.name}`,
    detail: `批量添加 ${createdIds.length} 台 (${nodeType === 'windows' ? 'RDP' : 'SSH'})${failed.length ? `，失败 ${failed.length} 条` : ''}`,
    ip: getClientIp(req),
    username: req.user.username,
  });

  const credMap = getCredentialMap();
  const gwMap = getGatewayMap();
  const createdRows = createdIds.length
    ? db.prepare(`SELECT * FROM nodes WHERE id IN (${createdIds.map(() => '?').join(',')})`).all(...createdIds)
    : [];

  res.status(201).json({
    created: createdIds.length,
    failed,
    nodes: createdRows.map((n) => serializeNode(n, new Map(), credMap, gwMap)),
  });
});

router.post('/', async (req, res) => {
  const parsed = validateNodeInput(req.body, false);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const d = parsed.data;
  const now = Date.now();
  const db = getDb();

  let passwordEnc = '';
  let privateKeyEnc = '';
  let passphraseEnc = '';
  let credentialId = d.credentialId;

  if (d.nodeType === 'windows') {
    passwordEnc = d.password ? encryptSecret(d.password) : '';
  } else if (d.authType === 'password') {
    passwordEnc = d.password ? encryptSecret(d.password) : (d.credRow?.password_enc || '');
    if (!passwordEnc) return res.status(400).json({ error: '所选凭据模板不含密码，请填写密码' });
  } else {
    privateKeyEnc = d.privateKey ? encryptSecret(d.privateKey) : (d.credRow?.private_key_enc || '');
    passphraseEnc = d.passphrase ? encryptSecret(d.passphrase) : (d.privateKey ? '' : (d.credRow?.passphrase_enc || ''));
    if (!privateKeyEnc) return res.status(400).json({ error: '所选凭据模板不含私钥，请提供私钥' });
  }

  if (!credentialId && d.saveAsCredential) {
    const credName = d.credentialName || `${d.username} (${d.authType === 'key' ? '私钥' : '密码'})`;
    let isDefault = d.credentialIsDefault;
    if (isDefault) {
      db.prepare('UPDATE credentials SET is_default = 0').run();
    } else {
      const cnt = db.prepare('SELECT COUNT(*) AS cnt FROM credentials').get()?.cnt || 0;
      if (cnt === 0) isDefault = true;
    }
    const credRes = db
      .prepare(
        `INSERT INTO credentials (name, username, auth_type, password_enc, private_key_enc, passphrase_enc, is_default, notes, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(credName, d.username, d.authType, passwordEnc, privateKeyEnc, passphraseEnc, isDefault ? 1 : 0, `创建节点「${d.name}」时保存`, now, now);
    credentialId = Number(credRes.lastInsertRowid);
    logAudit('credential.create', {
      target: `${credName} (${d.username})`,
      detail: '添加节点时同步保存',
      ip: getClientIp(req),
      username: req.user.username,
    });
  }

  const initialStatus = d.nodeType === 'windows' ? 'rdp' : 'unknown';
  const result = db
    .prepare(
      `INSERT INTO nodes (name, host, ssh_port, username, auth_type, password_enc, private_key_enc, passphrase_enc, credential_id, gateway_id, node_type, tags, notes, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      d.name,
      d.host,
      d.sshPort,
      d.username,
      d.authType,
      passwordEnc,
      privateKeyEnc,
      passphraseEnc,
      credentialId,
      d.gatewayId,
      d.nodeType,
      d.tags,
      d.notes,
      initialStatus,
      now,
      now
    );

  const nodeRow = db.prepare('SELECT * FROM nodes WHERE id = ?').get(result.lastInsertRowid);
  logAudit('node.create', {
    target: `${d.name} (${d.host})`,
    detail: d.nodeType === 'windows'
      ? `Windows / RDP 端口: ${d.sshPort}`
      : `Linux / SSH 端口: ${d.sshPort}, 认证方式: ${d.authType === 'key' ? '私钥' : '密码'}${credentialId ? ', 使用凭据模板' : ''}`,
    ip: getClientIp(req),
    username: req.user.username,
  });

  if (d.nodeType !== 'windows' && req.body?.autoCheck !== false) {
    await refreshNodeStatus(nodeRow);
  }
  const updated = db.prepare('SELECT * FROM nodes WHERE id = ?').get(result.lastInsertRowid);
  res.status(201).json({ node: serializeNode(updated, new Map(), getCredentialMap(), getGatewayMap()) });
});

router.put('/:id', async (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const existing = db.prepare('SELECT * FROM nodes WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '节点不存在' });

  const parsed = validateNodeInput(req.body, true);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const d = parsed.data;

  let passwordEnc = existing.password_enc;
  let privateKeyEnc = existing.private_key_enc;
  let passphraseEnc = existing.passphrase_enc;
  let credentialId = d.credentialId !== undefined && req.body?.credentialId !== undefined
    ? d.credentialId
    : existing.credential_id;

  if (d.credRow) {
    passwordEnc = d.credRow.password_enc;
    privateKeyEnc = d.credRow.private_key_enc;
    passphraseEnc = d.credRow.passphrase_enc;
    credentialId = d.credRow.id;
  }

  if (d.nodeType === 'windows') {
    if (d.password && d.password.length > 0) {
      passwordEnc = encryptSecret(d.password);
    }
    privateKeyEnc = '';
    passphraseEnc = '';
    credentialId = null;
  } else if (d.authType === 'password') {
    if (d.password && d.password.length > 0) {
      passwordEnc = encryptSecret(d.password);
      if (!d.credRow) credentialId = null;
    } else if (!passwordEnc) {
      return res.status(400).json({ error: '切换到密码认证时请输入 SSH 密码' });
    }
    privateKeyEnc = '';
    passphraseEnc = '';
  } else {
    if (d.privateKey && d.privateKey.length > 0) {
      privateKeyEnc = encryptSecret(d.privateKey);
      passphraseEnc = d.passphrase ? encryptSecret(d.passphrase) : '';
      if (!d.credRow) credentialId = null;
    } else {
      if (!privateKeyEnc) {
        return res.status(400).json({ error: '切换到私钥认证时请提供 SSH 私钥' });
      }
      if (d.passphrase) {
        passphraseEnc = encryptSecret(d.passphrase);
      }
    }
    passwordEnc = '';
  }

  const nextStatus = d.nodeType === 'windows' ? 'rdp' : (existing.status === 'rdp' ? 'unknown' : existing.status);
  db.prepare(
    `UPDATE nodes SET name=?, host=?, ssh_port=?, username=?, auth_type=?, password_enc=?, private_key_enc=?, passphrase_enc=?, credential_id=?, gateway_id=?, node_type=?, status=?, tags=?, notes=?, updated_at=? WHERE id=?`
  ).run(d.name, d.host, d.sshPort, d.username, d.authType, passwordEnc, privateKeyEnc, passphraseEnc, credentialId || null, d.gatewayId, d.nodeType, nextStatus, d.tags, d.notes, Date.now(), id);

  logAudit('node.update', {
    target: `${d.name} (${d.host})`,
    ip: getClientIp(req),
    username: req.user.username,
  });

  const updated = db.prepare('SELECT * FROM nodes WHERE id = ?').get(id);
  const cnt = db.prepare('SELECT COUNT(*) AS cnt FROM rules WHERE node_id = ?').get(id)?.cnt || 0;
  res.json({ node: serializeNode(updated, new Map([[id, cnt]]), getCredentialMap(), getGatewayMap()) });
});

router.delete('/:id', (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const existing = db.prepare('SELECT * FROM nodes WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '节点不存在' });

  db.prepare('DELETE FROM nodes WHERE id = ?').run(id);
  logAudit('node.delete', {
    target: `${existing.name} (${existing.host})`,
    ip: getClientIp(req),
    username: req.user.username,
  });
  res.json({ ok: true });
});

router.post('/check-all', async (req, res) => {
  const db = getDb();
  const gwId = req.body?.gatewayId ? Number(req.body.gatewayId) : null;
  const nodes = gwId
    ? db.prepare('SELECT * FROM nodes WHERE gateway_id = ? ORDER BY id ASC').all(gwId)
    : db.prepare('SELECT * FROM nodes ORDER BY gateway_id ASC, id ASC').all();
  await Promise.all(nodes.map((n) => refreshNodeStatus(n)));
  const updated = db.prepare('SELECT * FROM nodes ORDER BY gateway_id ASC, id ASC').all();
  const counts = db.prepare('SELECT node_id, COUNT(*) AS cnt FROM rules WHERE node_id IS NOT NULL GROUP BY node_id').all();
  const map = new Map(counts.map((c) => [c.node_id, c.cnt]));
  const credMap = getCredentialMap();
  const gwMap = getGatewayMap();
  res.json({ nodes: updated.map((n) => serializeNode(n, map, credMap, gwMap)) });
});

router.post('/:id/check', async (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const row = db.prepare('SELECT * FROM nodes WHERE id = ?').get(id);
  if (!row) return res.status(404).json({ error: '节点不存在' });

  const result = await refreshNodeStatus(row);
  const updated = db.prepare('SELECT * FROM nodes WHERE id = ?').get(id);
  const cnt = db.prepare('SELECT COUNT(*) AS cnt FROM rules WHERE node_id = ?').get(id)?.cnt || 0;
  res.json({ ...result, node: serializeNode(updated, new Map([[id, cnt]]), getCredentialMap(), getGatewayMap()) });
});

router.post('/:id/scan-ports', async (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const row = db.prepare('SELECT * FROM nodes WHERE id = ?').get(id);
  if (!row) return res.status(404).json({ error: '节点不存在' });

  try {
    const ports = await execScanPorts(row.gateway_id, row);
    const rules = db
      .prepare('SELECT id, name, protocol, listen_port, target_port, enabled FROM rules WHERE (node_id = ? OR (gateway_id = ? AND target_host = ?))')
      .all(id, row.gateway_id, row.host);

    const enriched = ports.map((p) => {
      const matched = rules.filter((r) => {
        const rp = r.protocol.toLowerCase();
        return Number(r.target_port) === p.port && (rp === 'both' || rp === p.proto);
      });
      return {
        ...p,
        forwardedRules: matched.map((r) => ({
          id: r.id,
          name: r.name,
          listenPort: r.listen_port,
          protocol: r.protocol,
          enabled: Boolean(r.enabled),
        })),
      };
    });

    logAudit('node.scan_ports', {
      target: `${row.name} (${row.host})`,
      detail: `发现 ${enriched.length} 个监听端口`,
      ip: getClientIp(req),
      username: req.user.username,
    });

    res.json({ ok: true, ports: enriched, scannedAt: Date.now() });
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message });
  }
});

module.exports = router;
