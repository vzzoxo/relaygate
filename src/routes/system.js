'use strict';

const express = require('express');
const { getDb, getAllSettings, setSetting, logAudit } = require('../services/db');
const { getClientIp, requireAuth } = require('../services/auth');
const { getHostMetrics, detectPublicIp } = require('../services/hostInfo');
const agentHub = require('../services/agentHub');
const monitor = require('../services/monitor');
const { listSerializedGateways, resolveMasterUrl } = require('./gateways');
const { PORT } = require('../config');

const router = express.Router();
router.use(requireAuth);

router.get('/overview', async (req, res) => {
  const db = getDb();
  const nodeCounts = db
    .prepare(
      `SELECT
         COUNT(*) AS total,
         SUM(CASE WHEN status = 'online' THEN 1 ELSE 0 END) AS online,
         SUM(CASE WHEN status = 'offline' THEN 1 ELSE 0 END) AS offline
       FROM nodes`
    )
    .get();

  const settings = getAllSettings();
  let publicHost = settings.public_host || '';
  if (!publicHost) {
    publicHost = await detectPublicIp(false);
  }

  const hostMetrics = getHostMetrics();
  const gateways = await listSerializedGateways({ localHostMetrics: hostMetrics });
  const gwOnline = gateways.filter((g) => g.status === 'online').length;
  const gwOffline = gateways.filter((g) => g.status !== 'online').length;

  res.json({
    host: hostMetrics,
    panelPort: PORT,
    publicHost,
    masterUrl: resolveMasterUrl(req),
    settings,
    gatewaysSummary: {
      total: gateways.length,
      online: gwOnline,
      offline: gwOffline,
    },
    gateways,
    nodesSummary: {
      total: Number(nodeCounts?.total || 0),
      online: Number(nodeCounts?.online || 0),
      offline: Number(nodeCounts?.offline || 0),
    },
    forwardSummary: agentHub.getTotalStats(),
    exposedPorts: agentHub.getExposedPortsSummary(),
  });
});

router.get('/settings', (req, res) => {
  res.json({ settings: getAllSettings(), panelPort: PORT });
});

router.put('/settings', (req, res) => {
  const allowed = ['panel_name', 'public_host', 'port_range_start', 'port_range_end', 'monitor_interval_min'];
  const updates = req.body || {};

  if (updates.panel_name !== undefined && String(updates.panel_name).trim().length > 64) {
    return res.status(400).json({ error: '面板名称长度不能超过 64 个字符' });
  }
  if (updates.public_host !== undefined) {
    const ph = String(updates.public_host).trim();
    if (ph.length > 255 || (ph && /[\s\/\\]/.test(ph))) {
      return res.status(400).json({ error: '默认入口地址格式无效' });
    }
  }
  if (updates.monitor_interval_min !== undefined) {
    const m = Number(updates.monitor_interval_min);
    if (!Number.isInteger(m) || m < 0 || m > 60) {
      return res.status(400).json({ error: '自动巡检间隔需为 0-60 分钟的整数（0 表示关闭）' });
    }
  }

  if (updates.port_range_start !== undefined || updates.port_range_end !== undefined) {
    const start = Number(updates.port_range_start ?? getAllSettings().port_range_start);
    const end = Number(updates.port_range_end ?? getAllSettings().port_range_end);
    if (!Number.isInteger(start) || !Number.isInteger(end) || start < 1024 || end > 65535 || start >= end) {
      return res.status(400).json({ error: '自动分配端口范围无效（需在 1024-65535 且起始 < 结束）' });
    }
  }

  for (const key of allowed) {
    if (updates[key] !== undefined) {
      setSetting(key, String(updates[key]).trim());
    }
  }
  if (updates.monitor_interval_min !== undefined) {
    monitor.restartScheduler();
  }

  logAudit('system.settings_updated', {
    detail: Object.keys(updates).filter((k) => allowed.includes(k)).join(', '),
    ip: getClientIp(req),
    username: req.user.username,
  });

  res.json({ ok: true, settings: getAllSettings() });
});

router.post('/detect-public-ip', async (req, res) => {
  const ip = await detectPublicIp(true);
  if (!ip) {
    return res.status(502).json({ error: '无法自动获取公网 IP，请手动填写' });
  }
  res.json({ ok: true, ip });
});

router.get('/audit-logs', (req, res) => {
  const limit = Math.max(10, Math.min(300, Number(req.query.limit) || 100));
  const logs = getDb()
    .prepare('SELECT id, action, target, detail, ip, username, created_at FROM audit_logs ORDER BY id DESC LIMIT ?')
    .all(limit);
  res.json({ logs });
});

router.get('/export', (req, res) => {
  const db = getDb();
  const gateways = db
    .prepare('SELECT id, name, region, public_host, is_local, notes FROM gateways ORDER BY id ASC')
    .all();
  const nodes = db
    .prepare('SELECT id, name, host, ssh_port, username, auth_type, node_type, gateway_id, tags, notes FROM nodes ORDER BY id ASC')
    .all();
  const rules = db
    .prepare('SELECT id, name, node_id, gateway_id, protocol, listen_host, listen_port, target_host, target_port, enabled, traffic_limit_bytes, notes FROM rules ORDER BY id ASC')
    .all();
  const payload = {
    exportedAt: new Date().toISOString(),
    note: '导出的配置不包含 SSH 密码、私钥和 Agent Token 等敏感凭据',
    settings: getAllSettings(),
    gateways,
    nodes,
    rules,
  };
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="relaygate-config.json"');
  res.send(JSON.stringify(payload, null, 2));
});

module.exports = router;
