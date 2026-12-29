'use strict';

const crypto = require('node:crypto');
const { getDb, logAudit } = require('./db');
const { decryptSecret, hashToken } = require('./crypto');
const { TRAFFIC_FLUSH_INTERVAL_MS } = require('../config');
const localForwarder = require('./forwarder');

class AgentHub {
  constructor() {
    /** @type {Map<number, any>} gatewayId -> { ws, hostMetrics, ruleStats: Map, lastSeenAt, version } */
    this.agents = new Map();
    /** @type {Map<string, any>} reqId -> { resolve, reject, timer, gatewayId } */
    this.pendingRpcs = new Map();
    /** @type {Map<string, any>} sessionId -> { browserWs, gatewayId } */
    this.sshSessions = new Map();
    this.flushTimer = null;
  }

  start() {
    if (!this.flushTimer) {
      this.flushTimer = setInterval(() => this.flushAllRemoteStats(), TRAFFIC_FLUSH_INTERVAL_MS);
      this.flushTimer.unref();
    }
  }

  stop() {
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
      this.flushTimer = null;
    }
    this.flushAllRemoteStats();
    for (const a of this.agents.values()) {
      try { a.ws.close(1001, 'Master shutting down'); } catch (_) {}
    }
    this.agents.clear();
  }

  authenticateToken(rawToken) {
    if (!rawToken) return null;
    const tokenHash = hashToken(String(rawToken).trim());
    return getDb().prepare('SELECT * FROM gateways WHERE token_hash = ? AND is_local = 0').get(tokenHash) || null;
  }

  isGatewayOnline(gatewayRow) {
    if (gatewayRow.is_local) return true;
    const conn = this.agents.get(Number(gatewayRow.id));
    return Boolean(conn && conn.ws && conn.ws.readyState === 1);
  }

  getGatewayLiveMetrics(gatewayRow) {
    if (gatewayRow.is_local) return null; // Caller substitutes local hostMetrics
    const conn = this.agents.get(Number(gatewayRow.id));
    if (conn?.hostMetrics) return conn.hostMetrics;
    if (gatewayRow.last_metrics_json) {
      try { return JSON.parse(gatewayRow.last_metrics_json); } catch (_) {}
    }
    return null;
  }

  handleConnection(ws, gatewayRow, reqIp = '') {
    const gwId = Number(gatewayRow.id);
    const prev = this.agents.get(gwId);
    if (prev && prev.ws !== ws) {
      try { prev.ws.close(1000, 'Replaced by new connection'); } catch (_) {}
    }

    const entry = {
      ws,
      gatewayId: gwId,
      hostMetrics: null,
      ruleStats: new Map(),
      resetGuards: new Map(), // ruleId -> { until, prevTotal }
      lastSeenAt: Date.now(),
      version: '',
      alive: true,
    };
    this.agents.set(gwId, entry);

    const db = getDb();
    db.prepare('UPDATE gateways SET status = ?, last_seen_at = ?, updated_at = ? WHERE id = ?')
      .run('online', entry.lastSeenAt, entry.lastSeenAt, gwId);

    const hb = setInterval(() => {
      if (this.agents.get(gwId) !== entry) {
        clearInterval(hb);
        return;
      }
      if (!entry.alive) {
        try { ws.terminate(); } catch (_) {}
        return;
      }
      entry.alive = false;
      try { ws.ping(); } catch (_) {}
    }, 20000);
    hb.unref();

    ws.on('pong', () => {
      entry.alive = true;
      entry.lastSeenAt = Date.now();
    });

    ws.on('message', (raw) => {
      entry.alive = true;
      entry.lastSeenAt = Date.now();
      let msg;
      try { msg = JSON.parse(raw.toString('utf8')); } catch { return; }
      this._handleMessage(entry, msg, reqIp);
    });

    const onClose = () => {
      clearInterval(hb);
      if (this.agents.get(gwId) === entry) {
        this.flushGatewayStats(gwId, entry);
        this.agents.delete(gwId);
        getDb()
          .prepare('UPDATE gateways SET status = ?, last_seen_at = ?, updated_at = ? WHERE id = ?')
          .run('offline', Date.now(), Date.now(), gwId);
      }
      // Fail pending RPCs for this gateway
      for (const [reqId, pending] of this.pendingRpcs.entries()) {
        if (pending.gatewayId === gwId) {
          clearTimeout(pending.timer);
          this.pendingRpcs.delete(reqId);
          pending.reject(new Error('转发机 Agent 连接已断开'));
        }
      }
      // Close SSH sessions bridged through this gateway
      for (const [sid, sess] of this.sshSessions.entries()) {
        if (sess.gatewayId === gwId) {
          this.sshSessions.delete(sid);
          try {
            if (sess.browserWs.readyState === 1) {
              sess.browserWs.send(JSON.stringify({ type: 'error', message: '转发机 Agent 连接已断开' }));
              sess.browserWs.close(1011, 'Agent disconnected');
            }
          } catch (_) {}
        }
      }
    };

    ws.on('close', onClose);
    ws.on('error', onClose);

    // Push authoritative rules immediately on connect
    this.syncGatewayRules(gwId);
  }

  _handleMessage(entry, msg, reqIp) {
    const db = getDb();
    const gwId = entry.gatewayId;

    if (msg.type === 'hello') {
      entry.version = String(msg.version || '');
      entry.hostMetrics = msg.host || null;
      const pubIp = String(msg.publicIp || '').trim() || reqIp;
      const localIp = msg.host?.localIps?.[0]?.address || '';
      const now = Date.now();
      const currentGw = db.prepare('SELECT public_host FROM gateways WHERE id = ?').get(gwId);
      const nextPublic = currentGw?.public_host || pubIp;
      db.prepare(
        `UPDATE gateways SET status='online', agent_version=?, public_host=?, local_ip=?, last_seen_at=?, last_metrics_json=?, updated_at=? WHERE id=?`
      ).run(entry.version, nextPublic, localIp, now, msg.host ? JSON.stringify(msg.host) : '', now, gwId);
      this._updateRuleStatsMap(entry, msg.rules);
      return;
    }

    if (msg.type === 'stats') {
      if (msg.host) entry.hostMetrics = msg.host;
      this._updateRuleStatsMap(entry, msg.rules);
      return;
    }

    if (msg.type === 'rule.quota_exceeded' && msg.ruleId) {
      this._markRuleQuotaExceeded(
        gwId,
        Number(msg.ruleId),
        Number(msg.bytesIn || 0),
        Number(msg.bytesOut || 0),
        Number(msg.totalConnections || 0)
      );
      return;
    }

    if (msg.type === 'rpc.res' && msg.reqId) {
      const pending = this.pendingRpcs.get(msg.reqId);
      if (!pending) return;
      clearTimeout(pending.timer);
      this.pendingRpcs.delete(msg.reqId);
      if (msg.ok) pending.resolve(msg.data);
      else pending.reject(new Error(msg.error || 'Agent RPC 失败'));
      return;
    }

    if (msg.type && msg.type.startsWith('ssh.') && msg.sessionId) {
      const sess = this.sshSessions.get(msg.sessionId);
      if (!sess) return;
      const bw = sess.browserWs;
      if (bw.readyState === 1) {
        if (msg.type === 'ssh.ready') bw.send(JSON.stringify({ type: 'ready' }));
        else if (msg.type === 'ssh.status') bw.send(JSON.stringify({ type: 'status', message: msg.message || '' }));
        else if (msg.type === 'ssh.data') bw.send(JSON.stringify({ type: 'data', data: msg.data || '' }));
        else if (msg.type === 'ssh.error') bw.send(JSON.stringify({ type: 'error', message: msg.message || 'SSH 错误' }));
        else if (msg.type === 'ssh.exit') {
          bw.send(JSON.stringify({ type: 'exit', message: msg.message || '会话已结束' }));
          this.sshSessions.delete(msg.sessionId);
          bw.close(1000, 'SSH closed');
        }
      }
      if (msg.type === 'ssh.error') {
        this.sshSessions.delete(msg.sessionId);
        try { if (bw.readyState === 1) bw.close(1011, 'SSH error'); } catch (_) {}
      }
    }
  }

  _markRuleQuotaExceeded(gwId, ruleId, bytesIn, bytesOut, totalConnections = 0) {
    const db = getDb();
    const row = db.prepare('SELECT id, name, listen_port, enabled, quota_exceeded, traffic_limit_bytes FROM rules WHERE id = ? AND gateway_id = ?').get(ruleId, gwId);
    if (!row) return;
    const wasActive = Boolean(row.enabled) || !row.quota_exceeded;
    db.prepare(
      'UPDATE rules SET enabled = 0, quota_exceeded = 1, bytes_in = ?, bytes_out = ?, total_connections = ?, updated_at = ? WHERE id = ?'
    ).run(bytesIn, bytesOut, totalConnections, Date.now(), ruleId);
    const entry = this.agents.get(gwId);
    if (entry) {
      const prev = entry.ruleStats.get(ruleId) || {};
      entry.ruleStats.set(ruleId, {
        ...prev,
        status: 'quota_exceeded',
        active_connections: 0,
        bytes_in: bytesIn,
        bytes_out: bytesOut,
        speed_in: 0,
        speed_out: 0,
        quota_exceeded: true,
        total_connections: totalConnections,
        last_error: '已达流量配额上限，已自动暂停',
      });
    }
    if (wasActive) {
      logAudit('rule.quota_exceeded', {
        target: `${row.name} (:${row.listen_port})`,
        detail: `已用 ${bytesIn + bytesOut} / 上限 ${row.traffic_limit_bytes} bytes，已自动暂停转发`,
        username: 'system',
      });
      this.syncGatewayRules(gwId);
    }
  }

  _updateRuleStatsMap(entry, rulesStats) {
    if (!Array.isArray(rulesStats)) return;
    const now = Date.now();
    const gwId = entry.gatewayId;
    const ruleRows = getDb()
      .prepare('SELECT id, enabled, traffic_limit_bytes, quota_exceeded FROM rules WHERE gateway_id = ?')
      .all(gwId);
    const ruleMeta = new Map(ruleRows.map((r) => [Number(r.id), r]));

    for (const s of rulesStats) {
      const ruleId = Number(s.id);
      const prev = entry.ruleStats.get(ruleId);
      const bytesIn = Number(s.bytesIn || 0);
      const bytesOut = Number(s.bytesOut || 0);
      const guard = entry.resetGuards?.get(ruleId);
      if (guard) {
        const incomingTotal = bytesIn + bytesOut;
        if (Date.now() < guard.until && guard.prevTotal > 0 && incomingTotal >= guard.prevTotal) {
          // Ignore stale in-flight stats packet sent before Agent processed rules.reset_traffic
          continue;
        }
        entry.resetGuards.delete(ruleId);
      }
      let speedIn = 0;
      let speedOut = 0;
      if (prev && prev.sampled_at && now > prev.sampled_at) {
        const dt = (now - prev.sampled_at) / 1000;
        if (dt >= 0.4 && bytesIn >= prev.bytes_in && bytesOut >= prev.bytes_out) {
          speedIn = Math.round((bytesIn - prev.bytes_in) / dt);
          speedOut = Math.round((bytesOut - prev.bytes_out) / dt);
        }
      }
      const meta = ruleMeta.get(ruleId);
      const limit = Number(meta?.traffic_limit_bytes || 0);
      const totalConns = Number(s.totalConnections || 0);
      // Authoritative fallback enforcement (also handles older v2.0.0 Relay Agents!)
      if (meta && meta.enabled && limit > 0 && (bytesIn + bytesOut >= limit || s.quotaExceeded)) {
        this._markRuleQuotaExceeded(gwId, ruleId, bytesIn, bytesOut, totalConns);
        continue;
      }
      const quotaExceeded = Boolean(meta?.quota_exceeded || s.quotaExceeded);
      entry.ruleStats.set(ruleId, {
        status: quotaExceeded ? 'quota_exceeded' : (s.status || 'stopped'),
        active_connections: Number(s.activeConnections || 0),
        bytes_in: bytesIn,
        bytes_out: bytesOut,
        speed_in: speedIn,
        speed_out: speedOut,
        sampled_at: now,
        quota_exceeded: quotaExceeded,
        total_connections: totalConns,
        last_error: quotaExceeded ? '已达流量配额上限，已自动暂停' : String(s.lastError || ''),
        started_at: Number(s.startedAt || 0),
        protocols_active: Array.isArray(s.protocolsActive) ? s.protocolsActive : [],
      });
    }
  }

  disconnectGateway(gatewayId, reason = 'Token rotated or gateway removed', { flushStats = true } = {}) {
    const gwId = Number(gatewayId);
    const entry = this.agents.get(gwId);
    if (entry) {
      if (flushStats) this.flushGatewayStats(gwId, entry);
      this.agents.delete(gwId);
      try { entry.ws.close(1008, reason); } catch (_) {}
    }
  }

  syncGatewayRules(gatewayId) {
    const gwId = Number(gatewayId);
    const entry = this.agents.get(gwId);
    if (!entry || entry.ws.readyState !== 1) return false;
    const rules = getDb()
      .prepare('SELECT id, name, protocol, listen_host, listen_port, target_host, target_port, enabled, bytes_in, bytes_out, traffic_limit_bytes, quota_exceeded, total_connections FROM rules WHERE gateway_id = ? ORDER BY id ASC')
      .all(gwId);
    entry.ws.send(JSON.stringify({ type: 'rules.sync', rules }));
    return true;
  }

  resetRemoteRuleTraffic(gatewayId, ruleId) {
    const rid = Number(ruleId);
    const entry = this.agents.get(Number(gatewayId));
    if (entry) {
      const s = entry.ruleStats.get(rid);
      const prevTotal = s ? (Number(s.bytes_in || 0) + Number(s.bytes_out || 0)) : 0;
      if (prevTotal > 0) {
        entry.resetGuards.set(rid, { until: Date.now() + 4000, prevTotal });
      }
      if (s) {
        s.bytes_in = 0;
        s.bytes_out = 0;
        s.speed_in = 0;
        s.speed_out = 0;
        s.quota_exceeded = false;
        s.total_connections = 0;
        if (s.status === 'quota_exceeded') {
          s.status = 'stopped';
          s.last_error = '';
        }
      }
      if (entry.ws.readyState === 1) {
        entry.ws.send(JSON.stringify({ type: 'rules.reset_traffic', ruleId: rid }));
      }
    }
    getDb()
      .prepare('UPDATE rules SET bytes_in = 0, bytes_out = 0, quota_exceeded = 0, total_connections = 0, updated_at = ? WHERE id = ?')
      .run(Date.now(), rid);
  }

  getRuleStats(rule, gwIsLocal = null) {
    const gwId = Number(rule.gateway_id || 0);
    let isLocal = gwIsLocal;
    if (isLocal === null) {
      const gw = getDb().prepare('SELECT is_local FROM gateways WHERE id = ?').get(gwId);
      isLocal = !gw || Boolean(gw.is_local);
    }
    if (isLocal) {
      return localForwarder.getStatsForRule(rule);
    }
    if (rule.quota_exceeded && !rule.enabled) {
      const entry = this.agents.get(gwId);
      const live = entry?.ruleStats?.get(Number(rule.id));
      return {
        status: 'quota_exceeded',
        active_connections: 0,
        bytes_in: Number(live?.bytes_in ?? rule.bytes_in ?? 0),
        bytes_out: Number(live?.bytes_out ?? rule.bytes_out ?? 0),
        speed_in: 0,
        speed_out: 0,
        quota_exceeded: true,
        total_connections: Number(live?.total_connections ?? rule.total_connections ?? 0),
        last_error: '已达流量配额上限，已自动暂停',
        started_at: 0,
        protocols_active: [],
      };
    }
    const entry = this.agents.get(gwId);
    if (!entry || entry.ws.readyState !== 1) {
      return {
        status: rule.enabled ? 'offline' : 'disabled',
        active_connections: 0,
        bytes_in: Number(rule.bytes_in || 0),
        bytes_out: Number(rule.bytes_out || 0),
        speed_in: 0,
        speed_out: 0,
        total_connections: Number(rule.total_connections || 0),
        last_error: rule.enabled ? '转发机 Agent 离线' : '',
        started_at: 0,
        protocols_active: [],
      };
    }
    const live = entry.ruleStats.get(Number(rule.id));
    if (!live) {
      return {
        status: rule.enabled ? 'starting' : 'disabled',
        active_connections: 0,
        bytes_in: Number(rule.bytes_in || 0),
        bytes_out: Number(rule.bytes_out || 0),
        total_connections: Number(rule.total_connections || 0),
        last_error: '',
        started_at: 0,
        protocols_active: [],
      };
    }
    return live;
  }

  sendRpc(gatewayId, method, params = {}, timeoutMs = 15000) {
    const gwId = Number(gatewayId);
    const entry = this.agents.get(gwId);
    if (!entry || entry.ws.readyState !== 1) {
      return Promise.reject(new Error('转发机 Agent 当前离线，无法执行此操作'));
    }
    const reqId = crypto.randomBytes(12).toString('hex');
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingRpcs.delete(reqId);
        reject(new Error('转发机 Agent 响应超时'));
      }, timeoutMs);
      this.pendingRpcs.set(reqId, { resolve, reject, timer, gatewayId: gwId });
      entry.ws.send(JSON.stringify({ type: 'rpc.req', reqId, method, params }));
    });
  }

  buildPlainNodeForAgent(nodeRow) {
    return {
      host: nodeRow.host,
      sshPort: Number(nodeRow.ssh_port || 22),
      username: nodeRow.username || 'root',
      authType: nodeRow.auth_type || 'password',
      password: nodeRow.auth_type === 'password' ? decryptSecret(nodeRow.password_enc) : '',
      privateKey: nodeRow.auth_type === 'key' ? decryptSecret(nodeRow.private_key_enc) : '',
      passphrase: nodeRow.auth_type === 'key' ? decryptSecret(nodeRow.passphrase_enc) : '',
    };
  }

  openRemoteSSH(browserWs, gatewayId, nodeRow, { cols = 100, rows = 30 } = {}) {
    const gwId = Number(gatewayId);
    const entry = this.agents.get(gwId);
    if (!entry || entry.ws.readyState !== 1) {
      browserWs.send(JSON.stringify({ type: 'error', message: '该节点所属的转发机 Agent 当前离线' }));
      browserWs.close(1011, 'Agent offline');
      return;
    }

    let plainNode;
    try {
      plainNode = this.buildPlainNodeForAgent(nodeRow);
    } catch (err) {
      browserWs.send(JSON.stringify({ type: 'error', message: err.message }));
      browserWs.close(1011, 'Decrypt failed');
      return;
    }

    const sessionId = crypto.randomBytes(12).toString('hex');
    this.sshSessions.set(sessionId, { browserWs, gatewayId: gwId });

    entry.ws.send(JSON.stringify({
      type: 'ssh.open',
      sessionId,
      node: plainNode,
      cols: Number(cols) || 100,
      rows: Number(rows) || 30,
    }));

    browserWs.on('message', (raw) => {
      if (!this.sshSessions.has(sessionId) || entry.ws.readyState !== 1) return;
      let msg;
      try { msg = JSON.parse(raw.toString('utf8')); } catch { return; }
      if (msg.type === 'data' && typeof msg.data === 'string') {
        entry.ws.send(JSON.stringify({ type: 'ssh.data', sessionId, data: msg.data }));
      } else if (msg.type === 'resize') {
        entry.ws.send(JSON.stringify({ type: 'ssh.resize', sessionId, cols: Number(msg.cols) || 100, rows: Number(msg.rows) || 30 }));
      }
    });

    const cleanup = () => {
      if (this.sshSessions.has(sessionId)) {
        this.sshSessions.delete(sessionId);
        if (entry.ws.readyState === 1) {
          entry.ws.send(JSON.stringify({ type: 'ssh.close', sessionId }));
        }
      }
    };
    browserWs.on('close', cleanup);
    browserWs.on('error', cleanup);
  }

  flushGatewayStats(gwId, entry) {
    const db = getDb();
    try {
      if (entry.hostMetrics) {
        db.prepare('UPDATE gateways SET last_metrics_json = ?, last_seen_at = ? WHERE id = ?')
          .run(JSON.stringify(entry.hostMetrics), entry.lastSeenAt, gwId);
      }
      const stmt = db.prepare('UPDATE rules SET bytes_in = ?, bytes_out = ?, total_connections = ? WHERE id = ? AND gateway_id = ?');
      for (const [ruleId, s] of entry.ruleStats.entries()) {
        stmt.run(s.bytes_in, s.bytes_out, s.total_connections, ruleId, gwId);
      }
    } catch (err) {
      console.error(`Remote stats flush error for gateway #${gwId}:`, err.message);
    }
  }

  flushAllRemoteStats() {
    for (const [gwId, entry] of this.agents.entries()) {
      this.flushGatewayStats(gwId, entry);
    }
  }

  getTotalStats() {
    const db = getDb();
    const rules = db.prepare('SELECT id, gateway_id, enabled, bytes_in, bytes_out, traffic_limit_bytes, quota_exceeded, total_connections FROM rules').all();
    const gwRows = db.prepare('SELECT id, is_local FROM gateways').all();
    const gwLocalMap = new Map(gwRows.map((g) => [Number(g.id), Boolean(g.is_local)]));
    let activeRules = 0;
    let errorRules = 0;
    let quotaExceededRules = 0;
    let activeConnections = 0;
    let totalBytesIn = 0;
    let totalBytesOut = 0;
    let totalSpeedIn = 0;
    let totalSpeedOut = 0;
    let totalConnections = 0;
    for (const r of rules) {
      const gwLocal = gwLocalMap.has(Number(r.gateway_id)) ? gwLocalMap.get(Number(r.gateway_id)) : true;
      const s = this.getRuleStats(r, gwLocal);
      if (s.status === 'running') activeRules += 1;
      if (s.status === 'error' || s.status === 'offline') errorRules += 1;
      if (s.status === 'quota_exceeded') quotaExceededRules += 1;
      activeConnections += s.active_connections;
      totalBytesIn += s.bytes_in;
      totalBytesOut += s.bytes_out;
      totalSpeedIn += Number(s.speed_in || 0);
      totalSpeedOut += Number(s.speed_out || 0);
      totalConnections += s.total_connections;
    }
    return {
      totalRules: rules.length,
      activeRules,
      errorRules,
      quotaExceededRules,
      activeConnections,
      totalBytesIn,
      totalBytesOut,
      totalSpeedIn,
      totalSpeedOut,
      totalConnections,
    };
  }

  getExposedPortsSummary() {
    const rules = getDb()
      .prepare('SELECT id, gateway_id, protocol, listen_port, enabled FROM rules WHERE enabled = 1 ORDER BY listen_port ASC')
      .all();
    const gws = getDb().prepare('SELECT id, name, public_host, is_local FROM gateways ORDER BY id ASC').all();
    const gwMap = new Map(gws.map((g) => [g.id, g]));

    const flatTcp = new Set();
    const flatUdp = new Set();
    const byGatewayMap = new Map();

    for (const r of rules) {
      const p = String(r.protocol || 'tcp').toLowerCase();
      const port = Number(r.listen_port);
      if (p === 'tcp' || p === 'both') flatTcp.add(port);
      if (p === 'udp' || p === 'both') flatUdp.add(port);

      const gwId = Number(r.gateway_id || 1);
      if (!byGatewayMap.has(gwId)) {
        const g = gwMap.get(gwId);
        byGatewayMap.set(gwId, {
          gatewayId: gwId,
          gatewayName: g ? g.name : `网关 #${gwId}`,
          publicHost: g ? g.public_host : '',
          isLocal: g ? Boolean(g.is_local) : false,
          tcp: new Set(),
          udp: new Set(),
        });
      }
      const item = byGatewayMap.get(gwId);
      if (p === 'tcp' || p === 'both') item.tcp.add(port);
      if (p === 'udp' || p === 'both') item.udp.add(port);
    }

    return {
      tcp: Array.from(flatTcp).sort((a, b) => a - b),
      udp: Array.from(flatUdp).sort((a, b) => a - b),
      byGateway: Array.from(byGatewayMap.values()).map((x) => ({
        gatewayId: x.gatewayId,
        gatewayName: x.gatewayName,
        publicHost: x.publicHost,
        isLocal: x.isLocal,
        tcp: Array.from(x.tcp).sort((a, b) => a - b),
        udp: Array.from(x.udp).sort((a, b) => a - b),
      })),
    };
  }
}

module.exports = new AgentHub();
