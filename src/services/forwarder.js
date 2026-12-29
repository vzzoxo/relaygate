'use strict';

const ForwardCore = require('./forwardCore');
const { getDb, getSetting, logAudit } = require('./db');
const { UDP_SESSION_TIMEOUT_MS, TRAFFIC_FLUSH_INTERVAL_MS } = require('../config');

class LocalForwarder {
  constructor() {
    this.core = new ForwardCore({
      udpSessionTimeoutMs: UDP_SESSION_TIMEOUT_MS,
      onQuotaExceeded: (rt) => this._handleQuotaExceeded(rt),
    });
    this.flushTimer = null;
  }

  _handleQuotaExceeded(rt) {
    try {
      const db = getDb();
      const row = db.prepare('SELECT name, listen_port, traffic_limit_bytes FROM rules WHERE id = ?').get(rt.id);
      db.prepare(
        'UPDATE rules SET enabled = 0, quota_exceeded = 1, bytes_in = ?, bytes_out = ?, total_connections = ?, updated_at = ? WHERE id = ?'
      ).run(rt.bytesIn, rt.bytesOut, rt.totalConnections, Date.now(), rt.id);
      rt.lastFlushedIn = rt.bytesIn;
      rt.lastFlushedOut = rt.bytesOut;
      rt.lastFlushedConns = rt.totalConnections;
      logAudit('rule.quota_exceeded', {
        target: row ? `${row.name} (:${row.listen_port})` : `规则 #${rt.id}`,
        detail: `已用 ${rt.bytesIn + rt.bytesOut} / 上限 ${rt.trafficLimitBytes} bytes，已自动暂停转发`,
        username: 'system',
      });
    } catch (err) {
      console.error(`Quota exceeded update error for rule #${rt.id}:`, err.message);
    }
  }

  getLocalGatewayId() {
    const row = getDb().prepare('SELECT id FROM gateways WHERE is_local = 1 LIMIT 1').get();
    return row ? row.id : null;
  }

  startEngine() {
    const localGwId = this.getLocalGatewayId();
    if (!localGwId) return; // Pure Master mode: forwarding runs on remote Relay Agents
    const rules = getDb()
      .prepare('SELECT * FROM rules WHERE enabled = 1 AND gateway_id = ? ORDER BY id ASC')
      .all(localGwId);
    for (const rule of rules) {
      this.core.startRule(rule).catch((err) => {
        console.error(`Failed to start local rule #${rule.id} (${rule.name}):`, err.message);
      });
    }
    if (!this.flushTimer) {
      this.flushTimer = setInterval(() => this.flushAllStats(), TRAFFIC_FLUSH_INTERVAL_MS);
      this.flushTimer.unref();
    }
  }

  async stopEngine() {
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
      this.flushTimer = null;
    }
    this.flushAllStats();
    await this.core.stopAll();
  }

  getStatsForRule(rule) {
    return this.core.getStatsForRule(rule);
  }

  async startRule(rule) {
    return this.core.startRule(rule);
  }

  async stopRule(ruleId) {
    const rt = this.core.getRuntime(ruleId);
    if (rt) this.flushRuleStats(rt);
    await this.core.stopRule(ruleId, true);
  }

  resetRuleTraffic(ruleId) {
    this.core.resetRuleTraffic(ruleId);
    getDb()
      .prepare('UPDATE rules SET bytes_in = 0, bytes_out = 0, quota_exceeded = 0, total_connections = 0, updated_at = ? WHERE id = ?')
      .run(Date.now(), Number(ruleId));
  }

  updateRuleLimit(ruleId, limitBytes) {
    return this.core.updateRuleLimit(ruleId, limitBytes);
  }

  flushRuleStats(rt) {
    if (
      rt.bytesIn === rt.lastFlushedIn &&
      rt.bytesOut === rt.lastFlushedOut &&
      rt.totalConnections === rt.lastFlushedConns
    ) {
      return;
    }
    try {
      getDb()
        .prepare('UPDATE rules SET bytes_in = ?, bytes_out = ?, total_connections = ? WHERE id = ?')
        .run(rt.bytesIn, rt.bytesOut, rt.totalConnections, rt.id);
      rt.lastFlushedIn = rt.bytesIn;
      rt.lastFlushedOut = rt.bytesOut;
      rt.lastFlushedConns = rt.totalConnections;
    } catch (err) {
      console.error(`Stats flush error for rule #${rt.id}:`, err.message);
    }
  }

  flushAllStats() {
    for (const rt of this.core.runtimes.values()) {
      this.flushRuleStats(rt);
    }
  }

  suggestFreePort(preferredBase = null, gatewayId = null) {
    const start = Math.max(1024, Math.min(65000, Number(preferredBase || getSetting('port_range_start', '10000'))));
    const end = Math.max(start + 1, Math.min(65535, Number(getSetting('port_range_end', '60000'))));
    const gwId = gatewayId ? Number(gatewayId) : this.getLocalGatewayId();
    const used = gwId
      ? new Set(
          getDb()
            .prepare('SELECT listen_port FROM rules WHERE gateway_id = ?')
            .all(gwId)
            .map((r) => Number(r.listen_port))
        )
      : new Set();
    for (let port = start; port <= end; port++) {
      if (!used.has(port)) return port;
    }
    return 0;
  }

  testTcpTarget(host, port, timeoutMs = 3500) {
    return ForwardCore.testTcpTarget(host, port, timeoutMs);
  }
}

module.exports = new LocalForwarder();
