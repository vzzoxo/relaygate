'use strict';

const { getDb, getSetting } = require('./db');
const { fetchNodeMetrics } = require('./ssh');
const agentHub = require('./agentHub');

let timer = null;
let running = false;

async function checkSingleNode(nodeRow) {
  if (nodeRow.node_type === 'windows' || Number(nodeRow.ssh_port) === 3389) return;
  const db = getDb();
  const gw = db.prepare('SELECT * FROM gateways WHERE id = ?').get(Number(nodeRow.gateway_id));
  // Skip remote nodes whose relay agent is currently offline
  if (gw && !gw.is_local && !agentHub.isGatewayOnline(gw)) return;

  const now = Date.now();
  try {
    const metrics = !gw || gw.is_local
      ? await fetchNodeMetrics(nodeRow)
      : await agentHub.sendRpc(gw.id, 'node.check', { node: agentHub.buildPlainNodeForAgent(nodeRow) }, 15000);
    db.prepare(
      'UPDATE nodes SET status = ?, last_error = ?, last_checked_at = ?, last_metrics_json = ?, updated_at = ? WHERE id = ?'
    ).run('online', '', now, JSON.stringify(metrics), now, nodeRow.id);
  } catch (err) {
    db.prepare(
      'UPDATE nodes SET status = ?, last_error = ?, last_checked_at = ?, updated_at = ? WHERE id = ?'
    ).run('offline', err.message, now, now, nodeRow.id);
  }
}

async function runCycle() {
  if (running) return;
  const intervalMin = Number(getSetting('monitor_interval_min', '5'));
  if (!Number.isFinite(intervalMin) || intervalMin <= 0) return;

  running = true;
  try {
    const nodes = getDb()
      .prepare("SELECT * FROM nodes WHERE node_type != 'windows' AND ssh_port != 3389 ORDER BY id ASC")
      .all();
    // Run with bounded concurrency of 4
    const queue = nodes.slice();
    const workers = Array.from({ length: Math.min(4, queue.length) }, async () => {
      while (queue.length > 0) {
        const next = queue.shift();
        if (next) await checkSingleNode(next);
      }
    });
    await Promise.all(workers);
  } catch (err) {
    console.error('Background monitor cycle error:', err.message);
  } finally {
    running = false;
  }
}

function restartScheduler() {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
  const intervalMin = Number(getSetting('monitor_interval_min', '5'));
  if (!Number.isFinite(intervalMin) || intervalMin <= 0) return;
  const ms = Math.max(60000, Math.min(60 * 60000, intervalMin * 60000));
  timer = setInterval(() => {
    runCycle().catch(() => {});
  }, ms);
  timer.unref();
}

function stopScheduler() {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
}

module.exports = {
  restartScheduler,
  stopScheduler,
};
