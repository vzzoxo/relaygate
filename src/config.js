'use strict';

const path = require('node:path');
const fs = require('node:fs');

const ROOT_DIR = path.resolve(__dirname, '..');
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(ROOT_DIR, 'data'));

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
}

module.exports = {
  ROOT_DIR,
  DATA_DIR,
  DB_PATH: path.join(DATA_DIR, 'panel.db'),
  MASTER_KEY_PATH: path.join(DATA_DIR, '.master.key'),
  INIT_CRED_PATH: path.join(DATA_DIR, 'init-credentials.txt'),
  HOST: process.env.HOST || '0.0.0.0',
  PORT: Number(process.env.PORT || 8899),
  PUBLIC_URL: (process.env.PUBLIC_URL || '').trim().replace(/\/+$/, ''),
  AGENT_VERSION: '2.2.0',
  SESSION_COOKIE: 'relaygate_sid',
  SESSION_TTL_MS: Number(process.env.SESSION_TTL_HOURS || 168) * 3600 * 1000, // default 7 days
  UDP_SESSION_TIMEOUT_MS: Number(process.env.UDP_TIMEOUT_SEC || 120) * 1000,
  TRAFFIC_FLUSH_INTERVAL_MS: 15000,
  TRUST_PROXY: process.env.TRUST_PROXY === '1' || process.env.TRUST_PROXY === 'true',
  MAX_UDP_SESSIONS: Math.max(50, Number(process.env.MAX_UDP_SESSIONS || 2000)),
  MAX_TCP_CONNECTIONS: Math.max(50, Number(process.env.MAX_TCP_CONNECTIONS || 1000)),
  isBlockedMetadataHost(host) {
    const h = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
    return h === '169.254.169.254' || h === '169.254.170.2' || h === 'fd00:ec2::254' || h === 'metadata.google.internal';
  },
};
