'use strict';

const os = require('node:os');
const fs = require('node:fs');

let prevCpuTimes = null;
let prevNetSample = null;
let cachedOsName = '';

function getOsPrettyName() {
  if (cachedOsName) return cachedOsName;
  try {
    const content = fs.readFileSync('/etc/os-release', 'utf8');
    const m = content.match(/^PRETTY_NAME=(?:"([^"]+)"|'([^']+)'|(.+))$/m);
    if (m) {
      cachedOsName = (m[1] || m[2] || m[3] || '').trim();
      return cachedOsName;
    }
  } catch (_) {}
  cachedOsName = `${os.type()} ${os.release()}`;
  return cachedOsName;
}

function sampleNetworkStats() {
  try {
    const raw = fs.readFileSync('/proc/net/dev', 'utf8');
    let rxBytes = 0;
    let txBytes = 0;
    for (const line of raw.split('\n').slice(2)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('lo:')) continue;
      const parts = trimmed.split(':');
      if (parts.length < 2) continue;
      const iface = parts[0].trim();
      if (/^(docker|br-|veth|virbr|tun|tap)/i.test(iface)) continue;
      const cols = parts[1].trim().split(/\s+/);
      rxBytes += Number(cols[0]) || 0;
      txBytes += Number(cols[8]) || 0;
    }
    const now = Date.now();
    let rxSpeed = 0;
    let txSpeed = 0;
    if (prevNetSample && now > prevNetSample.at) {
      const dt = (now - prevNetSample.at) / 1000;
      if (dt >= 0.4 && rxBytes >= prevNetSample.rxBytes && txBytes >= prevNetSample.txBytes) {
        rxSpeed = Math.round((rxBytes - prevNetSample.rxBytes) / dt);
        txSpeed = Math.round((txBytes - prevNetSample.txBytes) / dt);
      }
    }
    prevNetSample = { rxBytes, txBytes, at: now };
    return { rxBytes, txBytes, rxSpeed, txSpeed };
  } catch {
    return null;
  }
}

function sampleMemDetail() {
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  let usedMem = Math.max(0, totalMem - freeMem);
  let availMem = freeMem;
  let swapTotal = 0;
  let swapUsed = 0;
  try {
    const meminfo = fs.readFileSync('/proc/meminfo', 'utf8');
    const getKb = (k) => {
      const m = meminfo.match(new RegExp(`^${k}:\\s+(\\d+)`, 'm'));
      return m ? Number(m[1]) * 1024 : 0;
    };
    const mt = getKb('MemTotal');
    const ma = getKb('MemAvailable');
    if (mt > 0 && ma > 0) {
      availMem = ma;
      usedMem = Math.max(0, mt - ma);
    }
    swapTotal = getKb('SwapTotal');
    const swapFree = getKb('SwapFree');
    swapUsed = Math.max(0, swapTotal - swapFree);
  } catch (_) {}
  const percent = totalMem > 0 ? Math.round((usedMem / totalMem) * 1000) / 10 : 0;
  return { total: totalMem, used: usedMem, free: availMem, percent, swapTotal, swapUsed };
}

function sampleCpuPercent() {
  const cpus = os.cpus();
  let idle = 0;
  let total = 0;
  for (const cpu of cpus) {
    const t = cpu.times;
    idle += t.idle;
    total += t.user + t.nice + t.sys + t.idle + t.irq;
  }
  if (!prevCpuTimes) {
    prevCpuTimes = { idle, total };
    return null;
  }
  const diffIdle = idle - prevCpuTimes.idle;
  const diffTotal = total - prevCpuTimes.total;
  prevCpuTimes = { idle, total };
  if (diffTotal <= 0) return 0;
  return Math.round(((diffTotal - diffIdle) / diffTotal) * 1000) / 10;
}

function getRootDiskUsage() {
  try {
    const stat = fs.statfsSync('/');
    const total = Number(stat.blocks) * Number(stat.bsize);
    const free = Number(stat.bavail) * Number(stat.bsize);
    const used = Math.max(0, total - free);
    const percent = total > 0 ? Math.round((used / total) * 1000) / 10 : 0;
    return { total, used, free, percent };
  } catch {
    return { total: 0, used: 0, free: 0, percent: 0 };
  }
}

function getLocalIps() {
  const ifaces = os.networkInterfaces();
  const ips = [];
  for (const [name, list] of Object.entries(ifaces)) {
    for (const item of list || []) {
      if (!item.internal && item.family === 'IPv4') {
        ips.push({ iface: name, address: item.address });
      }
    }
  }
  return ips;
}

let cachedPublicIp = { ip: '', fetchedAt: 0 };

function fetchUrlText(url, timeoutMs = 2000) {
  return new Promise((resolve) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    fetch(url, { signal: controller.signal })
      .then((res) => (res.ok ? res.text() : ''))
      .then((txt) => resolve(txt.trim()))
      .catch(() => resolve(''))
      .finally(() => clearTimeout(timer));
  });
}

async function detectPublicIp(force = false) {
  if (!force && cachedPublicIp.ip && Date.now() - cachedPublicIp.fetchedAt < 10 * 60 * 1000) {
    return cachedPublicIp.ip;
  }
  // Try AWS EC2 IMDSv2 first (fast on EC2, fails fast elsewhere)
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1000);
    const tokenRes = await fetch('http://169.254.169.254/latest/api/token', {
      method: 'PUT',
      headers: { 'X-aws-ec2-metadata-token-ttl-seconds': '60' },
      signal: controller.signal,
    }).finally(() => clearTimeout(timer));
    if (tokenRes.ok) {
      const token = await tokenRes.text();
      const ipCtrl = new AbortController();
      const ipTimer = setTimeout(() => ipCtrl.abort(), 1000);
      const ipRes = await fetch('http://169.254.169.254/latest/meta-data/public-ipv4', {
        headers: { 'X-aws-ec2-metadata-token': token },
        signal: ipCtrl.signal,
      }).finally(() => clearTimeout(ipTimer));
      if (ipRes.ok) {
        const ip = (await ipRes.text()).trim();
        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
          cachedPublicIp = { ip, fetchedAt: Date.now() };
          return ip;
        }
      }
    }
  } catch (_) {}

  // Fallback public IP echo services
  const candidates = ['https://checkip.amazonaws.com', 'https://api.ipify.org'];
  for (const url of candidates) {
    const ip = await fetchUrlText(url, 2000);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
      cachedPublicIp = { ip, fetchedAt: Date.now() };
      return ip;
    }
  }
  return cachedPublicIp.ip || '';
}

function getHostMetrics() {
  const mem = sampleMemDetail();
  const cpuPercent = sampleCpuPercent();
  const load = os.loadavg().map((n) => Math.round(n * 100) / 100);
  const disk = getRootDiskUsage();
  const net = sampleNetworkStats();

  return {
    hostname: os.hostname(),
    os: getOsPrettyName(),
    platform: `${os.type()} ${os.release()}`,
    arch: os.arch(),
    cpus: os.cpus().length,
    cpuPercent: cpuPercent !== null ? cpuPercent : Math.min(100, Math.round((load[0] / Math.max(1, os.cpus().length)) * 1000) / 10),
    loadAvg: load,
    mem,
    disk,
    net,
    uptimeSec: Math.floor(os.uptime()),
    nodeVersion: process.version,
    localIps: getLocalIps(),
  };
}

// Prime CPU & network baselines
sampleCpuPercent();
sampleNetworkStats();

module.exports = {
  getHostMetrics,
  detectPublicIp,
};
