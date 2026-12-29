'use strict';

const assert = require('node:assert/strict');
const net = require('node:net');
const dgram = require('node:dgram');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const WebSocket = require('ws');
const { DatabaseSync } = require('node:sqlite');

const ROOT = path.resolve(__dirname, '..');
const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'relaygate-master-'));
const AGENT_TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'relaygate-agent-'));
const PANEL_PORT = 18899;
const BASE_URL = `http://127.0.0.1:${PANEL_PORT}`;
const ADMIN_USER = 'admin';
const ADMIN_PASS = 'TestPass!2026';

let serverProc = null;
let agentProc = null;
let cookie = '';

async function waitForServer(timeoutMs = 8000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${BASE_URL}/api/health`);
      if (res.ok) return;
    } catch (_) {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error('Server did not start in time');
}

async function api(urlPath, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (cookie) headers.Cookie = cookie;
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${BASE_URL}${urlPath}`, {
    method: options.method || 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const setCookie = res.headers.get('set-cookie');
  if (setCookie) cookie = setCookie.split(';')[0];
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch (_) {}
  return { status: res.status, json, text, headers: res.headers };
}

function getFreeTcpPort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
    s.on('error', reject);
  });
}

function getFreeUdpPort() {
  return new Promise((resolve, reject) => {
    const s = dgram.createSocket('udp4');
    s.bind(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
    s.on('error', reject);
  });
}

async function run() {
  console.log('1. Starting isolated pure Master on port', PANEL_PORT);
  serverProc = spawn(process.execPath, [path.join(ROOT, 'src/server.js')], {
    env: {
      ...process.env,
      HOST: '127.0.0.1',
      PORT: String(PANEL_PORT),
      DATA_DIR: TMP_DIR,
      ADMIN_USER,
      ADMIN_PASS,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderrBuf = '';
  serverProc.stderr.on('data', (d) => { stderrBuf += d.toString(); });
  await waitForServer();

  // 2. Auth guard & static assets
  const unauthNodes = await api('/api/nodes');
  assert.equal(unauthNodes.status, 401);
  const htmlText = await (await fetch(`${BASE_URL}/`)).text();
  assert.ok(htmlText.includes('<title>RelayGate</title>'), 'Index HTML should load');
  assert.equal((await fetch(`${BASE_URL}/vendor/xterm/xterm.js`)).status, 200);
  assert.equal((await fetch(`${BASE_URL}/agent-install.sh`)).status, 200);
  assert.equal((await fetch(`${BASE_URL}/api/agent/bundle.tar.gz`)).status, 401);
  console.log('   OK: auth guard, static assets & agent installer endpoints');

  // 3. Login
  assert.equal((await api('/api/auth/login', { method: 'POST', body: { username: ADMIN_USER, password: 'wrong' } })).status, 401);
  const login = await api('/api/auth/login', { method: 'POST', body: { username: ADMIN_USER, password: ADMIN_PASS } });
  assert.equal(login.status, 200);
  assert.equal((await api('/api/auth/me')).json.user.username, ADMIN_USER);
  console.log('   OK: login & session cookie');

  // 4. Pure Master starts with ZERO gateways (no local gateway!)
  const initGws = await api('/api/gateways');
  assert.equal(initGws.status, 200);
  assert.equal(initGws.json.gateways.length, 0, 'Pure Master must start with 0 gateways');

  const noGwNode = await api('/api/nodes', {
    method: 'POST',
    body: { name: 'should-fail', host: '127.0.0.1', nodeType: 'windows', sshPort: 3389 },
  });
  assert.equal(noGwNode.status, 400, 'Adding node without gateway must return 400');
  console.log('   OK: pure Master has no local gateway & guards unassigned nodes');

  // 5. Create remote gateway & connect real Relay Agent
  const gwRes = await api('/api/gateways', {
    method: 'POST',
    body: { name: '转发机-1', region: 'ap-northeast-1', notes: 'E2E Agent' },
  });
  assert.equal(gwRes.status, 201);
  const gwId = gwRes.json.gateway.id;
  const agentToken = gwRes.json.agentToken;
  assert.equal(gwRes.json.gateway.status, 'offline');
  assert.equal((await fetch(`${BASE_URL}/api/agent/bundle.tar.gz`, { headers: { Authorization: `Bearer ${agentToken}` } })).status, 200);

  agentProc = spawn(process.execPath, [path.join(ROOT, 'src/agent.js')], {
    env: { ...process.env, MASTER_URL: BASE_URL, AGENT_TOKEN: agentToken, DATA_DIR: AGENT_TMP_DIR },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let online = false;
  for (let i = 0; i < 40; i++) {
    const gws = await api('/api/gateways');
    if (gws.json.gateways.find((g) => g.id === gwId && g.status === 'online')) { online = true; break; }
    await new Promise((r) => setTimeout(r, 150));
  }
  assert.equal(online, true, 'Relay Agent should connect and come online');
  console.log('   OK: Relay Agent connected over reverse WebSocket');

  // 6. Credentials vault + Node CRUD + AES-256-GCM encryption
  const secretPw = 'SuperSecretNodePw!99';
  const createNode = await api('/api/nodes', {
    method: 'POST',
    body: { name: '目标节点-1', host: '127.0.0.1', gatewayId: gwId, sshPort: 22222, username: 'ubuntu', authType: 'password', password: secretPw, autoCheck: false },
  });
  assert.equal(createNode.status, 201);
  assert.ok(!createNode.text.includes(secretPw));
  const nodeId = createNode.json.node.id;

  const fakeKey = '-----BEGIN OPENSSH PRIVATE KEY-----\nTEST_PRIVATE_KEY_SECRET\n-----END OPENSSH PRIVATE KEY-----';
  const createKeyNode = await api('/api/nodes', {
    method: 'POST',
    body: { name: '私钥节点-2', host: '127.0.0.1', gatewayId: gwId, sshPort: 22223, username: 'ec2-user', authType: 'key', privateKey: fakeKey, autoCheck: false },
  });
  assert.equal(createKeyNode.status, 201);
  assert.ok(!createKeyNode.text.includes('TEST_PRIVATE_KEY_SECRET'));

  const db = new DatabaseSync(path.join(TMP_DIR, 'panel.db'));
  assert.ok(db.prepare('SELECT password_enc FROM nodes WHERE id = ?').get(nodeId).password_enc.startsWith('v1:'));
  assert.ok(db.prepare('SELECT private_key_enc FROM nodes WHERE id = ?').get(createKeyNode.json.node.id).private_key_enc.startsWith('v1:'));
  db.close();

  const credPw = 'SharedRootPass!2026';
  const createCred = await api('/api/credentials', {
    method: 'POST',
    body: { name: '默认 root 密码', username: 'root', authType: 'password', password: credPw, isDefault: true },
  });
  assert.equal(createCred.status, 201);
  const credId = createCred.json.credential.id;
  const nodeFromCred = await api('/api/nodes', {
    method: 'POST',
    body: { name: '复用凭据节点', host: '127.0.0.1', gatewayId: gwId, sshPort: 22224, credentialId: credId, autoCheck: false },
  });
  assert.equal(nodeFromCred.status, 201);
  assert.equal((await api(`/api/credentials/${credId}`, {
    method: 'PUT',
    body: { name: '默认 root 密码', username: 'root', authType: 'password', password: 'NewSharedRootPass!2026', isDefault: true, syncNodes: true },
  })).json.syncedCount, 1);
  await api(`/api/credentials/${credId}`, { method: 'DELETE' });
  assert.equal((await api(`/api/nodes/${nodeFromCred.json.node.id}`)).json.node.hasPassword, true);
  console.log('   OK: nodes CRUD, encryption, credentials vault & sync');

  // 7. TCP forwarding via remote Relay Agent
  const tcpBackendPort = await getFreeTcpPort();
  const tcpListenPort = await getFreeTcpPort();
  const tcpEcho = net.createServer((sock) => sock.on('data', (d) => sock.write(Buffer.concat([Buffer.from('ECHO:'), d]))));
  await new Promise((res) => tcpEcho.listen(tcpBackendPort, '127.0.0.1', res));

  const tcpRuleRes = await api('/api/rules', {
    method: 'POST',
    body: { gatewayId: gwId, nodeId, name: 'TCP 回显测试', protocol: 'tcp', listenHost: '127.0.0.1', listenPort: tcpListenPort, targetHost: '127.0.0.1', targetPort: tcpBackendPort, enabled: true },
  });
  assert.equal(tcpRuleRes.status, 201);
  const tcpRuleId = tcpRuleRes.json.rule.id;

  // Conflict check on same gateway
  assert.equal((await api('/api/rules', {
    method: 'POST',
    body: { gatewayId: gwId, name: '冲突', protocol: 'tcp', listenHost: '127.0.0.1', listenPort: tcpListenPort, targetHost: '127.0.0.1', targetPort: tcpBackendPort },
  })).status, 409);

  await new Promise((r) => setTimeout(r, 350));
  const tcpReply = await new Promise((resolve, reject) => {
    const c = net.connect({ host: '127.0.0.1', port: tcpListenPort });
    c.on('connect', () => c.write('HELLO_RELAYGATE'));
    c.on('data', (d) => { c.end(); resolve(d.toString()); });
    c.on('error', reject);
  });
  assert.equal(tcpReply, 'ECHO:HELLO_RELAYGATE');

  // RPC probe through Agent
  const probe = await api(`/api/rules/${tcpRuleId}/probe`, { method: 'POST' });
  assert.equal(probe.json.ok, true);

  // Stats synced back
  await new Promise((r) => setTimeout(r, 2200));
  const tcpStats = (await api('/api/rules')).json.rules.find((r) => r.id === tcpRuleId);
  assert.equal(tcpStats.status, 'running');
  assert.ok(tcpStats.bytesIn >= 15);
  assert.ok(tcpStats.bytesOut >= 20);

  await api(`/api/rules/${tcpRuleId}/reset-traffic`, { method: 'POST' });
  await new Promise((r) => setTimeout(r, 200));
  assert.equal((await api('/api/rules')).json.rules.find((r) => r.id === tcpRuleId).bytesIn, 0);

  // Toggle off & verify Agent stops listening
  await api(`/api/rules/${tcpRuleId}/toggle`, { method: 'POST', body: { enabled: false } });
  await new Promise((r) => setTimeout(r, 300));
  const stoppedConn = await new Promise((resolve) => {
    const c = net.connect({ host: '127.0.0.1', port: tcpListenPort });
    c.on('connect', () => { c.destroy(); resolve(true); });
    c.on('error', () => resolve(false));
  });
  assert.equal(stoppedConn, false);
  await api(`/api/rules/${tcpRuleId}/toggle`, { method: 'POST', body: { enabled: true } });
  tcpEcho.close();
  console.log('   OK: remote Agent TCP forwarding, RPC probe, traffic stats & hot toggle');

  // 8. UDP forwarding via remote Relay Agent
  const udpBackendPort = await getFreeUdpPort();
  const udpListenPort = await getFreeUdpPort();
  const udpEcho = dgram.createSocket('udp4');
  udpEcho.on('message', (msg, rinfo) => udpEcho.send(Buffer.concat([Buffer.from('UDP:'), msg]), rinfo.port, rinfo.address));
  await new Promise((res) => udpEcho.bind(udpBackendPort, '127.0.0.1', res));

  const udpRuleRes = await api('/api/rules', {
    method: 'POST',
    body: { gatewayId: gwId, nodeId, name: 'UDP 测试', protocol: 'udp', listenHost: '127.0.0.1', listenPort: udpListenPort, targetHost: '127.0.0.1', targetPort: udpBackendPort, enabled: true },
  });
  assert.equal(udpRuleRes.status, 201);
  await new Promise((r) => setTimeout(r, 350));

  const udpReply = await new Promise((resolve, reject) => {
    const c = dgram.createSocket('udp4');
    const timer = setTimeout(() => { c.close(); reject(new Error('UDP timeout')); }, 3000);
    c.on('message', (msg) => { clearTimeout(timer); c.close(); resolve(msg.toString()); });
    c.send(Buffer.from('PING'), udpListenPort, '127.0.0.1');
  });
  assert.equal(udpReply, 'UDP:PING');
  udpEcho.close();
  console.log('   OK: remote Agent UDP forwarding');

  // 8b. Traffic quota limit auto-pause, block re-enable, add-quota & reset-traffic auto-resume
  const quotaBackendPort = await getFreeTcpPort();
  const quotaListenPort = await getFreeTcpPort();
  const quotaEcho = net.createServer((sock) => sock.on('data', (d) => sock.write(d)));
  await new Promise((res) => quotaEcho.listen(quotaBackendPort, '127.0.0.1', res));

  const quotaRuleRes = await api('/api/rules', {
    method: 'POST',
    body: {
      gatewayId: gwId,
      nodeId,
      name: '配额测试规则',
      protocol: 'tcp',
      listenHost: '127.0.0.1',
      listenPort: quotaListenPort,
      targetHost: '127.0.0.1',
      targetPort: quotaBackendPort,
      trafficLimitBytes: 100,
      enabled: true,
    },
  });
  assert.equal(quotaRuleRes.status, 201);
  const quotaRuleId = quotaRuleRes.json.rule.id;
  assert.equal(quotaRuleRes.json.rule.trafficLimitBytes, 100);
  await new Promise((r) => setTimeout(r, 350));

  // Send 60 bytes (echoes 60 bytes -> 120 >= 100 limit)
  await new Promise((resolve) => {
    const c = net.connect({ host: '127.0.0.1', port: quotaListenPort });
    c.on('connect', () => c.write('X'.repeat(60)));
    c.on('data', () => {});
    c.on('close', () => resolve());
    c.on('error', () => resolve());
  });
  await new Promise((r) => setTimeout(r, 500));

  const pausedRule = (await api('/api/rules')).json.rules.find((r) => r.id === quotaRuleId);
  assert.equal(pausedRule.enabled, false, 'Rule must auto-pause after hitting traffic quota');
  assert.equal(pausedRule.quotaExceeded, true);
  assert.equal(pausedRule.status, 'quota_exceeded');

  // Verify port actually stopped accepting connections
  const quotaStillOpen = await new Promise((resolve) => {
    const c = net.connect({ host: '127.0.0.1', port: quotaListenPort });
    c.on('connect', () => { c.destroy(); resolve(true); });
    c.on('error', () => resolve(false));
  });
  assert.equal(quotaStillOpen, false, 'Paused quota rule must stop listening');

  // Trying to manually toggle back on without adding quota or resetting must be blocked
  const blockedToggle = await api(`/api/rules/${quotaRuleId}/toggle`, { method: 'POST', body: { enabled: true } });
  assert.equal(blockedToggle.status, 400);

  // Add quota (+200 bytes -> 300 total) -> must auto-resume!
  const addQuotaRes = await api(`/api/rules/${quotaRuleId}/add-quota`, { method: 'POST', body: { addBytes: 200 } });
  assert.equal(addQuotaRes.status, 200);
  assert.equal(addQuotaRes.json.resumed, true);
  assert.equal(addQuotaRes.json.rule.trafficLimitBytes, 300);
  await new Promise((r) => setTimeout(r, 350));

  // Verify forwarding works again under new quota (send 40 bytes -> +80 bytes = ~200 < 300)
  const afterTopUp = await new Promise((resolve, reject) => {
    const c = net.connect({ host: '127.0.0.1', port: quotaListenPort });
    c.on('connect', () => c.write('Y'.repeat(40)));
    c.on('data', (d) => { c.end(); resolve(d.toString()); });
    c.on('error', reject);
  });
  assert.equal(afterTopUp, 'Y'.repeat(40));

  // Exceed again (send 80 bytes -> +160 bytes > 300)
  await new Promise((resolve) => {
    const c = net.connect({ host: '127.0.0.1', port: quotaListenPort });
    c.on('connect', () => c.write('Z'.repeat(80)));
    c.on('data', () => {});
    c.on('close', () => resolve());
    c.on('error', () => resolve());
  });
  await new Promise((r) => setTimeout(r, 500));
  assert.equal((await api('/api/rules')).json.rules.find((r) => r.id === quotaRuleId).status, 'quota_exceeded');

  // Batch start must skip quota-exceeded rules
  const batchSkip = await api('/api/rules/batch', { method: 'POST', body: { action: 'start', ids: [quotaRuleId] } });
  assert.equal(batchSkip.json.skippedQuota, 1);

  // Reset traffic -> zeroes counter & auto-resumes forwarding
  const resetQuota = await api(`/api/rules/${quotaRuleId}/reset-traffic`, { method: 'POST' });
  assert.equal(resetQuota.status, 200);
  assert.equal(resetQuota.json.resumed, true);
  assert.equal(resetQuota.json.rule.bytesIn, 0);
  assert.equal(resetQuota.json.rule.bytesOut, 0);
  assert.equal(resetQuota.json.rule.quotaExceeded, false);
  await new Promise((r) => setTimeout(r, 350));
  const afterReset = await new Promise((resolve, reject) => {
    const c = net.connect({ host: '127.0.0.1', port: quotaListenPort });
    c.on('connect', () => c.write('OK'));
    c.on('data', (d) => { c.end(); resolve(d.toString()); });
    c.on('error', reject);
  });
  assert.equal(afterReset, 'OK');
  quotaEcho.close();
  console.log('   OK: rule traffic quota auto-pause, toggle guard, add-quota & reset-traffic resume');

  // 9. Windows RDP node + quick-rdp + per-gateway port isolation
  const gw2 = await api('/api/gateways', { method: 'POST', body: { name: '转发机-2', region: 'ap-southeast-1' } });
  assert.equal(gw2.status, 201);
  // Same listenPort on gateway #2 must NOT conflict with gateway #1!
  const samePortOtherGw = await api('/api/rules', {
    method: 'POST',
    body: { gatewayId: gw2.json.gateway.id, name: '同端口跨机', protocol: 'tcp', listenHost: '127.0.0.1', listenPort: tcpListenPort, targetHost: '127.0.0.1', targetPort: tcpBackendPort, enabled: false },
  });
  assert.equal(samePortOtherGw.status, 201, 'Same port on different gateways must be allowed');

  const winNode = await api('/api/nodes', {
    method: 'POST',
    body: { name: 'Win-RDP-1', host: '127.0.0.1', gatewayId: gwId, nodeType: 'windows', sshPort: 3389 },
  });
  assert.equal(winNode.status, 201);
  assert.equal(winNode.json.node.status, 'rdp');
  const qrdp = await api('/api/rules/quick-rdp', { method: 'POST', body: { nodeId: winNode.json.node.id } });
  assert.equal(qrdp.status, 201);
  assert.equal(qrdp.json.rule.protocol, 'both');
  console.log('   OK: Windows RDP node, quick-rdp & cross-gateway port isolation');

  // 9b. Batch host creation & monitor interval setting
  const batchRes = await api('/api/nodes/batch', {
    method: 'POST',
    body: {
      gatewayId: gwId,
      nodeType: 'windows',
      entries: [
        { name: 'batch-win-1', host: '127.0.0.2' },
        { name: '', host: '127.0.0.3' },
        { name: 'bad host', host: 'invalid host/name' },
      ],
    },
  });
  assert.equal(batchRes.status, 201);
  assert.equal(batchRes.json.created, 2);
  assert.equal(batchRes.json.failed.length, 1);

  const monSet = await api('/api/system/settings', { method: 'PUT', body: { monitor_interval_min: '10' } });
  assert.equal(monSet.status, 200);
  assert.equal(monSet.json.settings.monitor_interval_min, '10');
  console.log('   OK: batch host creation & monitor interval setting');

  // 10. Scripts CRUD
  const initScripts = await api('/api/scripts');
  assert.ok(initScripts.json.scripts.length >= 10);
  const cs = await api('/api/scripts', { method: 'POST', body: { name: '测试脚本', command: 'whoami' } });
  assert.equal(cs.status, 201);
  assert.equal((await api(`/api/scripts/${cs.json.script.id}`, { method: 'DELETE' })).status, 200);
  console.log('   OK: built-in SSH scripts & CRUD');

  // 11. WebSocket live snapshot & auth guard
  await new Promise((resolve, reject) => {
    const badWs = new WebSocket(`ws://127.0.0.1:${PANEL_PORT}/ws/live`);
    badWs.on('open', () => reject(new Error('Unauth WS should fail')));
    badWs.on('unexpected-response', (_, res) => { assert.equal(res.statusCode, 401); resolve(); });
    badWs.on('error', () => resolve());
  });
  await new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${PANEL_PORT}/ws/live`, { headers: { Cookie: cookie } });
    const timer = setTimeout(() => { ws.close(); reject(new Error('WS timeout')); }, 4000);
    ws.on('message', (raw) => {
      const msg = JSON.parse(raw.toString());
      if (msg.type === 'snapshot') {
        clearTimeout(timer);
        assert.equal(msg.gateways.length, 2);
        ws.close();
        resolve();
      }
    });
    ws.on('error', (err) => { clearTimeout(timer); reject(err); });
  });
  console.log('   OK: WebSocket live snapshot & auth guard');

  // 12. Overview, safe export & token rotation disconnect
  const overview = await api('/api/system/overview');
  assert.equal(overview.status, 200);
  assert.equal(overview.json.gatewaysSummary.total, 2);
  const exported = await api('/api/system/export');
  assert.ok(!exported.text.includes(secretPw) && !exported.text.includes('TEST_PRIVATE_KEY_SECRET'));

  await api(`/api/gateways/${gwId}/reset-token`, { method: 'POST' });
  await new Promise((r) => setTimeout(r, 300));
  assert.equal((await api('/api/gateways')).json.gateways.find((g) => g.id === gwId).status, 'offline');
  console.log('   OK: overview, safe export & token rotation disconnect');

  console.log('\nALL TESTS PASSED SUCCESSFULLY!');
  if (stderrBuf && !stderrBuf.includes('ExperimentalWarning')) {
    console.warn('Server stderr:', stderrBuf);
  }
}

run()
  .catch((err) => {
    console.error('TEST FAILED:', err);
    process.exitCode = 1;
  })
  .finally(async () => {
    if (agentProc && !agentProc.killed) agentProc.kill('SIGTERM');
    if (serverProc && !serverProc.killed) serverProc.kill('SIGTERM');
    await new Promise((r) => setTimeout(r, 400));
    fs.rmSync(TMP_DIR, { recursive: true, force: true });
    fs.rmSync(AGENT_TMP_DIR, { recursive: true, force: true });
  });
