(() => {
  'use strict';

  const state = {
    user: null,
    activeTab: 'overview',
    publicHost: '',
    masterUrl: '',
    panelPort: 8899,
    settings: {},
    host: null,
    gateways: [],
    gatewaysSummary: { total: 0, online: 0, offline: 0 },
    nodes: [],
    rules: [],
    credentials: [],
    scripts: [],
    exposedPorts: { tcp: [], udp: [], byGateway: [] },
    forwardSummary: { totalRules: 0, activeRules: 0, errorRules: 0, quotaExceededRules: 0, activeConnections: 0, totalBytesIn: 0, totalBytesOut: 0, totalSpeedIn: 0, totalSpeedOut: 0, totalConnections: 0 },
    liveWs: null,
    sshWs: null,
    term: null,
    fitAddon: null,
    sshNodeId: null,
    scanNodeId: null,
    scanPortsCache: [],
    collapsedNodeGroups: new Set(JSON.parse(localStorage.getItem('rg_collapsed_node_gws') || '[]')),
    collapsedRuleGroups: new Set(JSON.parse(localStorage.getItem('rg_collapsed_rule_gws') || '[]')),
    expandedTopoGws: new Set(),
    lastTopoSignature: '',
    nodeType: 'linux',
    nodeTypeFilter: '',
    nodeAuthType: 'password',
    credAuthType: 'password',
    confirmCallback: null,
    pointerDownInRules: false,
  };

  // [Title, Subtitle, Contextual Topbar Button Label]
  const TAB_META = {
    overview: ['总览', '全网中继状态与转发链路汇总', '+ 接入中继'],
    gateways: ['中继节点', '反向加密接入的公网中转节点', '+ 接入中继'],
    nodes: ['目标主机', '公网或内网 Linux / Windows 目标主机', '+ 添加主机'],
    rules: ['转发规则', 'TCP / UDP 流量转发策略与实时统计', '+ 新建规则'],
    credentials: ['凭据管理', 'AES-256-GCM 加密的共享 SSH 凭据模板', '+ 新建凭据'],
    scripts: ['命令模板', 'Web SSH 终端可复用的运维命令集', '+ 新建模板'],
    logs: ['审计日志', '控制平面关键操作记录', '刷新日志'],
    settings: ['系统设置', '控制平面参数与访问安全配置', ''],
  };

  const ACTION_LABELS = {
    'auth.login': '登录',
    'auth.login_failed': '登录失败',
    'auth.logout': '登出',
    'auth.password_updated': '更新管理员凭据',
    'auth.revoke_other_sessions': '注销其他会话',
    'gateway.create': '接入中继',
    'gateway.update': '更新中继',
    'gateway.delete': '删除中继',
    'gateway.reset_token': '轮换 Token',
    'gateway.online': '中继上线',
    'node.create': '添加主机',
    'node.batch_create': '批量添加主机',
    'node.update': '更新主机',
    'node.delete': '删除主机',
    'node.scan_ports': '扫描端口',
    'rule.create': '创建规则',
    'rule.quick_ssh': '创建 SSH 转发',
    'rule.quick_rdp': '创建 RDP 转发',
    'rule.update': '更新规则',
    'rule.start': '启用规则',
    'rule.stop': '停用规则',
    'rule.restart': '重载规则',
    'rule.quota_exceeded': '超额暂停',
    'rule.add_quota': '追加流量配额',
    'rule.reset_traffic': '重置流量',
    'rule.batch_start': '批量启用',
    'rule.batch_stop': '批量停用',
    'rule.delete': '删除规则',
    'system.settings_updated': '更新配置',
    'credential.create': '创建凭据',
    'credential.update': '更新凭据',
    'credential.set_default': '设为默认凭据',
    'credential.delete': '删除凭据',
    'script.create': '创建模板',
    'script.update': '更新模板',
    'script.delete': '删除模板',
    'ssh.open': '打开 Web SSH',
  };

  const ICONS = {
    copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
    probe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>',
    quota: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 2a10 10 0 1 0 10 10"/><path d="M12 12l4-4"/><path d="M12 2v10h10"/></svg>',
    reset: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/></svg>',
    restart: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/></svg>',
    edit: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg>',
    trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>',
    relay: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8"/><path d="M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>',
    linux: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>',
    windows: '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M3 5.5l7.5-1.1v7.2H3V5.5zm0 13l7.5 1.1v-7.1H3v6zm8.4 1.2L21 21v-8.5h-9.6v7.2zm0-15.4v7.3H21V3l-9.6 1.3z"/></svg>',
    key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>',
    eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>',
    eyeOff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><path d="M14.12 14.12a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>',
  };

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function truncate(str, maxLen = 16) {
    const s = String(str ?? '');
    return s.length > maxLen ? `${s.slice(0, maxLen - 1)}…` : s;
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) return `${n} B`;
    const units = ['KB', 'MB', 'GB', 'TB', 'PB'];
    let v = n;
    let i = -1;
    do { v /= 1024; i += 1; } while (v >= 1024 && i < units.length - 1);
    return `${v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)} ${units[i]}`;
  }

  function formatUptime(sec) {
    const s = Math.floor(Number(sec || 0));
    if (s <= 0) return '-';
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m`;
  }

  function formatSpeed(bps) {
    const n = Number(bps || 0);
    if (n <= 0) return '0 B/s';
    return `${formatBytes(n)}/s`;
  }

  function saveCollapsedGroups() {
    localStorage.setItem('rg_collapsed_node_gws', JSON.stringify(Array.from(state.collapsedNodeGroups)));
    localStorage.setItem('rg_collapsed_rule_gws', JSON.stringify(Array.from(state.collapsedRuleGroups)));
  }

  function parseBatchHostsText(text) {
    const out = [];
    for (const raw of String(text || '').split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      const parts = line.split(/[\s,，\t]+/).filter(Boolean);
      if (parts.length === 1) {
        out.push({ name: '', host: parts[0] });
      } else {
        out.push({ name: parts[0], host: parts[1] });
      }
    }
    return out;
  }
  function formatTime(ts) {
    if (!ts) return '-';
    const d = new Date(Number(ts));
    const pad = (x) => String(x).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function ringTone(pct, defaultCls = '') {
    if (pct >= 85) return 'danger';
    if (pct >= 65) return 'warn';
    return defaultCls;
  }
  function setRing(ringId, pctId, pct, defaultCls = '') {
    const ring = $(ringId);
    const label = $(pctId);
    const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
    if (ring) {
      const C = 213.63;
      ring.style.strokeDashoffset = String(C - (C * clamped) / 100);
      const tone = ringTone(clamped, defaultCls);
      ring.setAttribute('class', tone ? `ring-fill ${tone}` : 'ring-fill');
    }
    if (label) label.textContent = `${Math.round(clamped)}%`;
  }
  function renderMiniGauge(label, pct, sub, title, defaultCls = '') {
    const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
    const tone = ringTone(clamped, defaultCls);
    return `
      <div class="probe-gauge">
        <div class="probe-ring-row">
          <div class="mini-donut ${tone}" style="--pct:${clamped}"></div>
          <div class="probe-ring-meta">
            <strong>${clamped}%</strong>
            <span>${label}</span>
          </div>
        </div>
        <div class="probe-gauge-sub" title="${esc(title)}">${sub}</div>
      </div>
    `;
  }

  function toast(message, type = 'info', duration = 3000) {
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = message;
    $('toast-container').appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transition = 'opacity 0.2s';
      setTimeout(() => el.remove(), 220);
    }, duration);
  }

  async function copyText(text, label = '已复制') {
    try {
      await navigator.clipboard.writeText(text);
      toast(label, 'success');
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      toast(label, 'success');
    }
  }

  async function api(url, options = {}) {
    const opts = {
      method: options.method || 'GET',
      headers: { ...(options.headers || {}) },
      credentials: 'same-origin',
    };
    if (options.body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(options.body);
    }
    const res = await fetch(url, opts);
    let data = {};
    try { data = await res.json(); } catch (_) {}
    if (res.status === 401 && !url.startsWith('/api/auth/')) {
      showLogin();
      throw new Error(data.error || '会话已过期，请重新登录');
    }
    if (!res.ok) throw new Error(data.error || `请求失败 (${res.status})`);
    return data;
  }

  function openModal(id) {
    const el = $(id);
    resetPasswordVisibility(el);
    el.classList.remove('hidden');
  }
  function closeModal(id) {
    const el = $(id);
    el.classList.add('hidden');
    resetPasswordVisibility(el);
  }

  function resetPasswordVisibility(scope) {
    if (!scope) return;
    scope.querySelectorAll('.pw-field-wrap').forEach((wrap) => {
      const inp = wrap.querySelector('input');
      const btn = wrap.querySelector('.pw-toggle-btn');
      if (inp && inp.type === 'text' && inp.dataset.pwEnhanced === '1') inp.type = 'password';
      if (btn) {
        btn.innerHTML = ICONS.eye;
        btn.classList.remove('is-visible');
        btn.title = '显示密码';
      }
    });
  }

  function enhancePasswordInputs() {
    document.querySelectorAll('input[type="password"]').forEach((inp) => {
      if (inp.dataset.pwEnhanced === '1') return;
      inp.dataset.pwEnhanced = '1';
      const wrap = document.createElement('div');
      wrap.className = 'pw-field-wrap';
      inp.parentNode.insertBefore(wrap, inp);
      wrap.appendChild(inp);

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'pw-toggle-btn';
      btn.innerHTML = ICONS.eye;
      btn.title = '显示密码';
      btn.setAttribute('aria-label', '显示密码');
      btn.addEventListener('click', () => {
        const show = inp.type === 'password';
        inp.type = show ? 'text' : 'password';
        btn.innerHTML = show ? ICONS.eyeOff : ICONS.eye;
        btn.classList.toggle('is-visible', show);
        btn.title = show ? '隐藏密码' : '显示密码';
        inp.focus();
      });
      wrap.appendChild(btn);
    });
  }

  function confirmAction(title, message, onOk) {
    $('confirm-title').textContent = title;
    $('confirm-message').textContent = message;
    state.confirmCallback = onOk;
    openModal('confirm-modal');
  }

  function effectivePublicHost() {
    return state.settings.public_host || state.publicHost || window.location.hostname || '';
  }

  function gatewayPublicHost(gwId) {
    const gw = state.gateways.find((g) => g.id === Number(gwId));
    return gw?.publicHost || effectivePublicHost();
  }

  function defaultGatewayId() {
    const remote = state.gateways.find((g) => !g.isLocal);
    return remote ? remote.id : (state.gateways[0]?.id || null);
  }

  // Theme
  function applyThemeMeta(theme) {
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', theme === 'light' ? '#f1f5f9' : '#06090f');
  }
  function initTheme() {
    const theme = localStorage.getItem('relaygate_theme') || 'dark';
    document.documentElement.setAttribute('data-theme', theme);
    applyThemeMeta(theme);
  }
  function toggleTheme() {
    const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('relaygate_theme', next);
    applyThemeMeta(next);
  }

  // Auth Views
  function showLogin() {
    closeLiveWs();
    closeWebSSH();
    $('app-view').classList.add('hidden');
    $('login-view').classList.remove('hidden');
    $('login-password').value = '';
    $('login-error').classList.add('hidden');
  }

  function getInitialTab() {
    const hashTab = (window.location.hash || '').replace(/^#/, '').trim();
    if (hashTab && TAB_META[hashTab]) return hashTab;
    const saved = localStorage.getItem('relaygate_active_tab') || '';
    if (saved && TAB_META[saved]) return saved;
    return 'overview';
  }

  async function showApp(user, hasInitCredFile = false) {
    state.user = user;
    $('current-username').textContent = user.username;
    $('user-avatar').textContent = (user.username || 'A').slice(0, 1).toUpperCase();
    $('pw-username').value = user.username;
    $('init-cred-banner').classList.toggle('hidden', !hasInitCredFile);
    $('login-view').classList.add('hidden');
    $('app-view').classList.remove('hidden');
    const initialTab = getInitialTab();
    switchTab(initialTab, { updateHistory: 'replace', skipFetch: true });
    await Promise.all([loadOverview(), loadGateways(), loadNodes(), loadRules(), loadCredentials(), loadScripts()]);
    if (initialTab === 'logs') loadLogs();
    if (initialTab === 'settings') { loadSettings(); loadSessions(); }
    if (initialTab === 'nodes') renderNodes();
    renderTopology();
    connectLiveWs();
  }

  async function checkAuth() {
    let data;
    try { data = await api('/api/auth/me'); } catch { showLogin(); return; }
    if (!data || !data.authenticated) { showLogin(); return; }
    try {
      await showApp(data.user, data.hasInitCredFile);
    } catch (err) {
      console.error('Failed to render app view:', err);
      toast(`界面初始化失败：${err.message}`, 'error', 6000);
    }
  }

  function updateTopbarButton() {
    const meta = TAB_META[state.activeTab];
    const btn = $('topbar-primary-btn');
    if (!btn || !meta) return;
    if (!meta[2]) {
      btn.classList.add('hidden');
    } else {
      btn.classList.remove('hidden');
      btn.textContent = meta[2];
    }
  }

  function switchTab(tab, opts = {}) {
    if (!TAB_META[tab]) return;
    const { updateHistory = 'push', skipFetch = false } = opts;
    state.activeTab = tab;
    localStorage.setItem('relaygate_active_tab', tab);
    const targetHash = `#${tab}`;
    if (updateHistory === 'push' && window.location.hash !== targetHash) {
      history.pushState(null, '', targetHash);
    } else if (updateHistory === 'replace' && window.location.hash !== targetHash) {
      history.replaceState(null, '', targetHash);
    }
    document.querySelectorAll('.nav-item').forEach((el) => el.classList.toggle('active', el.dataset.tab === tab));
    document.querySelectorAll('.mbn-item[data-mbn-tab]').forEach((el) => el.classList.toggle('active', el.dataset.mbnTab === tab));
    const moreBtn = $('mbn-more-btn');
    if (moreBtn) moreBtn.classList.toggle('active', ['credentials', 'scripts', 'logs', 'settings'].includes(tab));
    document.querySelectorAll('.tab-pane').forEach((el) => el.classList.toggle('active', el.id === `tab-${tab}`));
    $('page-title').textContent = TAB_META[tab][0];
    $('page-subtitle').textContent = TAB_META[tab][1];
    updateTopbarButton();
    $('sidebar').classList.remove('open');
    $('sidebar-backdrop').classList.add('hidden');

    if (skipFetch) return;
    if (tab === 'logs') loadLogs();
    if (tab === 'gateways') loadGateways();
    if (tab === 'nodes') renderNodes();
    if (tab === 'credentials') loadCredentials();
    if (tab === 'scripts') loadScripts();
    if (tab === 'settings') { loadSettings(); loadSessions(); }
    if (tab === 'overview') renderTopology();
  }

  // Data loaders
  async function loadOverview() {
    const data = await api('/api/system/overview');
    state.host = data.host;
    state.panelPort = data.panelPort;
    state.publicHost = data.publicHost || '';
    state.masterUrl = data.masterUrl || '';
    state.settings = data.settings || {};
    state.gateways = data.gateways || [];
    state.gatewaysSummary = data.gatewaysSummary || { total: 0, online: 0, offline: 0 };
    state.forwardSummary = data.forwardSummary;
    state.exposedPorts = data.exposedPorts;

    const panelName = state.settings.panel_name || 'RelayGate';
    $('sidebar-panel-name').textContent = panelName;
    document.title = panelName;
    $('nav-gateways-badge').textContent = state.gateways.length;
    renderGatewaySelectOptions();
    renderOverview();
  }

  async function loadGateways() {
    const data = await api('/api/gateways');
    state.gateways = data.gateways || [];
    state.masterUrl = data.masterUrl || state.masterUrl;
    $('nav-gateways-badge').textContent = state.gateways.length;
    renderGatewaySelectOptions();
    renderGateways();
    renderOverviewKpis();
    renderTopology();
  }

  async function loadNodes() {
    const data = await api('/api/nodes');
    state.nodes = data.nodes || [];
    $('nav-nodes-badge').textContent = state.nodes.length;
    renderNodeFilterOptions();
    renderNodes();
    renderOverviewKpis();
    renderTopology();
  }

  async function loadRules() {
    const data = await api('/api/rules');
    state.rules = data.rules || [];
    state.exposedPorts = data.exposedPorts || { tcp: [], udp: [], byGateway: [] };
    $('nav-rules-badge').textContent = state.rules.length;
    renderRules();
    renderNodes();
    renderSgPorts();
    renderTopology();
  }

  async function loadCredentials() {
    const data = await api('/api/credentials');
    state.credentials = data.credentials || [];
    $('nav-creds-badge').textContent = state.credentials.length;
    renderCredentials();
    renderNodeCredentialOptions();
  }

  async function loadScripts() {
    const data = await api('/api/scripts');
    state.scripts = data.scripts || [];
    $('nav-scripts-badge').textContent = state.scripts.length;
    renderScriptCategoryOptions();
    renderScripts();
    renderDrawerScripts();
  }

  async function loadLogs() {
    const data = await api('/api/system/audit-logs');
    const logs = data.logs || [];
    const tbody = $('logs-tbody');
    if (!logs.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">暂无审计记录</td></tr>';
      return;
    }
    tbody.innerHTML = logs.map((l) => `
      <tr>
        <td class="mono tabular">${esc(formatTime(l.created_at))}</td>
        <td><span class="badge">${esc(ACTION_LABELS[l.action] || l.action)}</span></td>
        <td>${esc(l.target || '-')}</td>
        <td class="muted-text">${esc(l.detail || '-')}</td>
        <td class="mono">${esc(l.username || '-')} <span class="muted-inline">${esc(l.ip || '')}</span></td>
      </tr>
    `).join('');
  }

  async function loadSettings() {
    const data = await api('/api/system/settings');
    state.settings = data.settings || {};
    $('set-panel-name').value = state.settings.panel_name || '';
    $('set-public-host').value = state.settings.public_host || '';
    $('set-port-start').value = state.settings.port_range_start || '10000';
    $('set-port-end').value = state.settings.port_range_end || '60000';
    $('set-monitor-interval').value = state.settings.monitor_interval_min ?? '5';
  }

  async function loadSessions() {
    const data = await api('/api/auth/sessions');
    const list = data.sessions || [];
    $('sessions-tbody').innerHTML = list.map((s) => `
      <tr>
        <td>${s.current ? '<span class="badge badge-online">当前</span>' : '<span class="badge">其他</span>'}</td>
        <td class="mono">${esc(s.ip || '-')}</td>
        <td class="muted-text" style="max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(s.userAgent)}">${esc(s.userAgent || '-')}</td>
        <td class="mono tabular">${esc(formatTime(s.createdAt))}</td>
        <td class="mono tabular">${esc(formatTime(s.expiresAt))}</td>
      </tr>
    `).join('');
  }

  // Live WebSocket
  function connectLiveWs() {
    closeLiveWs();
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/live`);
    state.liveWs = ws;

    ws.onopen = () => {
      $('ws-dot').className = 'status-dot online';
      $('ws-label').textContent = '实时同步';
    };
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'snapshot') {
          state.host = msg.host;
          if (msg.gateways) {
            state.gateways = msg.gateways;
            state.gatewaysSummary = msg.gatewaysSummary || state.gatewaysSummary;
            $('nav-gateways-badge').textContent = state.gateways.length;
          }
          state.forwardSummary = msg.forwardSummary;
          state.exposedPorts = msg.exposedPorts;
          const prevRuleSig = (state.rules || []).map((r) => `${r.id}:${r.nodeId}:${r.gatewayId}:${r.status}:${r.listenPort}:${r.targetHost}:${r.targetPort}:${r.bytesIn}:${r.bytesOut}:${r.speedIn}:${r.speedOut}:${r.activeConnections}`).join('|');
          state.rules = msg.rules || [];
          const nextRuleSig = state.rules.map((r) => `${r.id}:${r.nodeId}:${r.gatewayId}:${r.status}:${r.listenPort}:${r.targetHost}:${r.targetPort}:${r.bytesIn}:${r.bytesOut}:${r.speedIn}:${r.speedOut}:${r.activeConnections}`).join('|');
          $('nav-rules-badge').textContent = state.rules.length;
          renderOverview();
          if (state.activeTab === 'overview') renderTopology();
          if (state.activeTab === 'gateways') renderGateways();
          if (state.activeTab === 'nodes' && prevRuleSig !== nextRuleSig) renderNodes();
          if (state.activeTab === 'rules' && !state.pointerDownInRules) renderRules();
        }
      } catch (_) {}
    };
    ws.onclose = () => {
      if (state.liveWs !== ws) return;
      $('ws-dot').className = 'status-dot warn';
      $('ws-label').textContent = '重连中';
      setTimeout(() => { if (state.user) connectLiveWs(); }, 3000);
    };
  }

  function closeLiveWs() {
    if (state.liveWs) {
      const ws = state.liveWs;
      state.liveWs = null;
      try { ws.close(); } catch (_) {}
    }
  }

  // Professional 3-Column Network Topology SVG
  function renderTopology() {
    const box = $('topology-container');
    if (!box) return;

    const gws = state.gateways;
    const masterLabel = state.masterUrl
      ? state.masterUrl.replace(/^https?:\/\//, '')
      : (effectivePublicHost() || 'Control Plane');

    if (!gws.length) {
      if (state.lastTopoSignature === `empty:${masterLabel}`) return;
      state.lastTopoSignature = `empty:${masterLabel}`;
      box.innerHTML = `
        <div class="topo-empty-state">
          <span>控制平面 <code>${esc(masterLabel)}</code> 已就绪，尚未接入中继节点。</span>
          <button class="btn btn-primary btn-xs" id="topo-add-gw">+ 接入中继</button>
        </div>
      `;
      const b = $('topo-add-gw');
      if (b) b.addEventListener('click', () => openGwModal());
      return;
    }

    const TOPO_AUTO_LIMIT = 6;
    const gwSlots = gws.map((gw) => {
      const allChildren = state.nodes.filter((n) => Number(n.gatewayId) === Number(gw.id));
      // Sort running/offline hosts first so auto-truncated view highlights the most important nodes
      const sorted = allChildren.slice().sort((a, b) => {
        const score = (n) => {
          const rs = state.rules.filter((r) => r.nodeId === n.id || (Number(r.gatewayId) === Number(gw.id) && r.targetHost === n.host));
          const hasRun = rs.some((r) => r.status === 'running');
          if (hasRun) return 0;
          if (n.status === 'offline') return 1;
          return 2;
        };
        return score(a) - score(b) || a.id - b.id;
      });
      const expanded = state.expandedTopoGws.has(Number(gw.id));
      const needsToggle = sorted.length > TOPO_AUTO_LIMIT;
      const visibleChildren = needsToggle && !expanded ? sorted.slice(0, TOPO_AUTO_LIMIT) : sorted;
      const hiddenCount = Math.max(0, sorted.length - visibleChildren.length);
      const extraRow = needsToggle ? 1 : 0;
      return { gw, allChildren: sorted, children: visibleChildren, hiddenCount, needsToggle, expanded, rows: Math.max(1, visibleChildren.length + extraRow) };
    });

    // Skip rebuilding DOM when topology structure/states/rules haven't changed (prevents 2s animation flicker & lost clicks)
    const sig = JSON.stringify([
      masterLabel,
      gwSlots.map((s) => [
        s.gw.id, s.gw.name, s.gw.status, s.gw.publicHost, s.gw.localIp, s.gw.activeRuleCount, s.gw.ruleCount,
        s.expanded, s.hiddenCount,
        s.children.map((n) => {
          const nrs = state.rules.filter((r) => r.nodeId === n.id || (Number(r.gatewayId) === Number(s.gw.id) && r.targetHost === n.host));
          const run = nrs.filter((r) => r.status === 'running').map((r) => `${r.listenPort}>${r.targetPort}`);
          return [n.id, n.name, n.host, n.sshPort, n.nodeType, n.status, nrs.length, run];
        }),
      ]),
    ]);
    if (sig === state.lastTopoSignature) return;
    state.lastTopoSignature = sig;

    const totalRows = gwSlots.reduce((acc, s) => acc + s.rows, 0);
    const headerH = 26;
    const rowH = 62;
    const gapH = 16;
    const padBottom = 14;
    const svgH = Math.max(196, headerH + totalRows * rowH + Math.max(0, gwSlots.length - 1) * gapH + padBottom);
    const bodyTop = headerH + 6;
    const masterCy = bodyTop + (svgH - bodyTop - padBottom) / 2;

    const svgW = 920;
    const masterX = 12, masterW = 192;
    const gwX = 296, gwW = 212;
    const nodeX = 648, nodeW = 258;

    const edges = [];
    const nodesSvg = [];
    let curY = bodyTop;

    for (const slot of gwSlots) {
      const gw = slot.gw;
      const blockH = slot.rows * rowH;
      const gwCy = curY + blockH / 2;
      const gwOnline = gw.status === 'online';

      // Master -> Relay cubic bezier edge
      const mx1 = masterX + masterW;
      const mx2 = gwX;
      const mc1 = mx1 + 46;
      const mc2 = mx2 - 46;
      const mPath = `M ${mx1} ${masterCy} C ${mc1} ${masterCy}, ${mc2} ${gwCy}, ${mx2} ${gwCy}`;
      edges.push(`<path class="topo-edge ${gwOnline ? (gw.activeRuleCount > 0 ? 'active' : '') : 'err'}" d="${mPath}" />`);
      if (gwOnline && gw.activeRuleCount > 0) {
        edges.push(`<path class="topo-edge flow" d="${mPath}" />`);
      }

      // Relay card
      const gDot = gwOnline ? '#10b981' : '#f43f5e';
      const gIp = gw.publicHost || gw.localIp || (gwOnline ? 'WSS 已连接' : '待接入');
      nodesSvg.push(`
        <g class="topo-node" data-action="gw-view-nodes" data-id="${gw.id}">
          <rect class="topo-box ${gwOnline ? '' : 'relay-offline'}" x="${gwX}" y="${gwCy - 26}" width="${gwW}" height="52" rx="9" />
          <circle cx="${gwX + 16}" cy="${gwCy - 7}" r="3.5" fill="${gDot}" />
          <text class="topo-name" x="${gwX + 26}" y="${gwCy - 3}">${esc(truncate(gw.name, 16))}</text>
          <text class="topo-meta" x="${gwX + 16}" y="${gwCy + 14}">${esc(truncate(gIp, 20))}</text>
          <text class="topo-meta" x="${gwX + gwW - 14}" y="${gwCy + 14}" text-anchor="end">${gw.activeRuleCount}/${gw.ruleCount}</text>
        </g>
      `);

      // Relay -> Target Host edges & cards
      if (!slot.children.length) {
        edges.push(`<path class="topo-edge" d="M ${gwX + gwW} ${gwCy} L ${nodeX} ${gwCy}" style="stroke-dasharray:3 4" />`);
        nodesSvg.push(`
          <g class="topo-node" data-action="gw-add-node" data-id="${gw.id}">
            <rect class="topo-box empty-slot" x="${nodeX}" y="${gwCy - 22}" width="${nodeW}" height="44" rx="9" />
            <text class="topo-meta" x="${nodeX + nodeW / 2}" y="${gwCy + 4}" text-anchor="middle">+ 添加目标主机</text>
          </g>
        `);
      } else {
        slot.children.forEach((n, idx) => {
          const ny = curY + idx * rowH + rowH / 2;
          const isWin = n.nodeType === 'windows' || Number(n.sshPort) === 3389;
          const nodeRules = state.rules.filter((r) => r.nodeId === n.id || (Number(r.gatewayId) === Number(gw.id) && r.targetHost === n.host));
          const running = nodeRules.filter((r) => r.status === 'running');

          const nx1 = gwX + gwW;
          const nx2 = nodeX;
          const nPath = `M ${nx1} ${gwCy} C ${nx1 + 58} ${gwCy}, ${nx2 - 58} ${ny}, ${nx2} ${ny}`;
          edges.push(`<path class="topo-edge ${running.length ? 'active' : (gwOnline ? '' : 'err')}" d="${nPath}" />`);
          if (running.length > 0 && gwOnline) {
            edges.push(`<path class="topo-edge flow" d="${nPath}" />`);
          }

          if (running.length > 0) {
            const label = running.length === 1 ? `${running[0].listenPort}→${running[0].targetPort}` : `${running.length} 规则`;
            const pw = Math.max(58, label.length * 6.4 + 14);
            const px = (nx1 + nx2) / 2 - pw / 2;
            const py = (gwCy + ny) / 2 - 9;
            edges.push(`
              <rect class="topo-pill" x="${px}" y="${py}" width="${pw}" height="18" rx="9" />
              <text class="topo-pill-text" x="${px + pw / 2}" y="${py + 12.2}" text-anchor="middle">${esc(label)}</text>
            `);
          }

          const dotColor = isWin ? '#38bdf8' : (n.status === 'online' ? '#10b981' : (n.status === 'offline' ? '#f43f5e' : '#f59e0b'));
          const portLabel = isWin ? `RDP :${n.sshPort}` : `SSH :${n.sshPort}`;
          const clickAction = isWin ? 'node-add-rdp-or-copy' : 'node-ssh';

          nodesSvg.push(`
            <g class="topo-node" data-action="${clickAction}" data-id="${n.id}">
              <rect class="topo-box" x="${nodeX}" y="${ny - 23}" width="${nodeW}" height="46" rx="9" />
              <circle cx="${nodeX + 15}" cy="${ny - 6}" r="3.5" fill="${dotColor}" />
              <text class="topo-name" x="${nodeX + 25}" y="${ny - 2}">${esc(truncate(n.name, 16))}</text>
              <text class="topo-meta" x="${nodeX + 15}" y="${ny + 13}">${esc(truncate(n.host, 22))}</text>
              <text class="topo-meta" x="${nodeX + nodeW - 14}" y="${ny - 2}" text-anchor="end" style="fill:${dotColor}">${esc(portLabel)}</text>
              <text class="topo-meta" x="${nodeX + nodeW - 14}" y="${ny + 13}" text-anchor="end">${nodeRules.length} 规则</text>
            </g>
          `);
        });
        if (slot.needsToggle) {
          const ty = curY + slot.children.length * rowH + rowH / 2;
          const toggleLabel = slot.expanded ? '收起节点 ▲' : `展开其余 ${slot.hiddenCount} 台 ▼`;
          edges.push(`<path class="topo-edge" d="M ${gwX + gwW} ${gwCy} C ${gwX + gwW + 58} ${gwCy}, ${nodeX - 58} ${ty}, ${nodeX} ${ty}" style="stroke-dasharray:3 4" />`);
          nodesSvg.push(`
            <g class="topo-node" data-action="topo-toggle-expand" data-id="${gw.id}">
              <rect class="topo-box empty-slot" x="${nodeX}" y="${ty - 19}" width="${nodeW}" height="38" rx="9" />
              <text class="topo-pill-text" x="${nodeX + nodeW / 2}" y="${ty + 4}" text-anchor="middle">${esc(toggleLabel)}</text>
            </g>
          `);
        }
      }

      curY += blockH + gapH;
    }

    const mobileBranches = gwSlots.map((slot) => {
      const gw = slot.gw;
      const gwOnline = gw.status === 'online';
      const gIp = gw.publicHost || gw.localIp || (gwOnline ? 'WSS 已连接' : '待接入');
      const hostsHtml = !slot.children.length
        ? `<button type="button" class="tm-host tm-host-empty" data-action="gw-add-node" data-id="${gw.id}">+ 添加目标主机</button>`
        : slot.children.map((n) => {
            const isWin = n.nodeType === 'windows' || Number(n.sshPort) === 3389;
            const nodeRules = state.rules.filter((r) => r.nodeId === n.id || (Number(r.gatewayId) === Number(gw.id) && r.targetHost === n.host));
            const running = nodeRules.filter((r) => r.status === 'running');
            const dotCls = isWin ? 'rdp' : (n.status === 'online' ? 'online' : (n.status === 'offline' ? 'offline' : 'warn'));
            const portBadge = isWin
              ? `<span class="badge badge-rdp">RDP :${n.sshPort}</span>`
              : `<span class="badge badge-ssh">SSH :${n.sshPort}</span>`;
            const clickAction = isWin ? 'node-add-rdp-or-copy' : 'node-ssh';
            const pillHtml = running.length
              ? `<div class="tm-host-pills">${running.slice(0, 3).map((r) => `<span class="tm-rule-pill">${r.listenPort}→${r.targetPort}</span>`).join('')}${running.length > 3 ? `<span class="tm-rule-pill">+${running.length - 3}</span>` : ''}</div>`
              : '';
            return `
              <button type="button" class="tm-host ${running.length && gwOnline ? 'active' : ''}" data-action="${clickAction}" data-id="${n.id}">
                <div class="tm-host-top">
                  <span class="legend-dot ${dotCls}"></span>
                  <span class="tm-host-name">${esc(n.name)}</span>
                  ${portBadge}
                </div>
                <div class="tm-host-meta">
                  <span class="mono">${esc(n.host)}</span>
                  <span class="tabular">${nodeRules.length} 规则</span>
                </div>
                ${pillHtml}
              </button>
            `;
          }).join('');
      const toggleHtml = slot.needsToggle
        ? `<button type="button" class="tm-host tm-host-toggle" data-action="topo-toggle-expand" data-id="${gw.id}">${slot.expanded ? '收起多余主机 ▲' : `展开其余 ${slot.hiddenCount} 台主机 ▼`}</button>`
        : '';
      return `
        <div class="tm-branch ${gwOnline ? (gw.activeRuleCount > 0 ? 'active' : '') : 'offline'}">
          <button type="button" class="tm-relay" data-action="gw-view-nodes" data-id="${gw.id}">
            <div class="tm-relay-left">
              <span class="legend-dot ${gwOnline ? 'online' : 'offline'}"></span>
              <div class="tm-relay-text">
                <span class="tm-relay-name">${esc(gw.name)}</span>
                <span class="tm-relay-ip mono">${esc(gIp)}</span>
              </div>
            </div>
            <span class="tm-relay-count mono tabular">${gw.activeRuleCount}/${gw.ruleCount}</span>
          </button>
          <div class="tm-children ${gwOnline && gw.activeRuleCount > 0 ? 'active' : ''}">
            ${hostsHtml}
            ${toggleHtml}
          </div>
        </div>
      `;
    }).join('');

    box.innerHTML = `
      <svg class="topo-svg" viewBox="0 0 ${svgW} ${svgH}" role="img" aria-label="RelayGate 网络拓扑">
        <text class="topo-col-label" x="${masterX + masterW / 2}" y="14" text-anchor="middle">控制平面</text>
        <text class="topo-col-label" x="${gwX + gwW / 2}" y="14" text-anchor="middle">中继节点 (${gws.length})</text>
        <text class="topo-col-label" x="${nodeX + nodeW / 2}" y="14" text-anchor="middle">目标主机 (${state.nodes.length})</text>
        ${edges.join('')}
        <g>
          <rect class="topo-box master" x="${masterX}" y="${masterCy - 34}" width="${masterW}" height="68" rx="10" />
          <circle cx="${masterX + 16}" cy="${masterCy - 11}" r="3.5" fill="#38bdf8" />
          <text class="topo-name" x="${masterX + 26}" y="${masterCy - 7}">RelayGate</text>
          <text class="topo-meta" x="${masterX + 16}" y="${masterCy + 10}">${esc(truncate(masterLabel, 22))}</text>
          <text class="topo-meta" x="${masterX + 16}" y="${masterCy + 24}">Master Control Plane</text>
        </g>
        ${nodesSvg.join('')}
      </svg>
      <div class="topo-mobile-tree" role="region" aria-label="RelayGate 移动端网络拓扑">
        <div class="tm-master">
          <div class="tm-master-left">
            <span class="legend-dot accent"></span>
            <div>
              <div class="tm-master-name">RelayGate</div>
              <div class="tm-master-sub mono">${esc(truncate(masterLabel, 28))}</div>
            </div>
          </div>
          <span class="tm-master-chip mono tabular">${gws.length} 中继 · ${state.nodes.length} 主机</span>
        </div>
        <div class="tm-branches">
          ${mobileBranches}
        </div>
      </div>
    `;
  }

  // Overview
  function renderOverview() {
    renderOverviewKpis();
    renderSgPorts();
    if (state.host) {
      const h = state.host;
      $('gateway-hostname').textContent = h.hostname || '-';
      $('gw-cpu').textContent = `${h.cpus} vCPU · ${h.cpuPercent}%`;
      setRing('gw-cpu-ring', 'gw-cpu-pct', h.cpuPercent, 'accent');

      $('gw-mem').textContent = `${formatBytes(h.mem.used)} / ${formatBytes(h.mem.total)}`;
      setRing('gw-mem-ring', 'gw-mem-pct', h.mem.percent);

      $('gw-disk').textContent = `${formatBytes(h.disk.used)} / ${formatBytes(h.disk.total)}`;
      setRing('gw-disk-ring', 'gw-disk-pct', h.disk.percent);

      $('gw-load').textContent = (h.loadAvg || []).join(' / ');
      $('gw-uptime').textContent = formatUptime(h.uptimeSec);
      $('gw-panel-port').textContent = String(state.panelPort);
      $('gw-local-ip').textContent = (h.localIps || []).map((i) => i.address).join(', ') || '-';
    }
  }

  function renderOverviewKpis() {
    const gwTotal = state.gateways.length;
    const gwOnline = state.gateways.filter((g) => g.status === 'online').length;
    $('kpi-gw-online').textContent = gwOnline;
    $('kpi-gw-total').textContent = `/ ${gwTotal}`;
    $('kpi-nodes-foot').textContent = `目标主机 ${state.nodes.length} 台`;
    const gwBar = $('kpi-gw-bar');
    if (gwBar) gwBar.style.width = gwTotal > 0 ? `${Math.round((gwOnline / gwTotal) * 100)}%` : '0%';

    const hDot = $('health-dot');
    const hText = $('health-text');
    const quotaCnt = Number(state.forwardSummary.quotaExceededRules || 0);
    if (hDot && hText) {
      if (gwTotal === 0) {
        hDot.className = 'status-dot warn';
        hText.innerHTML = '<strong>控制平面已就绪</strong> · 尚未接入中继节点';
      } else if (gwOnline < gwTotal) {
        hDot.className = 'status-dot offline';
        hText.innerHTML = `<strong>部分节点离线</strong> · ${gwOnline}/${gwTotal} 个中继在线，请检查离线机器状态`;
      } else if (quotaCnt > 0) {
        hDot.className = 'status-dot warn';
        hText.innerHTML = `<strong>流量配额告警</strong> · ${quotaCnt} 条转发规则已达上限暂停，请及时扩容或重置`;
      } else {
        hDot.className = 'status-dot online';
        hText.innerHTML = `<strong>所有系统运行正常</strong> · ${gwOnline} 个中继节点在线，${state.forwardSummary.activeRules} 条转发规则活跃`;
      }
    }

    const fs = state.forwardSummary;
    $('kpi-rules-active').textContent = fs.activeRules;
    $('kpi-rules-total').textContent = `/ ${fs.totalRules}`;
    const rulesBar = $('kpi-rules-bar');
    if (rulesBar) rulesBar.style.width = fs.totalRules > 0 ? `${Math.round((fs.activeRules / fs.totalRules) * 100)}%` : '0%';
    const footParts = [];
    if (quotaCnt > 0) footParts.push(`${quotaCnt} 条超额暂停`);
    if (fs.errorRules > 0) footParts.push(`${fs.errorRules} 条异常或离线`);
    $('kpi-rules-foot').textContent = footParts.length ? footParts.join(' · ') : 'TCP / UDP 实时中继';
    $('kpi-active-conns').textContent = fs.activeConnections;
    $('kpi-total-conns').textContent = fs.totalConnections;
    $('kpi-total-traffic').textContent = formatBytes(fs.totalBytesIn + fs.totalBytesOut);
    const hasSpeed = (fs.totalSpeedIn || 0) > 0 || (fs.totalSpeedOut || 0) > 0;
    const speedLine = $('kpi-speed-line');
    if (speedLine) {
      speedLine.innerHTML = hasSpeed
        ? `<span class="speed-line">↓ ${formatSpeed(fs.totalSpeedIn)} · ↑ ${formatSpeed(fs.totalSpeedOut)}</span>`
        : `入站 ${formatBytes(fs.totalBytesIn)} · 出站 ${formatBytes(fs.totalBytesOut)}`;
    }
  }

  function renderSgPorts() {
    const byGw = state.exposedPorts?.byGateway || [];
    const box = $('sg-ports-body');
    if (!byGw.length) {
      box.innerHTML = '<span class="muted-text">暂无启用的转发端口</span>';
      return;
    }
    box.innerHTML = byGw.map((g) => `
      <div class="sg-row">
        <div class="sg-row-left">
          <span class="sg-row-name">${esc(g.gatewayName)}</span>
          ${g.publicHost ? `<span class="mono muted-inline">${esc(g.publicHost)}</span>` : ''}
        </div>
        <div class="sg-row-ports">
          ${g.tcp.map((p) => `<span class="port-chip">TCP ${p}</span>`).join('')}
          ${g.udp.map((p) => `<span class="port-chip udp">UDP ${p}</span>`).join('')}
          <button class="btn btn-xs btn-ghost" data-action="sg-copy-gw" data-id="${g.gatewayId}">复制</button>
        </div>
      </div>
    `).join('');
  }

  // Dropdown Options
  function renderGatewaySelectOptions() {
    const optsHtml = state.gateways.map((g) => {
      const statusTxt = g.status === 'online' ? '在线' : '离线';
      return `<option value="${g.id}">${esc(g.name)}${g.publicHost ? ` (${g.publicHost})` : ''} · ${statusTxt}</option>`;
    }).join('');

    for (const selId of ['nodes-filter-gw', 'rules-filter-gw']) {
      const el = $(selId);
      if (!el) continue;
      const prev = el.value;
      el.innerHTML = '<option value="">全部中继节点</option>' + optsHtml;
      el.value = prev;
    }
    for (const selId of ['node-gateway-id', 'rule-gateway-id', 'batch-gw-id']) {
      const el = $(selId);
      if (!el) continue;
      const prev = el.value;
      el.innerHTML = optsHtml;
      if (prev && state.gateways.some((g) => String(g.id) === prev)) el.value = prev;
      else if (state.gateways.length) el.value = String(defaultGatewayId());
    }
  }

  function formatUptimeShort(sec) {
    const s = Math.floor(Number(sec || 0));
    if (s <= 0) return '-';
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d}天 ${h}时`;
    if (h > 0) return `${h}时 ${m}分`;
    return `${Math.max(1, m)}分钟`;
  }

  function formatRelTime(ts) {
    const t = Number(ts || 0);
    if (!t) return '未检测';
    const diff = Math.max(0, Math.floor((Date.now() - t) / 1000));
    if (diff < 15) return '刚刚';
    if (diff < 60) return `${diff}秒前`;
    if (diff < 3600) return `${Math.floor(diff / 60)}分钟前`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}小时前`;
    return `${Math.floor(diff / 86400)}天前`;
  }

  function shortenOs(osStr) {
    if (!osStr) return '';
    return String(osStr)
      .replace(/^Debian GNU\/Linux\s+/i, 'Debian ')
      .replace(/^Ubuntu\s+([\d.]+).*/i, 'Ubuntu $1')
      .replace(/^Amazon Linux\s+/i, 'AL ')
      .replace(/^CentOS Linux\s+/i, 'CentOS ')
      .replace(/^Red Hat Enterprise Linux\s+/i, 'RHEL ')
      .replace(/^AlmaLinux\s+/i, 'Alma ')
      .replace(/^Rocky Linux\s+/i, 'Rocky ')
      .replace(/\s*\([^)]*\)\s*/g, ' ')
      .trim()
      .slice(0, 22);
  }

  function latencyClass(ms) {
    const n = Number(ms || 0);
    if (n <= 0) return '';
    if (n < 60) return 'good';
    if (n < 180) return 'warn';
    return 'bad';
  }

  function getHostRuleSummary(node) {
    const matched = state.rules.filter((r) => (
      Number(r.nodeId) === Number(node.id) ||
      (Number(r.gatewayId) === Number(node.gatewayId) && String(r.targetHost || '').trim() === String(node.host || '').trim())
    ));
    let bytesIn = 0;
    let bytesOut = 0;
    let speedIn = 0;
    let speedOut = 0;
    let activeConns = 0;
    let runningCount = 0;
    for (const r of matched) {
      bytesIn += Number(r.bytesIn || 0);
      bytesOut += Number(r.bytesOut || 0);
      speedIn += Number(r.speedIn || 0);
      speedOut += Number(r.speedOut || 0);
      activeConns += Number(r.activeConnections || 0);
      if (r.status === 'running') runningCount += 1;
    }
    return { matched, count: matched.length, runningCount, bytesIn, bytesOut, speedIn, speedOut, activeConns };
  }

  // Relay Nodes (Gateways)
  function renderGateways() {
    const grid = $('gateways-grid');
    if (!grid) return;
    if (!state.gateways.length) {
      grid.innerHTML = '<div class="panel-card empty-state" style="grid-column:1/-1">尚未接入中继节点。点击右上角「+ 接入中继」生成部署命令。</div>';
      return;
    }
    grid.innerHTML = state.gateways.map((g) => {
      const online = g.status === 'online';
      const statusBadge = online
        ? '<span class="badge badge-online"><i class="legend-dot online"></i>在线</span>'
        : '<span class="badge badge-offline"><i class="legend-dot offline"></i>离线</span>';
      const m = g.metrics;
      const osLabel = shortenOs(m?.os || m?.platform || '');
      const hasNet = m && m.net && (m.net.rxBytes !== undefined || m.net.txBytes !== undefined);
      const hasFwdSpd = (g.speedIn || 0) > 0 || (g.speedOut || 0) > 0;
      const hasNetSpd = hasNet && ((m.net.rxSpeed || 0) > 0 || (m.net.txSpeed || 0) > 0);
      const swapNote = m?.mem?.swapTotal > 0 ? ` · Swap ${formatBytes(m.mem.swapUsed)}` : '';

      const specsHtml = m ? `
        <div class="probe-specs">
          ${osLabel ? `<span class="spec-pill">${esc(osLabel)}</span>` : ''}
          ${m.cpus ? `<span class="spec-pill">${m.cpus} vCPU</span>` : ''}
          ${m.arch ? `<span class="spec-pill mono">${esc(m.arch)}</span>` : ''}
          ${m.uptimeSec ? `<span class="spec-pill">运行 ${formatUptimeShort(m.uptimeSec)}</span>` : ''}
          ${g.agentVersion ? `<span class="spec-pill mono">v${esc(g.agentVersion)}</span>` : ''}
        </div>
      ` : '';

      const gaugesHtml = m ? `
        <div class="probe-gauges">
          ${renderMiniGauge('CPU', m.cpuPercent, `负载 ${(m.loadAvg || []).join(' / ') || '-'}`, '系统负载 1/5/15m', 'accent')}
          ${renderMiniGauge('内存', m.mem.percent, `${formatBytes(m.mem.used)} / ${formatBytes(m.mem.total)}`, `${formatBytes(m.mem.used)} / ${formatBytes(m.mem.total)}${swapNote}`)}
          ${renderMiniGauge('磁盘', m.disk.percent, `${formatBytes(m.disk.used)} / ${formatBytes(m.disk.total)}`, `${formatBytes(m.disk.used)} / ${formatBytes(m.disk.total)}`)}
        </div>
      ` : '<div class="entity-note"><span>等待 Agent 建立反向连接上报系统指标...</span></div>';

      const telemetryHtml = `
        <div class="probe-telemetry">
          <div class="pt-cell">
            <div class="pt-label"><span>网卡流量</span><span>${hasNet ? (hasNetSpd ? '实时' : '空闲') : '待升级 Agent'}</span></div>
            ${hasNet ? `
              <div class="pt-value ${hasNetSpd ? 'accent' : 'muted'}"><span class="pt-dot-down">↓</span>${formatSpeed(m.net.rxSpeed || 0)} · <span class="pt-dot-up">↑</span>${formatSpeed(m.net.txSpeed || 0)}</div>
              <div class="pt-sub">累计 ↓${formatBytes(m.net.rxBytes)} · ↑${formatBytes(m.net.txBytes)}</div>
            ` : `
              <div class="pt-value muted">累计 ↓${formatBytes(g.bytesIn)} · ↑${formatBytes(g.bytesOut)}</div>
              <div class="pt-sub">重新执行接入命令启用网卡探针</div>
            `}
          </div>
          <div class="pt-cell">
            <div class="pt-label"><span>中继转发</span><span>${g.activeRuleCount}/${g.ruleCount} 规则 · ${g.activeConnections} 连接</span></div>
            <div class="pt-value ${hasFwdSpd ? 'accent' : 'muted'}"><span class="pt-dot-down">↓</span>${formatSpeed(g.speedIn || 0)} · <span class="pt-dot-up">↑</span>${formatSpeed(g.speedOut || 0)}</div>
            <div class="pt-sub">转发 ↓${formatBytes(g.bytesIn)} · ↑${formatBytes(g.bytesOut)} · 主机 ${g.nodeCount}</div>
          </div>
        </div>
      `;

      const subParts = [esc(g.publicHost || '未上报公网地址')];
      if (g.localIp) subParts.push(`内网 ${esc(g.localIp)}`);
      if (!online && g.lastSeenAt) subParts.push(`离线前 ${formatRelTime(g.lastSeenAt)}`);

      return `
        <div class="entity-card">
          <div class="entity-head">
            <div class="entity-head-left">
              <div class="proto-icon relay">${ICONS.relay}</div>
              <div>
                <div class="entity-title-row">
                  <span class="entity-name">${esc(g.name)}</span>
                  ${statusBadge}
                </div>
                <div class="entity-sub">${subParts.join(' · ')}</div>
              </div>
            </div>
            <div class="row-actions">
              <button class="icon-btn" title="编辑" data-action="gw-edit" data-id="${g.id}">${ICONS.edit}</button>
              <button class="icon-btn danger" title="删除" data-action="gw-delete" data-id="${g.id}">${ICONS.trash}</button>
            </div>
          </div>
          ${specsHtml}
          ${gaugesHtml}
          ${telemetryHtml}
          <div class="entity-foot">
            <button class="btn btn-secondary btn-xs" data-action="gw-add-node" data-id="${g.id}">+ 添加主机</button>
            <button class="btn btn-ghost btn-xs" data-action="gw-view-nodes" data-id="${g.id}">主机</button>
            <button class="btn btn-ghost btn-xs" data-action="gw-view-rules" data-id="${g.id}">规则</button>
            <div class="spacer"></div>
            <button class="btn btn-ghost btn-xs" data-action="gw-reset-token" data-id="${g.id}">${ICONS.key} 接入命令</button>
          </div>
        </div>
      `;
    }).join('');
  }

  // Target Hosts (Nodes)
  function renderNodeFilterOptions() {
    const filterSel = $('rules-filter-node');
    const ruleNodeSel = $('rule-node-id');
    const prevFilter = filterSel.value;
    const prevRule = ruleNodeSel.value;

    filterSel.innerHTML = '<option value="">全部目标主机</option>' +
      state.nodes.map((n) => `<option value="${n.id}">${esc(n.name)}</option>`).join('');
    filterSel.value = prevFilter;

    ruleNodeSel.innerHTML = '<option value="">手动指定目标地址</option>' +
      state.nodes.map((n) => `<option value="${n.id}">${esc(n.gatewayName ? `[${n.gatewayName}] ` : '')}${esc(n.name)} (${esc(n.host)})</option>`).join('');
    ruleNodeSel.value = prevRule;
  }

  function renderNodeCardHtml(n) {
    const isWin = n.nodeType === 'windows' || Number(n.sshPort) === 3389;
    const gwHost = gatewayPublicHost(n.gatewayId);
    const rs = getHostRuleSummary(n);
    const hasFwdSpd = rs.speedIn > 0 || rs.speedOut > 0;

    if (isWin) {
      const targetPort = Number(n.sshPort || 3389);
      const rdpRule = rs.matched.find((r) => Number(r.targetPort) === targetPort);
      const rdpOnline = rdpRule && rdpRule.status === 'running';
      return `
        <div class="entity-card">
          <div class="entity-head">
            <div class="entity-head-left">
              <div class="proto-icon windows">${ICONS.windows}</div>
              <div>
                <div class="entity-title-row">
                  <span class="entity-name">${esc(n.name)}</span>
                  <span class="badge badge-rdp">RDP :${n.sshPort}</span>
                  ${rdpRule
                    ? `<span class="badge ${rdpOnline ? 'badge-online' : 'badge-warn'}"><i class="legend-dot ${rdpOnline ? 'online' : 'warn'}"></i>${rdpOnline ? '已转发' : (rdpRule.status === 'quota_exceeded' ? '超额暂停' : '已停用')}</span>`
                    : '<span class="badge">未转发</span>'}
                </div>
                <div class="entity-sub">${esc(n.host)} · Windows 远程桌面</div>
              </div>
            </div>
            <div class="row-actions">
              <button class="icon-btn" title="编辑" data-action="node-edit" data-id="${n.id}">${ICONS.edit}</button>
              <button class="icon-btn danger" title="删除" data-action="node-delete" data-id="${n.id}">${ICONS.trash}</button>
            </div>
          </div>
          <div class="probe-telemetry">
            <div class="pt-cell">
              <div class="pt-label"><span>RDP 入口</span><span>${rdpRule ? (rdpRule.protocol === 'both' ? 'TCP+UDP' : rdpRule.protocol.toUpperCase()) : '未配置'}</span></div>
              ${rdpRule
                ? `<div class="pt-value">${esc(gwHost)}:${rdpRule.listenPort}</div><div class="pt-sub">目标 ${esc(rdpRule.targetHost)}:${rdpRule.targetPort}</div>`
                : '<div class="pt-value muted">未创建 RDP 转发</div><div class="pt-sub">点击下方一键创建</div>'}
            </div>
            <div class="pt-cell">
              <div class="pt-label"><span>转发流量</span><span>${rs.runningCount}/${rs.count} 规则 · ${rs.activeConns} 连接</span></div>
              <div class="pt-value ${hasFwdSpd ? 'accent' : 'muted'}"><span class="pt-dot-down">↓</span>${formatSpeed(rs.speedIn)} · <span class="pt-dot-up">↑</span>${formatSpeed(rs.speedOut)}</div>
              <div class="pt-sub">累计 ↓${formatBytes(rs.bytesIn)} · ↑${formatBytes(rs.bytesOut)}</div>
            </div>
          </div>
          <div class="entity-foot">
            <button class="btn btn-accent btn-xs" data-action="node-quick-rdp" data-id="${n.id}">${rdpRule ? '复制 RDP' : '创建 RDP 转发'}</button>
            <button class="btn btn-ghost btn-xs" data-action="node-add-rule" data-id="${n.id}">+ 规则</button>
            <span class="spacer"></span>
            <span class="probe-foot-meta tabular">${rs.count} 条规则</span>
          </div>
        </div>
      `;
    }

    const statusDot = n.status === 'online' ? 'online' : (n.status === 'offline' ? 'offline' : 'warn');
    const m = n.metrics;
    const osLabel = shortenOs(m?.os || '');
    const hasNet = m && m.net && (m.net.rxBytes !== undefined || m.net.txBytes !== undefined);
    const hasNetSpd = hasNet && ((m.net.rxSpeed || 0) > 0 || (m.net.txSpeed || 0) > 0);
    const latCls = latencyClass(m?.latencyMs);

    const specsHtml = m ? `
      <div class="probe-specs">
        ${osLabel ? `<span class="spec-pill">${esc(osLabel)}</span>` : ''}
        ${m.cpus ? `<span class="spec-pill">${m.cpus} vCPU</span>` : ''}
        ${m.arch ? `<span class="spec-pill mono">${esc(m.arch)}</span>` : ''}
        ${m.uptimeSec ? `<span class="spec-pill">运行 ${formatUptimeShort(m.uptimeSec)}</span>` : ''}
        ${m.latencyMs ? `<span class="spec-pill ${latCls} mono">${m.latencyMs}ms</span>` : ''}
      </div>
    ` : '';

    const gaugesHtml = m ? `
      <div class="probe-gauges">
        ${renderMiniGauge('CPU', m.cpuPercent, `负载 ${(m.loadAvg || []).join(' / ') || '-'}`, '负载 1/5/15m', 'accent')}
        ${renderMiniGauge('内存', m.mem.percent, `${formatBytes(m.mem.used)} / ${formatBytes(m.mem.total)}`, `${formatBytes(m.mem.used)} / ${formatBytes(m.mem.total)}`)}
        ${renderMiniGauge('磁盘', m.disk.percent, `${formatBytes(m.disk.used)} / ${formatBytes(m.disk.total)}`, `${formatBytes(m.disk.used)} / ${formatBytes(m.disk.total)}`)}
      </div>
    ` : '<div class="entity-note"><span>尚未采集探针数据，点击右上角刷新按钮检测</span></div>';

    const telemetryHtml = `
      <div class="probe-telemetry">
        <div class="pt-cell">
          <div class="pt-label"><span>系统流量</span><span>${m?.tcpConns ? `TCP ${m.tcpConns}` : (hasNet ? '网卡统计' : '待检测')}</span></div>
          ${hasNet ? (
            (m.net.rxSpeed !== undefined || m.net.txSpeed !== undefined)
              ? `<div class="pt-value ${hasNetSpd ? 'accent' : 'muted'}"><span class="pt-dot-down">↓</span>${formatSpeed(m.net.rxSpeed || 0)} · <span class="pt-dot-up">↑</span>${formatSpeed(m.net.txSpeed || 0)}</div>
                 <div class="pt-sub">累计 ↓${formatBytes(m.net.rxBytes)} · ↑${formatBytes(m.net.txBytes)}</div>`
              : `<div class="pt-value"><span class="pt-dot-down">↓</span>${formatBytes(m.net.rxBytes)} · <span class="pt-dot-up">↑</span>${formatBytes(m.net.txBytes)}</div>
                 <div class="pt-sub">自开机起总流量</div>`
          ) : '<div class="pt-value muted">等待检测</div><div class="pt-sub">点击刷新采集系统流量</div>'}
        </div>
        <div class="pt-cell">
          <div class="pt-label"><span>转发状态</span><span>${rs.runningCount}/${rs.count} 规则 · ${rs.activeConns} 连接</span></div>
          <div class="pt-value ${hasFwdSpd ? 'accent' : 'muted'}"><span class="pt-dot-down">↓</span>${formatSpeed(rs.speedIn)} · <span class="pt-dot-up">↑</span>${formatSpeed(rs.speedOut)}</div>
          <div class="pt-sub">转发 ↓${formatBytes(rs.bytesIn)} · ↑${formatBytes(rs.bytesOut)}</div>
        </div>
      </div>
    `;

    return `
      <div class="entity-card">
        <div class="entity-head">
          <div class="entity-head-left">
            <div class="proto-icon linux">${ICONS.linux}</div>
            <div>
              <div class="entity-title-row">
                <span class="entity-name">${esc(n.name)}</span>
                <span class="badge badge-ssh">SSH :${n.sshPort}</span>
                <span class="status-dot ${statusDot}" title="${n.status === 'online' ? '在线' : (n.status === 'offline' ? '离线' : '未检测')}"></span>
              </div>
              <div class="entity-sub">${esc(n.username)}@${esc(n.host)}${m?.hostname && m.hostname !== n.name ? ` · ${esc(m.hostname)}` : ''}</div>
            </div>
          </div>
          <div class="row-actions">
            <button class="icon-btn" title="检测探针状态" data-action="node-check" data-id="${n.id}">${ICONS.restart}</button>
            <button class="icon-btn" title="编辑" data-action="node-edit" data-id="${n.id}">${ICONS.edit}</button>
            <button class="icon-btn danger" title="删除" data-action="node-delete" data-id="${n.id}">${ICONS.trash}</button>
          </div>
        </div>
        ${n.lastError && n.status === 'offline' ? `<div class="entity-error">${esc(n.lastError)}</div>` : ''}
        ${specsHtml}
        ${gaugesHtml}
        ${telemetryHtml}
        <div class="entity-foot">
          <button class="btn btn-primary btn-xs" data-action="node-ssh" data-id="${n.id}">终端</button>
          <button class="btn btn-secondary btn-xs" data-action="node-scan" data-id="${n.id}">扫描端口</button>
          <button class="btn btn-ghost btn-xs" data-action="node-quick-ssh" data-id="${n.id}">转发 SSH</button>
          <button class="btn btn-ghost btn-xs" data-action="node-add-rule" data-id="${n.id}">+ 规则</button>
          <span class="spacer"></span>
          <span class="probe-foot-meta tabular" title="${n.lastCheckedAt ? new Date(n.lastCheckedAt).toLocaleString() : ''}">${formatRelTime(n.lastCheckedAt)}</span>
        </div>
      </div>
    `;
  }

  function renderNodes() {
    const q = $('nodes-search').value.trim().toLowerCase();
    const gwFilter = $('nodes-filter-gw')?.value || '';
    const typeFilter = state.nodeTypeFilter;
    const list = state.nodes.filter((n) => {
      const isWin = n.nodeType === 'windows' || Number(n.sshPort) === 3389;
      if (gwFilter && String(n.gatewayId || '') !== gwFilter) return false;
      if (typeFilter === 'windows' && !isWin) return false;
      if (typeFilter === 'linux' && isWin) return false;
      if (!q) return true;
      return `${n.name} ${n.host} ${n.gatewayName || ''} ${n.tags} ${n.notes} ${n.username}`.toLowerCase().includes(q);
    });

    const wrap = $('nodes-grid');
    if (!list.length) {
      wrap.innerHTML = '<div class="panel-card empty-state">暂无匹配的目标主机。</div>';
      return;
    }

    // Group by relay node
    const groups = new Map();
    for (const n of list) {
      const gid = Number(n.gatewayId || 0);
      if (!groups.has(gid)) {
        const gw = state.gateways.find((g) => g.id === gid);
        groups.set(gid, { id: gid, name: gw?.name || n.gatewayName || '未分组', online: gw ? gw.status === 'online' : false, publicHost: gw?.publicHost || '', items: [] });
      }
      groups.get(gid).items.push(n);
    }

    wrap.innerHTML = Array.from(groups.values()).map((grp) => {
      const collapsed = state.collapsedNodeGroups.has(grp.id);
      const onlineCount = grp.items.filter((x) => x.status === 'online' || x.nodeType === 'windows' || Number(x.sshPort) === 3389).length;
      return `
        <div class="group-block ${collapsed ? 'collapsed' : ''}">
          <div class="group-header" data-action="toggle-node-group" data-id="${grp.id}">
            <div class="group-header-left">
              <span class="group-chevron">▼</span>
              <span class="status-dot ${grp.online ? 'online' : 'offline'}"></span>
              <span class="group-title">${esc(grp.name)}</span>
              ${grp.publicHost ? `<span class="mono muted-inline">${esc(grp.publicHost)}</span>` : ''}
              <span class="group-meta tabular">${onlineCount}/${grp.items.length} 台</span>
            </div>
            <button type="button" class="btn btn-xs btn-ghost" data-action="gw-add-node" data-id="${grp.id}">+ 添加主机</button>
          </div>
          <div class="cards-grid">${grp.items.map(renderNodeCardHtml).join('')}</div>
        </div>
      `;
    }).join('');
  }

  // Forwarding Rules Table
  function renderRules() {
    const q = $('rules-search').value.trim().toLowerCase();
    const fGw = $('rules-filter-gw')?.value || '';
    const fNode = $('rules-filter-node').value;
    const fProto = $('rules-filter-proto').value;
    const fStatus = $('rules-filter-status').value;

    const list = state.rules.filter((r) => {
      if (fGw && String(r.gatewayId || '') !== fGw) return false;
      if (fNode && String(r.nodeId || '') !== fNode) return false;
      if (fProto && r.protocol !== fProto) return false;
      if (fStatus && r.status !== fStatus) return false;
      if (q) {
        const hay = `${r.name} ${r.gatewayName || ''} ${r.nodeName || ''} ${r.targetHost} ${r.targetPort} ${r.listenPort} ${r.notes}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const tbody = $('rules-tbody');
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">暂无匹配的转发规则。</td></tr>';
      return;
    }

    // Group rules by relay node with collapsible header rows
    const groups = new Map();
    for (const r of list) {
      const gid = Number(r.gatewayId || 0);
      if (!groups.has(gid)) {
        const gw = state.gateways.find((g) => g.id === gid);
        groups.set(gid, { id: gid, name: gw?.name || r.gatewayName || '未分组', online: gw ? gw.status === 'online' : false, publicHost: gw?.publicHost || '', items: [] });
      }
      groups.get(gid).items.push(r);
    }

    const rowsHtml = [];
    for (const grp of groups.values()) {
      const collapsed = state.collapsedRuleGroups.has(grp.id);
      const runCnt = grp.items.filter((x) => x.status === 'running').length;
      const spdIn = grp.items.reduce((a, x) => a + Number(x.speedIn || 0), 0);
      const spdOut = grp.items.reduce((a, x) => a + Number(x.speedOut || 0), 0);
      rowsHtml.push(`
        <tr class="rule-group-row" data-action="toggle-rule-group" data-id="${grp.id}">
          <td colspan="7">
            <div class="rule-group-inner">
              <div class="group-header-left">
                <span class="group-chevron">${collapsed ? '▸' : '▼'}</span>
                <span class="status-dot ${grp.online ? 'online' : 'offline'}"></span>
                <span class="group-title">${esc(grp.name)}</span>
                ${grp.publicHost ? `<span class="mono muted-inline">${esc(grp.publicHost)}</span>` : ''}
              </div>
              <div class="group-meta tabular">
                ${runCnt}/${grp.items.length} 运行
                ${(spdIn > 0 || spdOut > 0) ? ` · <span style="color:var(--accent)">↓ ${formatSpeed(spdIn)} ↑ ${formatSpeed(spdOut)}</span>` : ''}
              </div>
            </div>
          </td>
        </tr>
      `);
      if (collapsed) continue;
      for (const r of grp.items) {
        const pubHost = r.gatewayPublicHost || gatewayPublicHost(r.gatewayId);
        const statusBadge = r.status === 'running'
          ? '<span class="badge badge-online"><i class="legend-dot online"></i>运行中</span>'
          : r.status === 'quota_exceeded'
            ? '<span class="badge badge-offline"><i class="legend-dot offline"></i>超额暂停</span>'
            : r.status === 'error'
              ? '<span class="badge badge-offline"><i class="legend-dot offline"></i>异常</span>'
              : r.status === 'offline'
                ? '<span class="badge badge-warn">中继离线</span>'
                : '<span class="badge">已停用</span>';
        const hasSpd = (r.speedIn || 0) > 0 || (r.speedOut || 0) > 0;
        const limitBytes = Number(r.trafficLimitBytes || 0);
        const usedBytes = Number(r.bytesIn || 0) + Number(r.bytesOut || 0);
        let quotaHtml = '';
        if (limitBytes > 0) {
          const pctRaw = (usedBytes / limitBytes) * 100;
          const pctBar = Math.min(100, Math.round(pctRaw));
          const qCls = pctRaw >= 100 || r.quotaExceeded ? 'danger' : (pctRaw >= 80 ? 'warn' : '');
          quotaHtml = `
            <div class="quota-mini">
              <div class="quota-mini-text ${qCls}">
                <span>${formatBytes(usedBytes)} / ${formatBytes(limitBytes)}</span>
                <span>${pctBar}%</span>
              </div>
              <div class="quota-bar"><div class="quota-bar-fill ${qCls}" style="width:${pctBar}%"></div></div>
            </div>
          `;
        }
        rowsHtml.push(`
          <tr>
            <td>
              <strong>${esc(r.name)}</strong>
              ${r.nodeName ? `<div class="rule-sub">${esc(r.nodeName)}</div>` : ''}
            </td>
            <td><span class="badge">${r.protocol === 'both' ? 'TCP+UDP' : r.protocol.toUpperCase()}</span></td>
            <td>
              <div class="route-inline">
                <span class="route-src">${esc(pubHost)}:${r.listenPort}</span>
                <span class="route-arrow">→</span>
                <span class="route-dst">${esc(r.targetHost)}:${r.targetPort}</span>
              </div>
            </td>
            <td>
              ${statusBadge}
              <div class="rule-sub tabular">${r.activeConnections} 活跃 · ${r.totalConnections} 累计</div>
              ${r.lastError ? `<div class="rule-err-inline" title="${esc(r.lastError)}">${esc(r.lastError)}</div>` : ''}
            </td>
            <td class="mono tabular traffic-cell">
              <div class="traffic-totals">↓ ${formatBytes(r.bytesIn)}<br/>↑ ${formatBytes(r.bytesOut)}</div>
              <div class="speed-line speed-slot">${hasSpd ? `↓${formatSpeed(r.speedIn)} ↑${formatSpeed(r.speedOut)}` : ''}</div>
              ${quotaHtml}
            </td>
            <td>
              <label class="switch">
                <input type="checkbox" data-action="rule-toggle" data-id="${r.id}" ${r.enabled ? 'checked' : ''} />
                <span class="slider"></span>
              </label>
            </td>
            <td class="text-right">
              <div class="row-actions">
                <button class="icon-btn" title="复制连接地址" data-action="rule-copy" data-id="${r.id}">${ICONS.copy}</button>
                <button class="icon-btn" title="探测目标连通性" data-action="rule-probe" data-id="${r.id}">${ICONS.probe}</button>
                <button class="icon-btn" title="流量配额管理" data-action="rule-quota" data-id="${r.id}">${ICONS.quota}</button>
                <button class="icon-btn" title="重置流量计数" data-action="rule-reset" data-id="${r.id}">${ICONS.reset}</button>
                <button class="icon-btn" title="重载规则" data-action="rule-restart" data-id="${r.id}">${ICONS.restart}</button>
                <button class="icon-btn" title="编辑" data-action="rule-edit" data-id="${r.id}">${ICONS.edit}</button>
                <button class="icon-btn danger" title="删除" data-action="rule-delete" data-id="${r.id}">${ICONS.trash}</button>
              </div>
            </td>
          </tr>
        `);
      }
    }
    tbody.innerHTML = rowsHtml.join('');
  }

  // Gateway Modals
  function openGwModal(gw = null) {
    $('gw-form').reset();
    $('gw-id').value = gw ? gw.id : '';
    $('gw-modal-title').textContent = gw ? '编辑中继节点' : '接入中继节点';
    $('gw-save-btn').textContent = gw ? '保存' : '创建并获取命令';
    $('gw-name').value = gw?.name || '';
    $('gw-public-host').value = gw?.publicHost || '';
    $('gw-notes').value = gw?.notes || '';
    openModal('gw-modal');
  }

  function showAgentInstallModal(gwName, cmd) {
    $('agent-cmd-title').textContent = `接入命令 · ${gwName}`;
    $('agent-cmd-text').textContent = cmd;
    openModal('agent-cmd-modal');
  }

  // Node Modal
  function renderNodeCredentialOptions() {
    const sel = $('node-credential-id');
    if (sel) {
      const prev = sel.value;
      sel.innerHTML = '<option value="">手动输入 SSH 凭据</option>' +
        state.credentials.map((c) => `<option value="${c.id}">${esc(c.name)} · ${esc(c.username)} (${c.authType === 'key' ? '私钥' : '密码'})${c.isDefault ? ' [默认]' : ''}</option>`).join('');
      if (prev && state.credentials.some((c) => String(c.id) === prev)) sel.value = prev;
    }
    const bsel = $('batch-cred-id');
    if (bsel) {
      bsel.innerHTML = state.credentials.length
        ? state.credentials.map((c) => `<option value="${c.id}" ${c.isDefault ? 'selected' : ''}>${esc(c.name)} · ${esc(c.username)} (${c.authType === 'key' ? '私钥' : '密码'})${c.isDefault ? ' [默认]' : ''}</option>`).join('')
        : '<option value="">请先在凭据管理添加凭据</option>';
    }
  }

  function applyNodeCredentialUi() {
    const cid = $('node-credential-id').value;
    const cred = state.credentials.find((c) => String(c.id) === cid);
    const linked = Boolean(cred);
    $('node-cred-hint-box').classList.toggle('hidden', !linked);
    $('node-manual-auth-wrap').classList.toggle('hidden', linked);
    if (linked) {
      $('node-username').value = cred.username;
      setNodeAuthType(cred.authType);
      $('node-cred-hint-box').querySelector('span').textContent = `已关联凭据「${cred.name}」(${cred.username})`;
    }
    $('node-save-cred-wrap').classList.toggle('hidden', Boolean($('node-id').value) || linked);
  }

  function setNodeAuthType(type) {
    state.nodeAuthType = type;
    document.querySelectorAll('#node-form .seg-btn[data-auth-type]').forEach((b) => b.classList.toggle('active', b.dataset.authType === type));
    $('node-password-fields').classList.toggle('hidden', type !== 'password');
    $('node-key-fields').classList.toggle('hidden', type !== 'key');
  }

  function setNodeType(type) {
    const t = type === 'windows' ? 'windows' : 'linux';
    state.nodeType = t;
    document.querySelectorAll('#node-type-seg .seg-btn').forEach((b) => {
      const active = b.dataset.nodeType === t;
      b.classList.toggle('active', active);
    });
    const isWin = t === 'windows';
    $('node-linux-auth-section').classList.toggle('hidden', isWin);
    $('node-windows-hint').classList.toggle('hidden', !isWin);
    $('node-test-btn').classList.toggle('hidden', isWin);
    $('node-port-label').textContent = isWin ? 'RDP 端口' : 'SSH 端口';
    $('node-username').required = !isWin;
    const portInput = $('node-ssh-port');
    if (isWin && (portInput.value === '22' || !portInput.value)) portInput.value = '3389';
    if (!isWin && (portInput.value === '3389' || !portInput.value)) portInput.value = '22';
  }

  function openNodeModal(node = null, prefillGwId = null) {
    if (!node && !state.gateways.length) {
      toast('请先接入至少一台转发机', 'warning');
      switchTab('gateways');
      openGwModal();
      return;
    }
    $('node-form').reset();
    $('node-test-result').classList.add('hidden');
    $('node-id').value = node ? node.id : '';
    $('node-modal-title').textContent = node ? '编辑目标主机' : '添加目标主机';
    const isWin = node ? (node.nodeType === 'windows' || Number(node.sshPort) === 3389) : false;
    renderGatewaySelectOptions();
    $('node-gateway-id').value = String(node?.gatewayId || prefillGwId || Number($('nodes-filter-gw')?.value) || defaultGatewayId());
    $('node-name').value = node?.name || '';
    $('node-tags').value = node?.tags || '';
    $('node-host').value = node?.host || '';
    $('node-ssh-port').value = node?.sshPort || (isWin ? 3389 : 22);
    $('node-username').value = node?.username || (isWin ? 'Administrator' : 'root');
    $('node-notes').value = node?.notes || '';
    $('node-password-hint').textContent = node?.hasPassword ? '（已保存，留空保留）' : '';
    $('node-key-hint').textContent = node?.hasPrivateKey ? '（已保存，留空保留）' : '';
    $('node-save-as-cred').checked = false;
    $('node-save-cred-extra').classList.add('hidden');
    $('node-save-cred-name').value = '';
    $('node-save-cred-default').checked = state.credentials.length === 0;

    renderNodeCredentialOptions();
    if (node) {
      $('node-credential-id').value = node.credentialId ? String(node.credentialId) : '';
      setNodeAuthType(node.authType || 'password');
    } else {
      const defCred = state.credentials.find((c) => c.isDefault);
      $('node-credential-id').value = defCred ? String(defCred.id) : '';
      setNodeAuthType(defCred ? defCred.authType : 'password');
    }
    setNodeType(isWin ? 'windows' : 'linux');
    applyNodeCredentialUi();
    openModal('node-modal');
  }

  function collectNodeFormPayload() {
    const isWin = state.nodeType === 'windows';
    const cid = !isWin && $('node-credential-id').value ? Number($('node-credential-id').value) : null;
    const payload = {
      name: $('node-name').value.trim(),
      tags: $('node-tags').value.trim(),
      host: $('node-host').value.trim(),
      gatewayId: Number($('node-gateway-id').value || defaultGatewayId()),
      nodeType: state.nodeType,
      sshPort: Number($('node-ssh-port').value || (isWin ? 3389 : 22)),
      username: isWin ? ($('node-username').value.trim() || 'Administrator') : $('node-username').value.trim(),
      authType: isWin ? 'password' : state.nodeAuthType,
      credentialId: cid,
      password: $('node-password').value,
      privateKey: $('node-private-key').value,
      passphrase: $('node-passphrase').value,
      notes: $('node-notes').value.trim(),
    };
    if (!isWin && !cid && !$('node-id').value && $('node-save-as-cred').checked) {
      payload.saveAsCredential = true;
      payload.credentialName = $('node-save-cred-name').value.trim();
      payload.credentialIsDefault = $('node-save-cred-default').checked;
    }
    return payload;
  }

  // Credentials
  function renderCredentials() {
    const grid = $('creds-grid');
    if (!grid) return;
    if (!state.credentials.length) {
      grid.innerHTML = '<div class="panel-card empty-state" style="grid-column:1/-1">暂无凭据模板。点击右上角「+ 新建凭据」创建可复用的 SSH 登录凭据。</div>';
      return;
    }
    grid.innerHTML = state.credentials.map((c) => `
      <div class="entity-card">
        <div class="entity-head">
          <div class="entity-head-left">
            <div class="proto-icon">${ICONS.key}</div>
            <div>
              <div class="entity-title-row">
                <span class="entity-name">${esc(c.name)}</span>
                ${c.isDefault ? '<span class="badge badge-online">默认</span>' : ''}
              </div>
              <div class="entity-sub">${esc(c.username)} · ${c.authType === 'key' ? 'SSH 私钥' : '密码'}</div>
            </div>
          </div>
          <div class="row-actions">
            <button class="icon-btn" title="编辑" data-action="cred-edit" data-id="${c.id}">${ICONS.edit}</button>
            <button class="icon-btn danger" title="删除" data-action="cred-delete" data-id="${c.id}">${ICONS.trash}</button>
          </div>
        </div>
        <div class="entity-meta tabular">已关联 ${c.usageCount} 台主机${c.notes ? ` · ${esc(c.notes)}` : ''}</div>
        <div class="entity-foot">
          ${c.isDefault ? '<span class="muted-inline">新增主机默认选中</span>' : `<button class="btn btn-secondary btn-xs" data-action="cred-default" data-id="${c.id}">设为默认</button>`}
          <span class="spacer"></span>
          <button class="btn btn-ghost btn-xs" data-action="cred-add-node" data-id="${c.id}">添加主机</button>
        </div>
      </div>
    `).join('');
  }

  function setCredAuthType(type) {
    state.credAuthType = type;
    document.querySelectorAll('#cred-auth-seg .seg-btn').forEach((b) => b.classList.toggle('active', b.dataset.credAuth === type));
    $('cred-password-fields').classList.toggle('hidden', type !== 'password');
    $('cred-key-fields').classList.toggle('hidden', type !== 'key');
  }

  function openCredModal(cred = null) {
    $('cred-form').reset();
    $('cred-id').value = cred ? cred.id : '';
    $('cred-modal-title').textContent = cred ? '编辑凭据' : '新建凭据';
    $('cred-name').value = cred?.name || '';
    $('cred-username').value = cred?.username || 'root';
    $('cred-notes').value = cred?.notes || '';
    $('cred-is-default').checked = cred ? Boolean(cred.isDefault) : state.credentials.length === 0;
    $('cred-password-hint').textContent = cred?.hasPassword ? '（已保存，留空保留）' : '';
    $('cred-key-hint').textContent = cred?.hasPrivateKey ? '（已保存，留空保留）' : '';
    $('cred-sync-wrap').classList.toggle('hidden', !cred || cred.usageCount === 0);
    $('cred-sync-nodes').checked = true;
    setCredAuthType(cred?.authType || 'password');
    openModal('cred-modal');
  }

  // Command Templates
  function renderScriptCategoryOptions() {
    const sel = $('scripts-filter-cat');
    if (!sel) return;
    const prev = sel.value;
    const cats = Array.from(new Set(state.scripts.map((s) => s.category || '自定义')));
    sel.innerHTML = '<option value="">全部分类</option>' + cats.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
    sel.value = prev;
  }

  function renderScripts() {
    const tbody = $('scripts-tbody');
    if (!tbody) return;
    const q = ($('scripts-search')?.value || '').trim().toLowerCase();
    const cat = $('scripts-filter-cat')?.value || '';
    const list = state.scripts.filter((s) => (!cat || s.category === cat) && (!q || `${s.name} ${s.category} ${s.command} ${s.description}`.toLowerCase().includes(q)));
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">暂无匹配的命令模板。</td></tr>';
      return;
    }
    tbody.innerHTML = list.map((s) => `
      <tr>
        <td><strong>${esc(s.name)}</strong>${s.description ? `<div class="rule-sub">${esc(s.description)}</div>` : ''}</td>
        <td><span class="badge">${esc(s.category)}</span></td>
        <td><code class="script-cmd-preview" title="${esc(s.command)}">${esc(s.command.replace(/\n/g, ' ; '))}</code></td>
        <td>${s.confirmBeforeRun ? '<span class="badge badge-warn">二次确认</span>' : '<span class="muted-text">直接发送</span>'}</td>
        <td class="text-right">
          <div class="row-actions">
            <button class="icon-btn" title="复制命令" data-action="script-copy" data-id="${s.id}">${ICONS.copy}</button>
            <button class="icon-btn" title="编辑" data-action="script-edit" data-id="${s.id}">${ICONS.edit}</button>
            <button class="icon-btn danger" title="删除" data-action="script-delete" data-id="${s.id}">${ICONS.trash}</button>
          </div>
        </td>
      </tr>
    `).join('');
  }

  function renderDrawerScripts() {
    const box = $('drawer-scripts-list');
    if (!box) return;
    const q = ($('drawer-scripts-search')?.value || '').trim().toLowerCase();
    const list = state.scripts.filter((s) => !q || `${s.name} ${s.category} ${s.command} ${s.description}`.toLowerCase().includes(q));
    if (!list.length) {
      box.innerHTML = '<div class="muted-text" style="text-align:center;padding:24px 8px;">无匹配模板</div>';
      return;
    }
    const groups = new Map();
    for (const s of list) {
      const cat = s.category || '自定义';
      if (!groups.has(cat)) groups.set(cat, []);
      groups.get(cat).push(s);
    }
    const html = [];
    for (const [cat, items] of groups.entries()) {
      html.push(`<div class="drawer-cat-title">${esc(cat)}</div>`);
      for (const s of items) {
        html.push(`
          <div class="drawer-script-item" data-action="drawer-run-script" data-id="${s.id}" title="${esc(s.command)}">
            <div class="drawer-script-top">
              <span class="drawer-script-name">${esc(s.name)} ${s.confirmBeforeRun ? '<span style="color:#f59e0b;">·</span>' : ''}</span>
              <span class="drawer-script-actions">
                <button type="button" title="编辑" data-action="script-edit" data-id="${s.id}">✎</button>
                <button type="button" class="del" title="删除" data-action="script-delete" data-id="${s.id}">✕</button>
              </span>
            </div>
            ${s.description ? `<div class="drawer-script-desc">${esc(s.description)}</div>` : `<div class="drawer-script-desc mono">${esc(s.command.replace(/\n/g, ' ; '))}</div>`}
          </div>
        `);
      }
    }
    box.innerHTML = html.join('');
  }

  function openScriptModal(script = null) {
    $('script-form').reset();
    $('script-id').value = script ? script.id : '';
    $('script-modal-title').textContent = script ? '编辑命令模板' : '新建命令模板';
    $('script-name').value = script?.name || '';
    $('script-category').value = script?.category || '自定义';
    $('script-desc').value = script?.description || '';
    $('script-command').value = script?.command || '';
    $('script-confirm').checked = Boolean(script?.confirmBeforeRun);
    openModal('script-modal');
  }

  function sendScriptToTerminal(script) {
    if (!state.sshWs || state.sshWs.readyState !== 1) return toast('SSH 会话未连接', 'warning');
    const autoExec = $('drawer-auto-exec')?.checked !== false;
    const doSend = () => {
      const normalized = String(script.command || '').replace(/\r\n/g, '\n');
      state.sshWs.send(JSON.stringify({ type: 'data', data: autoExec ? `${normalized}\n` : normalized }));
      if (state.term) state.term.focus();
      toast(autoExec ? `已执行：${script.name}` : `已填入：${script.name}`, 'info', 1600);
    };
    if (autoExec && script.confirmBeforeRun) confirmAction('执行确认', `确定执行「${script.name}」吗？\n\n${script.command}`, doSend);
    else doSend();
  }

  // Rule Modal
  function updateRulePreview() {
    const gwId = $('rule-gateway-id')?.value;
    const pub = (gwId ? gatewayPublicHost(gwId) : effectivePublicHost()) || 'entry';
    const lp = $('rule-listen-port').value || '?';
    const th = $('rule-target-host').value || '?';
    const tp = $('rule-target-port').value || '?';
    $('rule-preview').textContent = `${$('rule-protocol').value.toUpperCase()} · ${pub}:${lp}  →  ${th}:${tp}`;
  }

  async function suggestFreePort(base = null) {
    const gwId = $('rule-gateway-id')?.value || '';
    const params = new URLSearchParams();
    if (base) params.set('base', String(base));
    if (gwId) params.set('gatewayId', String(gwId));
    const data = await api(`/api/rules/suggest-port${params.toString() ? `?${params}` : ''}`);
    if (data.port) { $('rule-listen-port').value = data.port; updateRulePreview(); }
  }

  async function openRuleModal(rule = null, prefill = null) {
    if (!rule && !state.gateways.length) {
      toast('请先接入至少一台转发机', 'warning');
      switchTab('gateways');
      openGwModal();
      return;
    }
    renderGatewaySelectOptions();
    renderNodeFilterOptions();
    $('rule-form').reset();
    $('rule-id').value = rule ? rule.id : '';
    $('rule-modal-title').textContent = rule ? '编辑转发规则' : '新建转发规则';

    const src = rule || prefill || {};
    $('rule-gateway-id').value = String(src.gatewayId || Number($('rules-filter-gw')?.value) || defaultGatewayId());
    $('rule-node-id').value = src.nodeId || '';
    $('rule-name').value = src.name || '';
    $('rule-protocol').value = src.protocol || 'tcp';
    $('rule-listen-host').value = src.listenHost || '0.0.0.0';
    $('rule-listen-port').value = src.listenPort || '';
    $('rule-target-host').value = src.targetHost || '';
    $('rule-target-port').value = src.targetPort || '';
    $('rule-notes').value = src.notes || '';
    const limitBytes = Number(src.trafficLimitBytes || 0);
    $('rule-traffic-limit-gb').value = limitBytes > 0 ? String(Number((limitBytes / (1024 * 1024 * 1024)).toFixed(3))) : '';
    $('rule-enabled').checked = src.enabled !== undefined ? Boolean(src.enabled) : true;
    updateRulePreview();
    openModal('rule-modal');
    if (!rule && !src.listenPort) await suggestFreePort(prefill?.preferredBase || null);
  }

  function renderQuotaModalState(rule) {
    if (!rule) return;
    $('quota-rule-id').value = rule.id;
    $('quota-modal-title').textContent = `流量配额 · ${rule.name}`;
    const pubHost = rule.gatewayPublicHost || gatewayPublicHost(rule.gatewayId);
    $('quota-modal-subtitle').textContent = `${pubHost}:${rule.listenPort} → ${rule.targetHost}:${rule.targetPort}`;

    const used = Number(rule.bytesIn || 0) + Number(rule.bytesOut || 0);
    const limit = Number(rule.trafficLimitBytes || 0);
    const badge = $('quota-summary-badge');
    const bar = $('quota-summary-bar');
    if (limit > 0) {
      const pctRaw = (used / limit) * 100;
      const pctBar = Math.min(100, Math.round(pctRaw));
      const cls = pctRaw >= 100 || rule.quotaExceeded ? 'danger' : (pctRaw >= 80 ? 'warn' : '');
      $('quota-summary-value').textContent = `${formatBytes(used)} / ${formatBytes(limit)} (${pctBar}%)`;
      bar.style.width = `${pctBar}%`;
      bar.className = `quota-bar-fill ${cls}`;
      badge.className = `badge ${rule.quotaExceeded ? 'badge-offline' : (pctRaw >= 80 ? 'badge-warn' : 'badge-online')}`;
      badge.textContent = rule.quotaExceeded ? '超额暂停' : '配额生效中';
      $('quota-add-section').classList.remove('hidden');
      $('quota-set-section').classList.add('hidden');
      $('quota-unlimited-btn').classList.remove('hidden');
    } else {
      $('quota-summary-value').textContent = `${formatBytes(used)} / 不限`;
      bar.style.width = '0%';
      bar.className = 'quota-bar-fill';
      badge.className = 'badge';
      badge.textContent = '不限流量';
      $('quota-add-section').classList.add('hidden');
      $('quota-set-section').classList.remove('hidden');
      $('quota-unlimited-btn').classList.add('hidden');
    }
    $('quota-auto-resume').checked = true;
  }

  function openQuotaModal(rule) {
    if (!rule) return;
    $('quota-add-gb').value = '';
    $('quota-set-gb').value = '';
    renderQuotaModalState(rule);
    openModal('quota-modal');
  }

  // Port Scan Modal
  async function openScanModal(nodeId) {
    const node = state.nodes.find((n) => n.id === Number(nodeId));
    if (!node) return;
    state.scanNodeId = node.id;
    $('scan-modal-title').textContent = `监听端口扫描 · ${node.name}`;
    $('scan-modal-subtitle').textContent = `${node.username}@${node.host}:${node.sshPort}`;
    $('scan-modal-body').innerHTML = '<div class="empty-state">正在通过中继节点扫描监听端口...</div>';
    openModal('scan-modal');

    try {
      const data = await api(`/api/nodes/${node.id}/scan-ports`, { method: 'POST' });
      const ports = data.ports || [];
      state.scanPortsCache = ports;
      if (!ports.length) {
        $('scan-batch-forward-btn').classList.add('hidden');
        $('scan-modal-body').innerHTML = '<div class="empty-state">未检测到监听端口</div>';
        return;
      }
      const unforwarded = ports.filter((p) => !(p.forwardedRules || []).length && !p.localOnly && p.port !== 22);
      $('scan-batch-forward-btn').classList.toggle('hidden', unforwarded.length === 0);
      $('scan-modal-body').innerHTML = `
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th style="width:36px;"></th><th>协议</th><th>端口</th><th>服务 / 进程</th><th>监听地址</th><th>状态</th><th class="text-right">操作</th></tr></thead>
            <tbody>
              ${ports.map((p, idx) => {
                const fwd = p.forwardedRules || [];
                const fwdHtml = fwd.length ? fwd.map((f) => `<span class="badge badge-online">:${f.listenPort}</span>`).join(' ') : '<span class="muted-text">未转发</span>';
                const localWarn = p.localOnly ? ' <span class="badge badge-warn">loopback</span>' : '';
                const canBatch = fwd.length === 0 && !p.localOnly && p.port !== 22;
                return `
                  <tr>
                    <td><input type="checkbox" class="scan-port-cb" data-idx="${idx}" ${canBatch ? 'checked' : ''} ${fwd.length ? 'disabled' : ''} /></td>
                    <td><span class="badge">${p.proto.toUpperCase()}</span></td>
                    <td class="mono tabular"><strong>${p.port}</strong></td>
                    <td>${esc(p.service || '-')} ${p.process ? `<span class="muted-inline">(${esc(p.process)})</span>` : ''}</td>
                    <td class="mono">${esc(p.bind)}${localWarn}</td>
                    <td>${fwdHtml}</td>
                    <td class="text-right"><button class="btn btn-xs btn-secondary" data-action="scan-forward" data-node-id="${node.id}" data-proto="${p.proto}" data-port="${p.port}" data-service="${esc(p.service || p.process || '')}">同端口转发</button></td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        </div>
      `;
    } catch (err) {
      $('scan-batch-forward-btn').classList.add('hidden');
      $('scan-modal-body').innerHTML = `<div class="entity-error">${esc(err.message)}</div>`;
    }
  }

  // Web SSH — Enhanced Terminal (Clipboard, Quick Keys, Timer, Font Scaling, Multi-line Paste Guard)
  const SSH_TERM_THEME = {
    background: '#070b14',
    foreground: '#e2e8f0',
    cursor: '#38bdf8',
    cursorAccent: '#070b14',
    selectionBackground: 'rgba(56, 189, 248, 0.3)',
    black: '#1e293b',
    red: '#fb7185',
    green: '#34d399',
    yellow: '#fbbf24',
    blue: '#60a5fa',
    magenta: '#c084fc',
    cyan: '#38bdf8',
    white: '#e2e8f0',
    brightBlack: '#64748b',
    brightRed: '#fda4af',
    brightGreen: '#6ee7b7',
    brightYellow: '#fde68a',
    brightBlue: '#93c5fd',
    brightMagenta: '#d8b4fe',
    brightCyan: '#7dd3fc',
    brightWhite: '#f8fafc',
  };

  function getSavedSshFontSize(isMobile) {
    const saved = Number(localStorage.getItem('relaygate_ssh_fontsize'));
    if (Number.isFinite(saved) && saved >= 10 && saved <= 20) return saved;
    return isMobile ? 12 : 13;
  }

  function startSshTimer() {
    stopSshTimer();
    const el = $('ssh-timer');
    if (!el) return;
    const start = Date.now();
    el.textContent = '00:00';
    state.sshTimerId = setInterval(() => {
      const sec = Math.floor((Date.now() - start) / 1000);
      const h = Math.floor(sec / 3600);
      const m = String(Math.floor((sec % 3600) / 60)).padStart(2, '0');
      const s = String(sec % 60).padStart(2, '0');
      el.textContent = h > 0 ? `${String(h).padStart(2, '0')}:${m}:${s}` : `${m}:${s}`;
    }, 1000);
  }

  function stopSshTimer() {
    if (state.sshTimerId) {
      clearInterval(state.sshTimerId);
      state.sshTimerId = null;
    }
  }

  async function copyTerminalSelection() {
    if (!state.term) return false;
    const sel = state.term.getSelection();
    if (!sel) {
      toast('请先在终端内选中要复制的文本', 'info', 1800);
      return false;
    }
    try {
      await navigator.clipboard.writeText(sel);
      toast(`已复制 ${sel.length} 个字符`, 'success', 1500);
      return true;
    } catch {
      return copyText(sel, '已复制选中内容');
    }
  }

  function sendTextToTerminalWithGuard(rawText) {
    if (!state.term || !state.sshWs || state.sshWs.readyState !== 1) {
      toast('终端未连接', 'warning', 2000);
      return;
    }
    const text = String(rawText || '').replace(/\r\n/g, '\n');
    if (!text) return;
    const lines = text.split('\n').filter((l) => l.length > 0);
    const doPaste = () => {
      if (!state.term) return;
      if (typeof state.term.paste === 'function') state.term.paste(text);
      else state.sshWs.send(JSON.stringify({ type: 'data', data: text }));
      state.term.focus();
    };
    if (lines.length >= 2) {
      const preview = lines.slice(0, 5).map((l) => (l.length > 64 ? `${l.slice(0, 64)}…` : l)).join('\n');
      confirmAction(
        '确认粘贴多行命令',
        `即将向远程终端粘贴 ${lines.length} 行文本：\n\n${preview}${lines.length > 5 ? '\n...' : ''}`,
        doPaste
      );
    } else {
      doPaste();
    }
  }

  async function pasteIntoTerminal() {
    let text = '';
    if (navigator.clipboard && typeof navigator.clipboard.readText === 'function') {
      try {
        text = await navigator.clipboard.readText();
      } catch {
        text = window.prompt('浏览器拒绝自动读取剪贴板，请在此粘贴要发送的命令：') || '';
      }
    } else {
      text = window.prompt('当前环境不支持直接读取剪贴板，请在此粘贴要发送的命令：') || '';
    }
    if (text) sendTextToTerminalWithGuard(text);
  }

  function adjustSshFontSize(delta) {
    if (!state.term) return;
    const next = Math.max(10, Math.min(20, (state.term.options.fontSize || 13) + delta));
    state.term.options.fontSize = next;
    localStorage.setItem('relaygate_ssh_fontsize', String(next));
    if (state.fitAddon) {
      try { state.fitAddon.fit(); } catch (_) {}
    }
    toast(`终端字号：${next}px`, 'info', 1200);
    state.term.focus();
  }

  function openWebSSH(nodeId) {
    const node = state.nodes.find((n) => n.id === Number(nodeId));
    if (!node) return;
    closeWebSSH(false);
    state.sshNodeId = node.id;

    $('ssh-title').textContent = `${node.name} · ${node.username}@${node.host}:${node.sshPort}`;
    $('ssh-status-dot').className = 'status-dot warn';
    $('ssh-status-text').textContent = '连接中';
    if ($('ssh-timer')) $('ssh-timer').textContent = '00:00';
    const isMobile = window.innerWidth <= 720;
    const savedCollapsed = localStorage.getItem('relaygate_ssh_drawer_collapsed');
    const drawerCollapsed = isMobile ? true : savedCollapsed === '1';
    $('ssh-scripts-drawer').classList.toggle('collapsed', drawerCollapsed);
    $('ssh-scripts-toggle').classList.toggle('active-soft', !drawerCollapsed);
    const autoCopyEl = $('ssh-auto-copy');
    if (autoCopyEl) autoCopyEl.checked = localStorage.getItem('relaygate_ssh_autocopy') === '1';
    renderDrawerScripts();
    openModal('ssh-modal');

    const container = $('terminal-container');
    container.innerHTML = '';
    const term = new window.Terminal({
      cursorBlink: true,
      cursorStyle: 'bar',
      cursorWidth: 2,
      scrollback: 5000,
      lineHeight: 1.24,
      letterSpacing: 0.15,
      macOptionIsMeta: true,
      rightClickSelectsWord: false,
      fontSize: getSavedSshFontSize(isMobile),
      fontFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      theme: SSH_TERM_THEME,
    });
    const fitAddon = new window.FitAddon.FitAddon();
    term.loadAddon(fitAddon);
    term.open(container);
    const refit = () => {
      if (state.fitAddon !== fitAddon) return;
      try { fitAddon.fit(); } catch (_) {}
    };
    refit();
    requestAnimationFrame(refit);
    term.focus();

    // Auto-copy selection when user enables "划词复制"
    term.onSelectionChange(() => {
      if (localStorage.getItem('relaygate_ssh_autocopy') !== '1') return;
      const sel = term.getSelection();
      if (sel && navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(sel).catch(() => {});
      }
    });

    // Keyboard shortcuts: Ctrl+Shift+C / Cmd+C (when selected) copy; Ctrl+Shift+V / Cmd+V paste with guard
    term.attachCustomKeyEventHandler((ev) => {
      if (ev.type !== 'keydown') return true;
      const key = ev.key.toLowerCase();
      const modCopy = (ev.ctrlKey && ev.shiftKey && key === 'c') || (ev.metaKey && !ev.ctrlKey && key === 'c' && term.hasSelection());
      if (modCopy) {
        ev.preventDefault();
        copyTerminalSelection();
        return false;
      }
      const modPaste = (ev.ctrlKey && ev.shiftKey && key === 'v') || (ev.metaKey && !ev.ctrlKey && key === 'v');
      if (modPaste) {
        ev.preventDefault();
        pasteIntoTerminal();
        return false;
      }
      return true;
    });

    // Classic PuTTY/FinalShell right-click: copy if selected, else paste
    container.oncontextmenu = (ev) => {
      ev.preventDefault();
      if (term.hasSelection()) {
        copyTerminalSelection().then(() => term.clearSelection());
      } else {
        pasteIntoTerminal();
      }
    };

    state.term = term;
    state.fitAddon = fitAddon;
    if (window.ResizeObserver) {
      const ro = new ResizeObserver(() => refit());
      ro.observe(container);
      state.termResizeObserver = ro;
    }

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/ssh/${node.id}?cols=${term.cols}&rows=${term.rows}`);
    state.sshWs = ws;

    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'data') term.write(msg.data);
        else if (msg.type === 'ready') {
          $('ssh-status-dot').className = 'status-dot online';
          $('ssh-status-text').textContent = '已连接';
          startSshTimer();
          refit();
          term.focus();
        }
        else if (msg.type === 'status') { $('ssh-status-text').textContent = msg.message; }
        else if (msg.type === 'error') {
          stopSshTimer();
          $('ssh-status-dot').className = 'status-dot offline';
          $('ssh-status-text').textContent = '失败';
          term.writeln(`\r\n\x1b[31m[错误] ${msg.message}\x1b[0m`);
        }
        else if (msg.type === 'exit') {
          stopSshTimer();
          $('ssh-status-dot').className = 'status-dot warn';
          $('ssh-status-text').textContent = '已断开';
          term.writeln(`\r\n\x1b[33m[${msg.message}]\x1b[0m`);
        }
      } catch (_) {}
    };
    ws.onclose = () => {
      if (state.sshWs === ws) {
        stopSshTimer();
        $('ssh-status-dot').className = 'status-dot offline';
        if ($('ssh-status-text').textContent === '已连接') $('ssh-status-text').textContent = '已断开';
      }
    };
    term.onData((data) => { if (ws.readyState === 1) ws.send(JSON.stringify({ type: 'data', data })); });
    term.onResize(({ cols, rows }) => { if (ws.readyState === 1) ws.send(JSON.stringify({ type: 'resize', cols, rows })); });
  }

  function closeWebSSH(hideModal = true) {
    stopSshTimer();
    if (state.termResizeObserver) { try { state.termResizeObserver.disconnect(); } catch (_) {} state.termResizeObserver = null; }
    if (state.sshWs) { const ws = state.sshWs; state.sshWs = null; try { ws.close(); } catch (_) {} }
    if (state.term) { try { state.term.dispose(); } catch (_) {} state.term = null; state.fitAddon = null; }
    if (hideModal) { $('ssh-modal-box').classList.remove('fullscreen'); closeModal('ssh-modal'); }
  }

  // Quick Command Palette (Ctrl/Cmd + K)
  function buildCmdkItems(query) {
    const q = String(query || '').trim().toLowerCase();
    const items = [];
    const navItems = [
      ['overview', '跳转至：总览', 'Overview'],
      ['gateways', '跳转至：中继节点', 'Relays'],
      ['nodes', '跳转至：目标主机', 'Hosts'],
      ['rules', '跳转至：转发规则', 'Rules'],
      ['credentials', '跳转至：凭据管理', 'Credentials'],
      ['scripts', '跳转至：命令模板', 'Templates'],
      ['logs', '跳转至：审计日志', 'Audit Logs'],
      ['settings', '跳转至：系统设置', 'Settings'],
    ];
    for (const [tab, label, sub] of navItems) {
      items.push({ group: '导航', label, sub, run: () => switchTab(tab) });
    }
    items.push({ group: '快捷操作', label: '接入中继节点', sub: 'New Relay', run: () => openGwModal() });
    items.push({ group: '快捷操作', label: '添加目标主机', sub: 'New Host', run: () => openNodeModal() });
    items.push({ group: '快捷操作', label: '批量添加主机', sub: 'Batch Import', run: () => $('nodes-batch-add-btn').click() });
    items.push({ group: '快捷操作', label: '新建转发规则', sub: 'New Rule', run: () => openRuleModal() });
    items.push({ group: '快捷操作', label: '切换明暗主题', sub: 'Toggle Theme', run: () => toggleTheme() });
    for (const n of state.nodes) {
      const isWin = n.nodeType === 'windows' || Number(n.sshPort) === 3389;
      items.push({
        group: '目标主机',
        label: isWin ? `RDP：${n.name}` : `SSH 终端：${n.name}`,
        sub: `${n.host}:${n.sshPort}`,
        run: () => {
          if (isWin) {
            const btn = document.querySelector(`[data-action="node-quick-rdp"][data-id="${n.id}"]`);
            if (btn) btn.click();
            else switchTab('nodes');
          } else {
            openWebSSH(n.id);
          }
        },
      });
    }
    return q ? items.filter((it) => `${it.label} ${it.sub} ${it.group}`.toLowerCase().includes(q)) : items;
  }

  let cmdkCurrentItems = [];
  function renderCmdkList(query = '') {
    cmdkCurrentItems = buildCmdkItems(query);
    const box = $('cmdk-list');
    if (!cmdkCurrentItems.length) {
      box.innerHTML = '<div class="empty-state" style="padding:24px;">无匹配项</div>';
      return;
    }
    const groups = new Map();
    cmdkCurrentItems.forEach((it, idx) => {
      if (!groups.has(it.group)) groups.set(it.group, []);
      groups.get(it.group).push({ ...it, idx });
    });
    const html = [];
    for (const [gName, list] of groups.entries()) {
      html.push(`<div class="cmdk-group-title">${esc(gName)}</div>`);
      for (const it of list) {
        html.push(`<button type="button" class="cmdk-item" data-cmdk-idx="${it.idx}"><span>${esc(it.label)}</span><span class="cmdk-item-sub">${esc(it.sub)}</span></button>`);
      }
    }
    box.innerHTML = html.join('');
  }

  function openCmdk() {
    if (!state.user) return;
    $('cmdk-input').value = '';
    renderCmdkList('');
    openModal('cmdk-modal');
    setTimeout(() => $('cmdk-input').focus(), 20);
  }

  function bindEvents() {
    window.addEventListener('resize', () => {
      if (state.fitAddon && !$('ssh-modal').classList.contains('hidden')) try { state.fitAddon.fit(); } catch (_) {}
    });
    window.addEventListener('hashchange', () => {
      if (!state.user) return;
      const hashTab = (window.location.hash || '').replace(/^#/, '').trim();
      if (hashTab && TAB_META[hashTab] && hashTab !== state.activeTab) {
        switchTab(hashTab, { updateHistory: false });
      }
    });
    $('rules-tbody').addEventListener('pointerdown', () => { state.pointerDownInRules = true; });
    window.addEventListener('pointerup', () => { state.pointerDownInRules = false; });
    $('cmdk-trigger').addEventListener('click', openCmdk);
    $('cmdk-input').addEventListener('input', (e) => renderCmdkList(e.target.value));
    $('cmdk-input').addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && cmdkCurrentItems.length > 0) {
        e.preventDefault();
        closeModal('cmdk-modal');
        cmdkCurrentItems[0].run();
      }
    });
    $('cmdk-list').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-cmdk-idx]');
      if (!btn) return;
      const item = cmdkCurrentItems[Number(btn.dataset.cmdkIdx)];
      closeModal('cmdk-modal');
      if (item) item.run();
    });
    document.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        openCmdk();
        return;
      }
      if (e.key === 'Escape') ['cmdk-modal', 'node-modal', 'batch-node-modal', 'rule-modal', 'quota-modal', 'scan-modal', 'cred-modal', 'script-modal', 'gw-modal', 'agent-cmd-modal', 'confirm-modal'].forEach(closeModal);
    });

    $('login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = $('login-error');
      errBox.classList.add('hidden');
      const btn = $('login-submit');
      btn.disabled = true;
      btn.textContent = '登录中...';
      try {
        await api('/api/auth/login', { method: 'POST', body: { username: $('login-username').value.trim(), password: $('login-password').value } });
        await checkAuth();
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove('hidden');
      } finally {
        btn.disabled = false;
        btn.innerHTML = '<span>进入控制台</span><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>';
      }
    });

    $('logout-btn').addEventListener('click', async () => { try { await api('/api/auth/logout', { method: 'POST' }); } catch (_) {} state.user = null; showLogin(); });
    $('theme-toggle').addEventListener('click', toggleTheme);
    const loginThemeBtn = $('login-theme-toggle');
    if (loginThemeBtn) loginThemeBtn.addEventListener('click', toggleTheme);
    document.querySelectorAll('[data-quick-action]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const act = btn.dataset.quickAction;
        if (act === 'add-gw') openGwModal();
        else if (act === 'add-node') openNodeModal();
        else if (act === 'batch-node') $('nodes-batch-add-btn').click();
        else if (act === 'add-rule') openRuleModal();
        else if (act === 'cmdk') openCmdk();
      });
    });
    document.querySelectorAll('.nav-item').forEach((btn) => btn.addEventListener('click', () => switchTab(btn.dataset.tab)));
    document.querySelectorAll('[data-goto-tab]').forEach((btn) => btn.addEventListener('click', () => switchTab(btn.dataset.gotoTab)));
    $('menu-toggle').addEventListener('click', () => { $('sidebar').classList.add('open'); $('sidebar-backdrop').classList.remove('hidden'); });
    $('sidebar-close').addEventListener('click', () => { $('sidebar').classList.remove('open'); $('sidebar-backdrop').classList.add('hidden'); });
    $('sidebar-backdrop').addEventListener('click', () => { $('sidebar').classList.remove('open'); $('sidebar-backdrop').classList.add('hidden'); });
    document.querySelectorAll('.mbn-item[data-mbn-tab]').forEach((btn) => btn.addEventListener('click', () => switchTab(btn.dataset.mbnTab)));
    const mbnMore = $('mbn-more-btn');
    if (mbnMore) mbnMore.addEventListener('click', () => { $('sidebar').classList.add('open'); $('sidebar-backdrop').classList.remove('hidden'); });

    // Contextual single topbar action
    $('topbar-primary-btn').addEventListener('click', () => {
      if (state.activeTab === 'overview' || state.activeTab === 'gateways') openGwModal();
      else if (state.activeTab === 'nodes') openNodeModal();
      else if (state.activeTab === 'rules') openRuleModal();
      else if (state.activeTab === 'credentials') openCredModal();
      else if (state.activeTab === 'scripts') openScriptModal();
      else if (state.activeTab === 'logs') loadLogs();
    });

    $('gws-add-btn').addEventListener('click', () => openGwModal());
    $('nodes-add-btn').addEventListener('click', () => openNodeModal());
    $('nodes-batch-add-btn').addEventListener('click', () => {
      if (!state.gateways.length) {
        toast('请先接入至少一台转发机', 'warning');
        switchTab('gateways');
        openGwModal();
        return;
      }
      renderGatewaySelectOptions();
      renderNodeCredentialOptions();
      $('batch-node-form').reset();
      $('batch-gw-id').value = String(Number($('nodes-filter-gw')?.value) || defaultGatewayId());
      $('batch-cred-wrap').classList.remove('hidden');
      $('batch-parse-count').textContent = '已识别 0 台';
      openModal('batch-node-modal');
    });
    $('batch-node-type').addEventListener('change', (e) => {
      $('batch-cred-wrap').classList.toggle('hidden', e.target.value === 'windows');
    });
    $('batch-hosts-text').addEventListener('input', (e) => {
      const cnt = parseBatchHostsText(e.target.value).length;
      $('batch-parse-count').textContent = `已识别 ${cnt} 台`;
    });
    $('batch-node-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const entries = parseBatchHostsText($('batch-hosts-text').value);
      if (!entries.length) return toast('请至少填写一行主机地址', 'warning');
      const nodeType = $('batch-node-type').value;
      const credId = nodeType === 'linux' && $('batch-cred-id').value ? Number($('batch-cred-id').value) : null;
      if (nodeType === 'linux' && !credId) return toast('请先选择或创建一个 SSH 凭据模板', 'warning');
      const btn = $('batch-node-save-btn');
      btn.disabled = true;
      btn.textContent = '添加中...';
      try {
        const res = await api('/api/nodes/batch', {
          method: 'POST',
          body: { gatewayId: Number($('batch-gw-id').value), nodeType, credentialId: credId, entries },
        });
        toast(`已批量添加 ${res.created} 台主机${res.failed?.length ? `（跳过 ${res.failed.length} 条无效行）` : ''}`, 'success');
        closeModal('batch-node-modal');
        await Promise.all([loadNodes(), loadCredentials(), loadGateways()]);
      } catch (err) { toast(err.message, 'error'); } finally { btn.disabled = false; btn.textContent = '批量添加'; }
    });
    $('rules-add-btn').addEventListener('click', () => openRuleModal());
    $('creds-add-btn').addEventListener('click', () => openCredModal());
    $('scripts-add-btn').addEventListener('click', () => openScriptModal());
    $('drawer-add-script').addEventListener('click', () => openScriptModal());

    $('copy-agent-cmd-btn').addEventListener('click', () => copyText($('agent-cmd-text').textContent.trim(), '已复制接入命令'));
    $('copy-sg-ports').addEventListener('click', () => {
      const byGw = state.exposedPorts?.byGateway || [];
      if (!byGw.length) return toast('暂无启用端口', 'warning');
      copyText(byGw.map((g) => `[${g.gatewayName}] ${[g.tcp.length ? `TCP:${g.tcp.join(',')}` : '', g.udp.length ? `UDP:${g.udp.join(',')}` : ''].filter(Boolean).join(' ')}`).join('\n'), '已复制全部放行端口');
    });

    $('gw-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = $('gw-id').value;
      const payload = { name: $('gw-name').value.trim(), publicHost: $('gw-public-host').value.trim(), notes: $('gw-notes').value.trim() };
      const btn = $('gw-save-btn');
      btn.disabled = true;
      try {
        if (id) {
          await api(`/api/gateways/${id}`, { method: 'PUT', body: payload });
          toast('已更新中继节点', 'success');
          closeModal('gw-modal');
          await Promise.all([loadGateways(), loadNodes(), loadRules()]);
        } else {
          const res = await api('/api/gateways', { method: 'POST', body: payload });
          closeModal('gw-modal');
          await loadGateways();
          showAgentInstallModal(res.gateway.name, res.installCommand);
        }
      } catch (err) { toast(err.message, 'error'); } finally { btn.disabled = false; }
    });

    $('nodes-search').addEventListener('input', renderNodes);
    $('nodes-filter-gw').addEventListener('change', renderNodes);
    document.querySelectorAll('#nodes-type-filter .fp-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.nodeTypeFilter = btn.dataset.nodeFilter || '';
        document.querySelectorAll('#nodes-type-filter .fp-btn').forEach((b) => b.classList.toggle('active', b === btn));
        renderNodes();
      });
    });
    document.querySelectorAll('#node-type-seg .seg-btn').forEach((btn) => btn.addEventListener('click', () => setNodeType(btn.dataset.nodeType)));
    $('rules-search').addEventListener('input', renderRules);
    $('rules-filter-gw').addEventListener('change', renderRules);
    $('rules-filter-node').addEventListener('change', renderRules);
    $('rules-filter-proto').addEventListener('change', renderRules);
    $('rules-filter-status').addEventListener('change', renderRules);

    $('nodes-check-all').addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      const prev = btn.textContent;
      btn.textContent = '检测中...';
      try {
        const gwId = $('nodes-filter-gw')?.value ? Number($('nodes-filter-gw').value) : null;
        const data = await api('/api/nodes/check-all', { method: 'POST', body: gwId ? { gatewayId: gwId } : {} });
        state.nodes = data.nodes || [];
        renderNodes();
        renderOverviewKpis();
        renderTopology();
        toast('状态检测完成', 'success');
      } catch (err) { toast(err.message, 'error'); } finally { btn.disabled = false; btn.textContent = prev; }
    });

    $('rules-start-all').addEventListener('click', () => confirmAction('批量启用', '确定启用全部转发规则吗？', async () => {
      const data = await api('/api/rules/batch', { method: 'POST', body: { action: 'start' } });
      state.rules = data.rules || [];
      renderRules();
      renderTopology();
      if (data.skippedQuota > 0) toast(`已启用可用规则（跳过 ${data.skippedQuota} 条超额暂停规则）`, 'warning', 4500);
      else toast('已全部启用', 'success');
    }));
    $('rules-stop-all').addEventListener('click', () => confirmAction('批量停用', '确定停用全部转发规则吗？当前连接将被中断。', async () => {
      const data = await api('/api/rules/batch', { method: 'POST', body: { action: 'stop' } });
      state.rules = data.rules || [];
      renderRules();
      renderTopology();
      toast('已全部停用', 'success');
    }));

    document.querySelectorAll('[data-close-modal]').forEach((btn) => btn.addEventListener('click', () => closeModal(btn.dataset.closeModal)));
    $('confirm-ok-btn').addEventListener('click', async () => {
      const cb = state.confirmCallback;
      closeModal('confirm-modal');
      if (cb) try { await cb(); } catch (err) { toast(err.message, 'error'); }
    });

    document.querySelectorAll('[data-fill-user]').forEach((chip) => chip.addEventListener('click', () => { $('node-username').value = chip.dataset.fillUser; }));
    document.querySelectorAll('[data-fill-cred-user]').forEach((chip) => chip.addEventListener('click', () => { $('cred-username').value = chip.dataset.fillCredUser; }));
    document.querySelectorAll('#node-form .seg-btn[data-auth-type]').forEach((btn) => btn.addEventListener('click', () => setNodeAuthType(btn.dataset.authType)));
    document.querySelectorAll('#cred-auth-seg .seg-btn').forEach((btn) => btn.addEventListener('click', () => setCredAuthType(btn.dataset.credAuth)));
    $('node-credential-id').addEventListener('change', applyNodeCredentialUi);
    $('node-cred-detach-btn').addEventListener('click', () => { $('node-credential-id').value = ''; applyNodeCredentialUi(); });
    $('node-save-as-cred').addEventListener('change', (e) => $('node-save-cred-extra').classList.toggle('hidden', !e.target.checked));
    $('node-key-file').addEventListener('change', (e) => {
      const file = e.target.files?.[0]; if (!file) return;
      const reader = new FileReader();
      reader.onload = () => { $('node-private-key').value = String(reader.result || ''); toast(`已导入：${file.name}`, 'success'); };
      reader.readAsText(file);
    });
    $('cred-key-file').addEventListener('change', (e) => {
      const file = e.target.files?.[0]; if (!file) return;
      const reader = new FileReader();
      reader.onload = () => { $('cred-private-key').value = String(reader.result || ''); toast(`已导入：${file.name}`, 'success'); };
      reader.readAsText(file);
    });

    $('cred-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = $('cred-id').value;
      const payload = {
        name: $('cred-name').value.trim(), username: $('cred-username').value.trim(), authType: state.credAuthType,
        password: $('cred-password').value, privateKey: $('cred-private-key').value, passphrase: $('cred-passphrase').value,
        notes: $('cred-notes').value.trim(), isDefault: $('cred-is-default').checked, syncNodes: Boolean(id && $('cred-sync-nodes').checked),
      };
      const btn = $('cred-save-btn'); btn.disabled = true;
      try {
        if (id) {
          const res = await api(`/api/credentials/${id}`, { method: 'PUT', body: payload });
          toast(res.syncedCount > 0 ? `已更新并同步 ${res.syncedCount} 台主机` : '凭据已更新', 'success');
        } else {
          await api('/api/credentials', { method: 'POST', body: payload });
          toast('凭据已创建', 'success');
        }
        closeModal('cred-modal');
        await Promise.all([loadCredentials(), loadNodes()]);
      } catch (err) { toast(err.message, 'error'); } finally { btn.disabled = false; }
    });

    $('scripts-search').addEventListener('input', renderScripts);
    $('scripts-filter-cat').addEventListener('change', renderScripts);
    $('drawer-scripts-search').addEventListener('input', renderDrawerScripts);
    $('script-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = $('script-id').value;
      const payload = {
        name: $('script-name').value.trim(), category: $('script-category').value.trim() || '自定义',
        description: $('script-desc').value.trim(), command: $('script-command').value, confirmBeforeRun: $('script-confirm').checked,
      };
      const btn = $('script-save-btn'); btn.disabled = true;
      try {
        if (id) { await api(`/api/scripts/${id}`, { method: 'PUT', body: payload }); toast('模板已更新', 'success'); }
        else { await api('/api/scripts', { method: 'POST', body: payload }); toast('模板已创建', 'success'); }
        closeModal('script-modal');
        await loadScripts();
      } catch (err) { toast(err.message, 'error'); } finally { btn.disabled = false; }
    });

    $('node-test-btn').addEventListener('click', async () => {
      const id = $('node-id').value;
      const payload = collectNodeFormPayload();
      const box = $('node-test-result');
      box.className = 'test-result'; box.textContent = '正在探测 SSH 连通性...'; box.classList.remove('hidden');
      try {
        let res;
        if (id && !payload.password && !payload.privateKey && !payload.credentialId) {
          res = await api(`/api/nodes/${id}/check`, { method: 'POST' });
          if (!res.ok) throw new Error(res.error || '连接失败');
        } else {
          res = await api('/api/nodes/test-draft', { method: 'POST', body: payload });
        }
        const m = res.metrics;
        box.className = 'test-result ok';
        box.textContent = `连通正常 · ${m.latencyMs}ms · ${m.os || m.hostname}`;
      } catch (err) {
        box.className = 'test-result err'; box.textContent = err.message;
      }
    });

    $('node-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = $('node-id').value;
      const payload = collectNodeFormPayload();
      const btn = $('node-save-btn'); btn.disabled = true;
      try {
        if (id) { await api(`/api/nodes/${id}`, { method: 'PUT', body: payload }); toast('主机已更新', 'success'); }
        else {
          const data = await api('/api/nodes', { method: 'POST', body: payload });
          if (data.node.nodeType === 'windows') toast('RDP 主机已添加', 'success');
          else if (data.node.status === 'online') toast('主机已添加并验证在线', 'success');
          else toast(`已保存（SSH 探测未通过：${data.node.lastError || '请检查网络'}）`, 'warning', 4500);
        }
        closeModal('node-modal');
        await Promise.all([loadNodes(), loadCredentials(), loadGateways()]);
      } catch (err) { toast(err.message, 'error'); } finally { btn.disabled = false; }
    });

    $('rule-gateway-id').addEventListener('change', updateRulePreview);
    $('rule-node-id').addEventListener('change', () => {
      const node = state.nodes.find((n) => n.id === Number($('rule-node-id').value));
      if (node) {
        $('rule-gateway-id').value = String(node.gatewayId || defaultGatewayId());
        $('rule-target-host').value = node.host;
        if (!$('rule-name').value) $('rule-name').value = $('rule-target-port').value ? `${node.name}:${$('rule-target-port').value}` : node.name;
        updateRulePreview();
      }
    });
    ['rule-protocol', 'rule-listen-port', 'rule-target-host', 'rule-target-port'].forEach((id) => {
      $(id).addEventListener('input', updateRulePreview);
      $(id).addEventListener('change', updateRulePreview);
    });
    $('same-port-btn').addEventListener('click', () => {
      const tp = $('rule-target-port').value;
      if (!tp) return toast('请先填写目标端口', 'warning');
      $('rule-listen-port').value = tp;
      updateRulePreview();
    });
    $('suggest-port-btn').addEventListener('click', () => suggestFreePort());
    document.querySelectorAll('#rule-quota-presets [data-quota-gb]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const gb = Number(btn.dataset.quotaGb);
        $('rule-traffic-limit-gb').value = gb > 0 ? String(gb) : '';
      });
    });

    const runAddQuota = async (addGb) => {
      const id = Number($('quota-rule-id').value);
      if (!id) return;
      if (!Number.isFinite(addGb) || addGb <= 0) return toast('请输入大于 0 的追加流量 (GB)', 'warning');
      try {
        const res = await api(`/api/rules/${id}/add-quota`, {
          method: 'POST',
          body: { addGb, autoEnable: $('quota-auto-resume').checked },
        });
        if (res.warning) toast(res.warning, 'warning', 4500);
        else toast(res.resumed ? `已追加 ${addGb} GB 并恢复转发` : `已追加 ${addGb} GB 配额`, 'success');
        $('quota-add-gb').value = '';
        await loadRules();
        const updated = state.rules.find((r) => r.id === id);
        if (updated) renderQuotaModalState(updated);
      } catch (err) { toast(err.message, 'error'); }
    };

    document.querySelectorAll('[data-add-quota-gb]').forEach((btn) => {
      btn.addEventListener('click', () => runAddQuota(Number(btn.dataset.addQuotaGb)));
    });
    $('quota-add-btn').addEventListener('click', () => runAddQuota(Number($('quota-add-gb').value)));
    $('quota-set-btn').addEventListener('click', async () => {
      const id = Number($('quota-rule-id').value);
      const raw = $('quota-set-gb').value.trim();
      const gb = raw === '' ? 0 : Number(raw);
      if (!Number.isFinite(gb) || gb < 0) return toast('请输入有效的流量上限 (GB)', 'warning');
      try {
        const res = await api(`/api/rules/${id}`, { method: 'PUT', body: { trafficLimitGb: gb } });
        if (res.warning) toast(res.warning, 'warning', 4500);
        else toast(gb > 0 ? `已设置流量上限为 ${gb} GB` : '已设为不限流量', 'success');
        $('quota-set-gb').value = '';
        await loadRules();
        const updated = state.rules.find((r) => r.id === id);
        if (updated) renderQuotaModalState(updated);
      } catch (err) { toast(err.message, 'error'); }
    });
    $('quota-unlimited-btn').addEventListener('click', async () => {
      const id = Number($('quota-rule-id').value);
      if (!id) return;
      const cur = state.rules.find((r) => r.id === id);
      const shouldResume = Boolean(cur && !cur.enabled && cur.quotaExceeded && $('quota-auto-resume').checked);
      try {
        await api(`/api/rules/${id}`, {
          method: 'PUT',
          body: shouldResume ? { trafficLimitGb: 0, enabled: true } : { trafficLimitGb: 0 },
        });
        toast(shouldResume ? '已设为不限流量并恢复转发' : '已设为不限流量', 'success');
        await loadRules();
        const updated = state.rules.find((r) => r.id === id);
        if (updated) renderQuotaModalState(updated);
      } catch (err) { toast(err.message, 'error'); }
    });
    $('quota-reset-btn').addEventListener('click', async () => {
      const id = Number($('quota-rule-id').value);
      if (!id) return;
      try {
        const res = await api(`/api/rules/${id}/reset-traffic`, { method: 'POST', body: { autoEnable: $('quota-auto-resume').checked } });
        if (res.warning) toast(res.warning, 'warning', 4500);
        else toast(res.resumed ? '流量已重置并恢复转发' : '流量计数已重置', 'success');
        await loadRules();
        const updated = state.rules.find((r) => r.id === id);
        if (updated) renderQuotaModalState(updated);
      } catch (err) { toast(err.message, 'error'); }
    });

    $('rule-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = $('rule-id').value;
      const limitGbRaw = $('rule-traffic-limit-gb').value.trim();
      const payload = {
        gatewayId: Number($('rule-gateway-id').value || defaultGatewayId()),
        nodeId: $('rule-node-id').value ? Number($('rule-node-id').value) : null,
        name: $('rule-name').value.trim(), protocol: $('rule-protocol').value,
        listenHost: $('rule-listen-host').value.trim() || '0.0.0.0', listenPort: Number($('rule-listen-port').value),
        targetHost: $('rule-target-host').value.trim(), targetPort: Number($('rule-target-port').value),
        trafficLimitGb: limitGbRaw === '' ? 0 : Number(limitGbRaw),
        notes: $('rule-notes').value.trim(), enabled: $('rule-enabled').checked,
      };
      const btn = $('rule-save-btn'); btn.disabled = true;
      try {
        const res = id ? await api(`/api/rules/${id}`, { method: 'PUT', body: payload }) : await api('/api/rules', { method: 'POST', body: payload });
        if (res.warning) toast(res.warning, 'warning', 4500);
        else toast(id ? '规则已更新' : '规则已创建', 'success');
        closeModal('rule-modal');
        await Promise.all([loadRules(), loadNodes(), loadGateways()]);
      } catch (err) { toast(err.message, 'error'); } finally { btn.disabled = false; }
    });

    $('scan-rescan-btn').addEventListener('click', () => { if (state.scanNodeId) openScanModal(state.scanNodeId); });
    $('scan-batch-forward-btn').addEventListener('click', async () => {
      const node = state.nodes.find((n) => n.id === Number(state.scanNodeId));
      if (!node) return;
      const cbs = Array.from(document.querySelectorAll('.scan-port-cb:checked:not(:disabled)'));
      if (!cbs.length) return toast('请先勾选要转发的端口', 'warning');
      let okCount = 0;
      const errs = [];
      for (const cb of cbs) {
        const p = state.scanPortsCache[Number(cb.dataset.idx)];
        if (!p) continue;
        try {
          await api('/api/rules', {
            method: 'POST',
            body: {
              gatewayId: node.gatewayId,
              nodeId: node.id,
              name: `${node.name}-${p.service || p.port}`,
              protocol: p.proto,
              listenHost: '0.0.0.0',
              listenPort: p.port,
              targetHost: node.host,
              targetPort: p.port,
              enabled: true,
            },
          });
          okCount += 1;
        } catch (err) {
          errs.push(`:${p.port} ${err.message}`);
        }
      }
      if (okCount > 0) toast(`已批量创建 ${okCount} 条同端口转发规则`, 'success');
      if (errs.length) toast(`部分失败：${errs.join('；')}`, 'warning', 5000);
      closeModal('scan-modal');
      await Promise.all([loadRules(), loadNodes(), loadGateways()]);
    });
    $('ssh-scripts-toggle').addEventListener('click', () => {
      const collapsed = $('ssh-scripts-drawer').classList.toggle('collapsed');
      $('ssh-scripts-toggle').classList.toggle('active-soft', !collapsed);
      localStorage.setItem('relaygate_ssh_drawer_collapsed', collapsed ? '1' : '0');
      setTimeout(() => { if (state.fitAddon) state.fitAddon.fit(); }, 60);
    });
    if ($('ssh-copy-btn')) $('ssh-copy-btn').addEventListener('click', () => copyTerminalSelection());
    if ($('ssh-paste-btn')) $('ssh-paste-btn').addEventListener('click', () => pasteIntoTerminal());
    if ($('ssh-clear-btn')) $('ssh-clear-btn').addEventListener('click', () => {
      if (state.sshWs && state.sshWs.readyState === 1) state.sshWs.send(JSON.stringify({ type: 'data', data: '\x0c' }));
      if (state.term) state.term.focus();
    });
    if ($('ssh-font-dec')) $('ssh-font-dec').addEventListener('click', () => adjustSshFontSize(-1));
    if ($('ssh-font-inc')) $('ssh-font-inc').addEventListener('click', () => adjustSshFontSize(1));
    if ($('ssh-auto-copy')) $('ssh-auto-copy').addEventListener('change', (e) => {
      localStorage.setItem('relaygate_ssh_autocopy', e.target.checked ? '1' : '0');
      toast(e.target.checked ? '已开启划词自动复制' : '已关闭划词自动复制', 'info', 1400);
    });
    const keybar = $('terminal-keybar');
    if (keybar) {
      keybar.addEventListener('click', (e) => {
        const btn = e.target.closest('[data-term-key]');
        if (!btn) return;
        const k = btn.dataset.termKey;
        if (k === 'copy') { copyTerminalSelection(); return; }
        if (k === 'paste') { pasteIntoTerminal(); return; }
        const seqMap = {
          esc: '\x1b',
          tab: '\t',
          'ctrl-c': '\x03',
          'ctrl-d': '\x04',
          'ctrl-z': '\x1a',
          'ctrl-l': '\x0c',
          up: '\x1b[A',
          down: '\x1b[B',
          right: '\x1b[C',
          left: '\x1b[D',
          home: '\x1b[H',
          end: '\x1b[F',
        };
        const seq = seqMap[k];
        if (seq && state.sshWs && state.sshWs.readyState === 1) {
          state.sshWs.send(JSON.stringify({ type: 'data', data: seq }));
        }
        if (state.term) state.term.focus();
      });
    }
    $('ssh-close-btn').addEventListener('click', () => closeWebSSH(true));
    $('ssh-reconnect-btn').addEventListener('click', () => { if (state.sshNodeId) openWebSSH(state.sshNodeId); });
    $('ssh-fullscreen-btn').addEventListener('click', () => {
      const isFull = $('ssh-modal-box').classList.toggle('fullscreen');
      $('ssh-fullscreen-btn').textContent = isFull ? '还原' : '全屏';
      setTimeout(() => { if (state.fitAddon) state.fitAddon.fit(); }, 80);
    });

    $('logs-refresh-btn').addEventListener('click', loadLogs);
    $('detect-public-ip-btn').addEventListener('click', async () => {
      try { const data = await api('/api/system/detect-public-ip', { method: 'POST' }); $('set-public-host').value = data.ip; toast(`已探测：${data.ip}`, 'success'); }
      catch (err) { toast(err.message, 'error'); }
    });
    $('settings-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('/api/system/settings', { method: 'PUT', body: { panel_name: $('set-panel-name').value.trim(), public_host: $('set-public-host').value.trim(), port_range_start: $('set-port-start').value, port_range_end: $('set-port-end').value, monitor_interval_min: $('set-monitor-interval').value } });
        toast('配置已保存', 'success');
        await loadOverview();
        renderTopology();
      } catch (err) { toast(err.message, 'error'); }
    });
    $('password-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const np = $('pw-new').value;
      if (np && np !== $('pw-confirm').value) return toast('两次输入的新密码不一致', 'error');
      try {
        const data = await api('/api/auth/password', { method: 'POST', body: { currentPassword: $('pw-current').value, newUsername: $('pw-username').value.trim(), newPassword: np } });
        state.user = data.user;
        $('current-username').textContent = data.user.username;
        $('user-avatar').textContent = (data.user.username || 'A').slice(0, 1).toUpperCase();
        $('pw-current').value = ''; $('pw-new').value = ''; $('pw-confirm').value = '';
        if (np) $('init-cred-banner').classList.add('hidden');
        toast('管理员凭据已更新', 'success');
        loadSessions();
      } catch (err) { toast(err.message, 'error'); }
    });
    $('revoke-other-sessions').addEventListener('click', () => confirmAction('注销会话', '确定注销除当前设备外的所有活跃会话吗？', async () => {
      await api('/api/auth/sessions/others', { method: 'DELETE' });
      toast('已注销其他会话', 'success');
      loadSessions();
    }));

    document.body.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-action]');
      if (!btn || btn.tagName === 'INPUT') return;
      const action = btn.dataset.action;
      const id = Number(btn.dataset.id);

      try {
        if (action === 'toggle-node-group') {
          if (state.collapsedNodeGroups.has(id)) state.collapsedNodeGroups.delete(id);
          else state.collapsedNodeGroups.add(id);
          saveCollapsedGroups();
          renderNodes();
        } else if (action === 'toggle-rule-group') {
          if (state.collapsedRuleGroups.has(id)) state.collapsedRuleGroups.delete(id);
          else state.collapsedRuleGroups.add(id);
          saveCollapsedGroups();
          renderRules();
        } else if (action === 'gw-edit') {
          const gw = state.gateways.find((g) => g.id === id);
          if (gw) openGwModal(gw);
        } else if (action === 'gw-delete') {
          const gw = state.gateways.find((g) => g.id === id);
          if (!gw) return;
          confirmAction('删除中继节点', `确定删除「${gw.name}」吗？其下属目标主机与转发规则将一并移除。`, async () => {
            await api(`/api/gateways/${id}`, { method: 'DELETE' });
            toast('已删除中继节点', 'success');
            await Promise.all([loadGateways(), loadNodes(), loadRules()]);
          });
        } else if (action === 'gw-reset-token') {
          const gw = state.gateways.find((g) => g.id === id);
          if (!gw) return;
          confirmAction('轮换接入 Token', `将为「${gw.name}」签发新 Token 并断开旧连接，确定继续吗？`, async () => {
            const res = await api(`/api/gateways/${id}/reset-token`, { method: 'POST' });
            await loadGateways();
            showAgentInstallModal(gw.name, res.installCommand);
          });
        } else if (action === 'gw-add-node') {
          openNodeModal(null, id);
        } else if (action === 'topo-toggle-expand') {
          if (state.expandedTopoGws.has(id)) state.expandedTopoGws.delete(id);
          else state.expandedTopoGws.add(id);
          renderTopology();
        } else if (action === 'gw-view-nodes') {
          $('nodes-filter-gw').value = String(id);
          renderNodes();
          switchTab('nodes');
        } else if (action === 'gw-view-rules') {
          $('rules-filter-gw').value = String(id);
          renderRules();
          switchTab('rules');
        } else if (action === 'sg-copy-gw') {
          const g = (state.exposedPorts?.byGateway || []).find((x) => Number(x.gatewayId) === id);
          if (!g) return;
          copyText([g.tcp.length ? `TCP:${g.tcp.join(',')}` : '', g.udp.length ? `UDP:${g.udp.join(',')}` : ''].filter(Boolean).join(' '), `已复制「${g.gatewayName}」放行端口`);
        } else if (action === 'node-check') {
          btn.disabled = true;
          const res = await api(`/api/nodes/${id}/check`, { method: 'POST' });
          toast(res.ok ? '主机在线，指标已更新' : res.error, res.ok ? 'success' : 'error');
          await loadNodes();
        } else if (action === 'node-edit') {
          const node = state.nodes.find((n) => n.id === id);
          if (node) openNodeModal(node);
        } else if (action === 'node-delete') {
          const node = state.nodes.find((n) => n.id === id);
          if (!node) return;
          confirmAction('删除目标主机', `确定删除「${node.name}」吗？关联规则将保留并转为手动目标。`, async () => {
            await api(`/api/nodes/${id}`, { method: 'DELETE' });
            toast('已删除目标主机', 'success');
            await Promise.all([loadNodes(), loadRules(), loadGateways()]);
          });
        } else if (action === 'node-ssh') {
          openWebSSH(id);
        } else if (action === 'node-scan') {
          openScanModal(id);
        } else if (action === 'node-quick-ssh') {
          const res = await api('/api/rules/quick-ssh', { method: 'POST', body: { nodeId: id } });
          const pub = res.rule?.gatewayPublicHost || gatewayPublicHost(res.rule?.gatewayId);
          if (res.alreadyExists) toast(`已存在 SSH 转发：${pub}:${res.rule.listenPort}`, 'info');
          else if (res.ok) copyText(`ssh -p ${res.rule.listenPort} ${res.rule.nodeUsername || 'ubuntu'}@${pub}`, `已创建 SSH 转发：:${res.rule.listenPort}`);
          else toast(res.error || '启动异常', 'warning');
          await Promise.all([loadRules(), loadNodes(), loadGateways()]);
        } else if (action === 'node-quick-rdp' || action === 'node-add-rdp-or-copy') {
          const node = state.nodes.find((n) => n.id === id);
          if (!node) return;
          const existing = state.rules.find((r) => (r.nodeId === id || (Number(r.gatewayId) === Number(node.gatewayId) && r.targetHost === node.host)) && Number(r.targetPort) === Number(node.sshPort || 3389));
          if (existing) {
            const addr = `${existing.gatewayPublicHost || gatewayPublicHost(existing.gatewayId)}:${existing.listenPort}`;
            copyText(addr, `已复制 RDP 地址：${addr}`);
            return;
          }
          const res = await api('/api/rules/quick-rdp', { method: 'POST', body: { nodeId: id } });
          const pub = res.rule?.gatewayPublicHost || gatewayPublicHost(res.rule?.gatewayId);
          if (res.ok) copyText(`${pub}:${res.rule.listenPort}`, `已创建 RDP 转发：${pub}:${res.rule.listenPort}`);
          else toast(res.error || '启动异常', 'warning');
          await Promise.all([loadRules(), loadNodes(), loadGateways()]);
        } else if (action === 'node-add-rule') {
          const node = state.nodes.find((n) => n.id === id);
          if (node) openRuleModal(null, { gatewayId: node.gatewayId, nodeId: node.id, targetHost: node.host, name: `${node.name}-relay` });
        } else if (action === 'scan-forward') {
          const nodeId = Number(btn.dataset.nodeId);
          const node = state.nodes.find((n) => n.id === nodeId);
          const port = Number(btn.dataset.port);
          closeModal('scan-modal');
          openRuleModal(null, { gatewayId: node?.gatewayId, nodeId, targetHost: node?.host || '', listenPort: port, targetPort: port, protocol: btn.dataset.proto, name: `${node?.name || 'node'}-${btn.dataset.service || port}` });
        } else if (action === 'rule-copy') {
          const rule = state.rules.find((r) => r.id === id);
          if (!rule) return;
          const pub = rule.gatewayPublicHost || gatewayPublicHost(rule.gatewayId);
          let text = `${pub}:${rule.listenPort}`;
          if (rule.targetPort === 22 && rule.protocol !== 'udp') text = `ssh -p ${rule.listenPort} ${rule.nodeUsername || 'ubuntu'}@${pub}`;
          else if ([80, 8080, 3000, 5000, 8000].includes(rule.targetPort) && rule.protocol !== 'udp') text = `http://${pub}:${rule.listenPort}`;
          else if ([443, 8443].includes(rule.targetPort) && rule.protocol !== 'udp') text = `https://${pub}:${rule.listenPort}`;
          copyText(text, `已复制：${text}`);
        } else if (action === 'rule-probe') {
          const res = await api(`/api/rules/${id}/probe`, { method: 'POST' });
          if (res.note) toast(res.note, 'info');
          else if (res.ok) toast(`目标连通正常 (${res.latencyMs}ms)`, 'success');
          else toast(`目标不可达：${res.error}`, 'error');
        } else if (action === 'rule-quota') {
          const rule = state.rules.find((r) => r.id === id);
          if (rule) openQuotaModal(rule);
        } else if (action === 'rule-reset') {
          const res = await api(`/api/rules/${id}/reset-traffic`, { method: 'POST' });
          toast(res.resumed ? '流量已重置并恢复转发' : '流量计数已重置', 'success');
          await loadRules();
        } else if (action === 'rule-restart') {
          const res = await api(`/api/rules/${id}/restart`, { method: 'POST' });
          toast(res.warning ? res.warning : '规则已重载', res.warning ? 'warning' : 'success');
          await loadRules();
        } else if (action === 'rule-edit') {
          const rule = state.rules.find((r) => r.id === id);
          if (rule) openRuleModal(rule);
        } else if (action === 'rule-delete') {
          const rule = state.rules.find((r) => r.id === id);
          if (!rule) return;
          confirmAction('删除规则', `确定删除「${rule.name}」(:${rule.listenPort} → ${rule.targetHost}:${rule.targetPort}) 吗？`, async () => {
            await api(`/api/rules/${id}`, { method: 'DELETE' });
            toast('规则已删除', 'success');
            await Promise.all([loadRules(), loadNodes(), loadGateways()]);
          });
        } else if (action === 'cred-edit') {
          const cred = state.credentials.find((c) => c.id === id);
          if (cred) openCredModal(cred);
        } else if (action === 'cred-default') {
          await api(`/api/credentials/${id}/set-default`, { method: 'POST' });
          toast('已设为默认凭据', 'success');
          await loadCredentials();
        } else if (action === 'cred-add-node') {
          openNodeModal(null);
          $('node-credential-id').value = String(id);
          applyNodeCredentialUi();
        } else if (action === 'cred-delete') {
          const cred = state.credentials.find((c) => c.id === id);
          if (!cred) return;
          confirmAction('删除凭据', `确定删除「${cred.name}」吗？已关联主机仍保留原有凭据。`, async () => {
            await api(`/api/credentials/${id}`, { method: 'DELETE' });
            toast('已删除凭据', 'success');
            await Promise.all([loadCredentials(), loadNodes()]);
          });
        } else if (action === 'script-copy') {
          const s = state.scripts.find((x) => x.id === id);
          if (s) copyText(s.command, `已复制：${s.name}`);
        } else if (action === 'script-edit') {
          const s = state.scripts.find((x) => x.id === id);
          if (s) openScriptModal(s);
        } else if (action === 'script-delete') {
          const s = state.scripts.find((x) => x.id === id);
          if (!s) return;
          confirmAction('删除模板', `确定删除「${s.name}」吗？`, async () => {
            await api(`/api/scripts/${id}`, { method: 'DELETE' });
            toast('已删除模板', 'success');
            await loadScripts();
          });
        } else if (action === 'drawer-run-script') {
          const s = state.scripts.find((x) => x.id === id);
          if (s) sendScriptToTerminal(s);
        }
      } catch (err) { toast(err.message, 'error'); }
      finally { if (btn && btn.tagName === 'BUTTON') btn.disabled = false; }
    });

    document.body.addEventListener('change', async (e) => {
      const inp = e.target;
      if (inp.dataset.action === 'rule-toggle') {
        const id = Number(inp.dataset.id);
        try {
          const res = await api(`/api/rules/${id}/toggle`, { method: 'POST', body: { enabled: inp.checked } });
          if (res.warning) toast(res.warning, 'warning', 4500);
          else toast(inp.checked ? '规则已启用' : '规则已停用', 'success');
          await loadRules();
        } catch (err) { inp.checked = !inp.checked; toast(err.message, 'error'); }
      }
    });
  }

  initTheme();
  enhancePasswordInputs();
  bindEvents();
  checkAuth();
})();
