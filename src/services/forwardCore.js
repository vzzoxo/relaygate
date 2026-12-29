'use strict';

const net = require('node:net');
const dgram = require('node:dgram');

function formatListenError(err, port, proto) {
  if (!err) return '未知错误';
  if (err.code === 'EADDRINUSE') return `${proto.toUpperCase()} 端口 ${port} 已被占用`;
  if (err.code === 'EACCES') return `无权限绑定 ${proto.toUpperCase()} 端口 ${port}（1024 以下需 root 或 CAP_NET_BIND_SERVICE）`;
  if (err.code === 'EADDRNOTAVAIL') return `监听地址不可用 (${err.message})`;
  return err.message || String(err);
}

const UDP_SOCKET_BUF_BYTES = Number(process.env.UDP_BUFFER_BYTES || 4 * 1024 * 1024);
const DEFAULT_MAX_UDP_SESSIONS = Math.max(50, Number(process.env.MAX_UDP_SESSIONS || 2000));
const DEFAULT_MAX_TCP_CONNECTIONS = Math.max(50, Number(process.env.MAX_TCP_CONNECTIONS || 1000));

function tuneUdpSocketBuffers(sock) {
  try { sock.setRecvBufferSize(UDP_SOCKET_BUF_BYTES); } catch (_) {}
  try { sock.setSendBufferSize(UDP_SOCKET_BUF_BYTES); } catch (_) {}
}

class ForwardCore {
  constructor({ udpSessionTimeoutMs = 120000, maxUdpSessions = DEFAULT_MAX_UDP_SESSIONS, maxTcpConnections = DEFAULT_MAX_TCP_CONNECTIONS, onQuotaExceeded = null } = {}) {
    this.udpSessionTimeoutMs = udpSessionTimeoutMs;
    this.maxUdpSessions = maxUdpSessions;
    this.maxTcpConnections = maxTcpConnections;
    this.onQuotaExceeded = typeof onQuotaExceeded === 'function' ? onQuotaExceeded : null;
    /** @type {Map<number, any>} ruleId -> runtime */
    this.runtimes = new Map();
  }

  hasRule(ruleId) {
    return this.runtimes.has(Number(ruleId));
  }

  getRuntime(ruleId) {
    return this.runtimes.get(Number(ruleId)) || null;
  }

  getStatsForRule(rule) {
    const rt = this.runtimes.get(Number(rule.id));
    if (!rt) {
      return {
        status: rule.quota_exceeded ? 'quota_exceeded' : (rule.enabled ? 'stopped' : 'disabled'),
        active_connections: 0,
        bytes_in: Number(rule.bytes_in || 0),
        bytes_out: Number(rule.bytes_out || 0),
        traffic_limit_bytes: Number(rule.traffic_limit_bytes || 0),
        quota_exceeded: Boolean(rule.quota_exceeded),
        total_connections: Number(rule.total_connections || 0),
        last_error: rule.quota_exceeded ? '已达流量配额上限，已自动暂停' : '',
        started_at: 0,
        protocols_active: [],
      };
    }
    return {
      status: rt.status,
      active_connections: rt.tcpSockets.size + rt.udpSessions.size,
      bytes_in: rt.bytesIn,
      bytes_out: rt.bytesOut,
      traffic_limit_bytes: rt.trafficLimitBytes,
      quota_exceeded: rt.quotaExceeded,
      total_connections: rt.totalConnections,
      last_error: rt.lastError,
      started_at: rt.startedAt,
      protocols_active: rt.protocolsActive,
    };
  }

  getAllStatsArray() {
    const out = [];
    for (const rt of this.runtimes.values()) {
      out.push({
        id: rt.id,
        status: rt.status,
        activeConnections: rt.tcpSockets.size + rt.udpSessions.size,
        bytesIn: rt.bytesIn,
        bytesOut: rt.bytesOut,
        trafficLimitBytes: rt.trafficLimitBytes,
        quotaExceeded: rt.quotaExceeded,
        totalConnections: rt.totalConnections,
        lastError: rt.lastError,
        startedAt: rt.startedAt,
        protocolsActive: rt.protocolsActive,
      });
    }
    return out;
  }

  _checkQuota(rt) {
    if (rt.trafficLimitBytes > 0 && !rt.quotaExceeded && (rt.bytesIn + rt.bytesOut) >= rt.trafficLimitBytes) {
      rt.quotaExceeded = true;
      rt.status = 'quota_exceeded';
      rt.lastError = '已达流量配额上限，已自动暂停';
      // Stop listeners and active sockets immediately, keep runtime entry so final counters stay visible until sync
      this.stopRule(rt.id, false).then(() => {
        rt.status = 'quota_exceeded';
        rt.quotaExceeded = true;
        rt.lastError = '已达流量配额上限，已自动暂停';
      }).catch(() => {});
      if (this.onQuotaExceeded) {
        try { this.onQuotaExceeded(rt); } catch (_) {}
      }
      return true;
    }
    return rt.quotaExceeded;
  }

  updateRuleLimit(ruleId, trafficLimitBytes) {
    const rt = this.runtimes.get(Number(ruleId));
    if (!rt) return false;
    rt.trafficLimitBytes = Math.max(0, Number(trafficLimitBytes || 0));
    rt.rule = { ...rt.rule, traffic_limit_bytes: rt.trafficLimitBytes };
    if (rt.trafficLimitBytes === 0 || (rt.bytesIn + rt.bytesOut) < rt.trafficLimitBytes) {
      rt.quotaExceeded = false;
    } else {
      this._checkQuota(rt);
    }
    return true;
  }

  async startRule(rule) {
    const id = Number(rule.id);
    const prev = this.runtimes.get(id);
    const preservedIn = rule.bytes_in !== undefined ? Number(rule.bytes_in) : (prev ? prev.bytesIn : 0);
    const preservedOut = rule.bytes_out !== undefined ? Number(rule.bytes_out) : (prev ? prev.bytesOut : 0);
    const preservedConns = rule.total_connections !== undefined ? Number(rule.total_connections) : (prev ? prev.totalConnections : 0);

    const preservedLimit = Math.max(0, Number(rule.traffic_limit_bytes || 0));

    await this.stopRule(id, true);

    const rt = {
      id,
      rule,
      status: 'starting',
      lastError: '',
      startedAt: Date.now(),
      tcpServer: null,
      udpServer: null,
      udpCleanupTimer: null,
      tcpSockets: new Set(),
      udpSessions: new Map(),
      bytesIn: preservedIn,
      bytesOut: preservedOut,
      trafficLimitBytes: preservedLimit,
      quotaExceeded: false,
      totalConnections: preservedConns,
      lastFlushedIn: preservedIn,
      lastFlushedOut: preservedOut,
      lastFlushedConns: preservedConns,
      protocolsActive: [],
    };
    this.runtimes.set(id, rt);

    if (rt.trafficLimitBytes > 0 && (rt.bytesIn + rt.bytesOut) >= rt.trafficLimitBytes) {
      rt.quotaExceeded = true;
      rt.status = 'quota_exceeded';
      rt.lastError = '已达流量配额上限，已自动暂停';
      rt.startedAt = 0;
      if (this.onQuotaExceeded) {
        try { this.onQuotaExceeded(rt); } catch (_) {}
      }
      return { ok: false, quotaExceeded: true, error: rt.lastError };
    }

    const proto = String(rule.protocol || 'tcp').toLowerCase();
    const wantTcp = proto === 'tcp' || proto === 'both';
    const wantUdp = proto === 'udp' || proto === 'both';
    const errors = [];

    if (wantTcp) {
      try {
        await this._startTcp(rt);
        rt.protocolsActive.push('tcp');
      } catch (err) {
        errors.push(formatListenError(err, rule.listen_port, 'tcp'));
      }
    }

    if (wantUdp) {
      try {
        await this._startUdp(rt);
        rt.protocolsActive.push('udp');
      } catch (err) {
        errors.push(formatListenError(err, rule.listen_port, 'udp'));
      }
    }

    if (errors.length > 0 && rt.protocolsActive.length === 0) {
      rt.status = 'error';
      rt.lastError = errors.join('; ');
      rt.startedAt = 0;
      return { ok: false, error: rt.lastError };
    }

    rt.status = errors.length > 0 ? 'error' : 'running';
    rt.lastError = errors.join('; ');
    return { ok: errors.length === 0, error: rt.lastError };
  }

  _startTcp(rt) {
    const { listen_host: listenHost, listen_port: listenPort, target_host: targetHost, target_port: targetPort } = rt.rule;

    return new Promise((resolve, reject) => {
      const server = net.createServer((clientSock) => {
        if (rt.tcpSockets.size >= this.maxTcpConnections) {
          rt.lastError = `已达最大并发 TCP 连接上限 (${this.maxTcpConnections})`;
          clientSock.destroy();
          return;
        }
        rt.totalConnections += 1;
        clientSock.setNoDelay(true);
        clientSock.setKeepAlive(true, 30000);

        const upstreamSock = net.connect({ host: targetHost, port: Number(targetPort) });
        upstreamSock.setNoDelay(true);
        upstreamSock.setKeepAlive(true, 30000);
        upstreamSock.setTimeout(15000);

        const pair = { clientSock, upstreamSock, closed: false, connected: false };
        rt.tcpSockets.add(pair);

        const cleanup = () => {
          if (pair.closed) return;
          pair.closed = true;
          rt.tcpSockets.delete(pair);
          if (!clientSock.destroyed) clientSock.destroy();
          if (!upstreamSock.destroyed) upstreamSock.destroy();
        };

        upstreamSock.on('connect', () => {
          pair.connected = true;
          upstreamSock.setTimeout(0);
          if (
            rt.status === 'running' &&
            rt.lastError &&
            (rt.lastError.startsWith('目标连接失败') || rt.lastError.startsWith('已达最大并发'))
          ) {
            rt.lastError = '';
          }
        });
        upstreamSock.on('timeout', () => {
          if (!pair.connected) {
            rt.lastError = `目标连接失败 (${targetHost}:${targetPort}): 连接超时`;
          }
          cleanup();
        });

        clientSock.on('data', (chunk) => {
          rt.bytesIn += chunk.length;
          if (this._checkQuota(rt)) { cleanup(); return; }
          if (!upstreamSock.destroyed && !upstreamSock.write(chunk)) {
            clientSock.pause();
          }
        });
        upstreamSock.on('drain', () => {
          if (!clientSock.destroyed) clientSock.resume();
        });

        upstreamSock.on('data', (chunk) => {
          rt.bytesOut += chunk.length;
          if (this._checkQuota(rt)) { cleanup(); return; }
          if (!clientSock.destroyed && !clientSock.write(chunk)) {
            upstreamSock.pause();
          }
        });
        clientSock.on('drain', () => {
          if (!upstreamSock.destroyed) upstreamSock.resume();
        });

        clientSock.on('end', () => { if (!upstreamSock.destroyed) upstreamSock.end(); });
        upstreamSock.on('end', () => { if (!clientSock.destroyed) clientSock.end(); });

        clientSock.on('error', () => cleanup());
        upstreamSock.on('error', (err) => {
          // Only report connect failure before handshake completes; normal peer resets (e.g. RDP ECONNRESET on disconnect/NLA) are expected after connecting
          if (!pair.connected) {
            rt.lastError = `目标连接失败 (${targetHost}:${targetPort}): ${err.code || err.message}`;
          }
          cleanup();
        });
        clientSock.on('close', () => cleanup());
        upstreamSock.on('close', () => cleanup());
      });

      const onError = (err) => {
        server.removeListener('listening', onListening);
        reject(err);
      };

      const onListening = () => {
        server.removeListener('error', onError);
        server.on('error', (err) => {
          rt.lastError = formatListenError(err, listenPort, 'tcp');
        });
        rt.tcpServer = server;
        resolve();
      };

      server.once('error', onError);
      server.once('listening', onListening);
      server.listen({ port: Number(listenPort), host: listenHost || '0.0.0.0', ipv6Only: false });
    });
  }

  _startUdp(rt) {
    const { listen_host: listenHost, listen_port: listenPort, target_host: targetHost, target_port: targetPort } = rt.rule;
    const isListenV6 = String(listenHost || '').includes(':');
    const isTargetV6 = net.isIPv6(targetHost);

    return new Promise((resolve, reject) => {
      const server = dgram.createSocket({ type: isListenV6 ? 'udp6' : 'udp4', reuseAddr: true });

      const onInitError = (err) => {
        try { server.close(); } catch (_) {}
        reject(err);
      };

      server.once('error', onInitError);

      server.on('message', (msg, rinfo) => {
        if (rt.quotaExceeded) return;
        const key = `${rinfo.address}:${rinfo.port}`;
        rt.bytesIn += msg.length;
        if (this._checkQuota(rt)) return;

        let session = rt.udpSessions.get(key);
        if (!session) {
          if (rt.udpSessions.size >= this.maxUdpSessions) {
            // Evict oldest inactive UDP session to prevent FD exhaustion
            let oldestKey = null;
            let oldestAt = Infinity;
            for (const [k, s] of rt.udpSessions.entries()) {
              if (s.lastActive < oldestAt) {
                oldestAt = s.lastActive;
                oldestKey = k;
              }
            }
            if (oldestKey !== null) {
              const evicted = rt.udpSessions.get(oldestKey);
              rt.udpSessions.delete(oldestKey);
              try { evicted.upstream.close(); } catch (_) {}
            } else {
              return;
            }
          }
          const upstream = dgram.createSocket(isTargetV6 ? 'udp6' : 'udp4');
          upstream.on('listening', () => tuneUdpSocketBuffers(upstream));
          session = {
            upstream,
            clientAddress: rinfo.address,
            clientPort: rinfo.port,
            lastActive: Date.now(),
          };
          rt.udpSessions.set(key, session);
          rt.totalConnections += 1;

          upstream.on('message', (resp) => {
            if (rt.quotaExceeded) return;
            session.lastActive = Date.now();
            rt.bytesOut += resp.length;
            if (
              rt.status === 'running' &&
              rt.lastError &&
              (rt.lastError.startsWith('UDP 目标错误') || rt.lastError.startsWith('UDP 转发失败'))
            ) {
              rt.lastError = '';
            }
            if (this._checkQuota(rt)) return;
            server.send(resp, session.clientPort, session.clientAddress, () => {});
          });

          upstream.on('error', (err) => {
            rt.lastError = `UDP 目标错误: ${err.message}`;
            rt.udpSessions.delete(key);
            try { upstream.close(); } catch (_) {}
          });
        }

        session.lastActive = Date.now();
        session.upstream.send(msg, Number(targetPort), targetHost, (err) => {
          if (err) {
            rt.lastError = `UDP 转发失败 (${targetHost}:${targetPort}): ${err.message}`;
          }
        });
      });

      server.bind(Number(listenPort), listenHost || '0.0.0.0', () => {
        tuneUdpSocketBuffers(server);
        server.removeListener('error', onInitError);
        server.on('error', (err) => {
          rt.lastError = formatListenError(err, listenPort, 'udp');
        });
        rt.udpServer = server;

        rt.udpCleanupTimer = setInterval(() => {
          const cutoff = Date.now() - this.udpSessionTimeoutMs;
          for (const [key, session] of rt.udpSessions.entries()) {
            if (session.lastActive < cutoff) {
              rt.udpSessions.delete(key);
              try { session.upstream.close(); } catch (_) {}
            }
          }
        }, 15000);
        rt.udpCleanupTimer.unref();

        resolve();
      });
    });
  }

  async stopRule(ruleId, removeRuntime = true) {
    const id = Number(ruleId);
    const rt = this.runtimes.get(id);
    if (!rt) return;

    if (rt.udpCleanupTimer) {
      clearInterval(rt.udpCleanupTimer);
      rt.udpCleanupTimer = null;
    }

    for (const pair of Array.from(rt.tcpSockets)) {
      pair.closed = true;
      try { pair.clientSock.destroy(); } catch (_) {}
      try { pair.upstreamSock.destroy(); } catch (_) {}
    }
    rt.tcpSockets.clear();

    for (const session of rt.udpSessions.values()) {
      try { session.upstream.close(); } catch (_) {}
    }
    rt.udpSessions.clear();

    const closePromises = [];
    if (rt.tcpServer) {
      const srv = rt.tcpServer;
      rt.tcpServer = null;
      closePromises.push(new Promise((res) => srv.close(() => res())));
    }
    if (rt.udpServer) {
      const srv = rt.udpServer;
      rt.udpServer = null;
      closePromises.push(new Promise((res) => {
        try { srv.close(() => res()); } catch (_) { res(); }
      }));
    }
    await Promise.all(closePromises);

    rt.status = rt.quotaExceeded ? 'quota_exceeded' : 'stopped';
    rt.protocolsActive = [];
    rt.startedAt = 0;

    if (removeRuntime) {
      this.runtimes.delete(id);
    }
  }

  async stopAll() {
    const ids = Array.from(this.runtimes.keys());
    await Promise.all(ids.map((id) => this.stopRule(id, true)));
  }

  resetRuleTraffic(ruleId) {
    const rt = this.runtimes.get(Number(ruleId));
    if (rt) {
      rt.bytesIn = 0;
      rt.bytesOut = 0;
      rt.quotaExceeded = false;
      rt.totalConnections = 0;
      rt.lastFlushedIn = 0;
      rt.lastFlushedOut = 0;
      rt.lastFlushedConns = 0;
    }
  }

  static ruleConfigEquals(a, b) {
    return (
      String(a.protocol) === String(b.protocol) &&
      String(a.listen_host || '0.0.0.0') === String(b.listen_host || '0.0.0.0') &&
      Number(a.listen_port) === Number(b.listen_port) &&
      String(a.target_host) === String(b.target_host) &&
      Number(a.target_port) === Number(b.target_port) &&
      Boolean(a.enabled) === Boolean(b.enabled)
    );
  }

  static testTcpTarget(host, port, timeoutMs = 3500) {
    return new Promise((resolve) => {
      const start = Date.now();
      const sock = net.connect({ host, port: Number(port) });
      let done = false;
      const finish = (result) => {
        if (done) return;
        done = true;
        try { sock.destroy(); } catch (_) {}
        resolve(result);
      };
      sock.setTimeout(timeoutMs);
      sock.on('connect', () => finish({ ok: true, latencyMs: Date.now() - start }));
      sock.on('timeout', () => finish({ ok: false, error: '连接超时', latencyMs: Date.now() - start }));
      sock.on('error', (err) => finish({ ok: false, error: err.code || err.message, latencyMs: Date.now() - start }));
    });
  }
}

module.exports = ForwardCore;
