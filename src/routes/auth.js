'use strict';

const express = require('express');
const fs = require('node:fs');
const { INIT_CRED_PATH } = require('../config');
const { getDb, logAudit } = require('../services/db');
const { verifyPassword, hashPassword } = require('../services/crypto');
const {
  getClientIp,
  checkLoginRateLimit,
  recordLoginFailure,
  clearLoginFailures,
  createSession,
  setSessionCookie,
  clearSessionCookie,
  getSessionFromRequest,
  destroySession,
  destroyAllUserSessions,
  requireAuth,
} = require('../services/auth');

const router = express.Router();

router.get('/me', (req, res) => {
  const session = getSessionFromRequest(req);
  if (!session) {
    return res.status(401).json({ authenticated: false });
  }
  res.json({
    authenticated: true,
    user: { id: session.user_id, username: session.username },
    expiresAt: session.expires_at,
    hasInitCredFile: fs.existsSync(INIT_CRED_PATH),
  });
});

router.post('/login', (req, res) => {
  const ip = getClientIp(req);
  const rl = checkLoginRateLimit(ip);
  if (!rl.allowed) {
    return res.status(429).json({
      error: `登录失败次数过多，请 ${rl.retryAfterSec} 秒后再试`,
    });
  }

  const username = String(req.body?.username || '').trim();
  const password = String(req.body?.password || '');
  if (!username || !password) {
    return res.status(400).json({ error: '请输入用户名和密码' });
  }

  const user = getDb()
    .prepare('SELECT id, username, password_hash FROM users WHERE username = ?')
    .get(username);

  if (!user || !verifyPassword(password, user.password_hash)) {
    recordLoginFailure(ip);
    logAudit('auth.login_failed', { target: username, ip, username });
    return res.status(401).json({ error: '用户名或密码错误' });
  }

  clearLoginFailures(ip);
  const { token, expiresAt } = createSession(user.id, req);
  setSessionCookie(res, req, token, expiresAt);
  logAudit('auth.login', { target: user.username, ip, username: user.username });

  res.json({
    ok: true,
    user: { id: user.id, username: user.username },
    expiresAt,
  });
});

router.post('/logout', (req, res) => {
  const session = getSessionFromRequest(req);
  if (session) {
    destroySession(session.token_hash);
    logAudit('auth.logout', {
      target: session.username,
      ip: getClientIp(req),
      username: session.username,
    });
  }
  clearSessionCookie(res);
  res.json({ ok: true });
});

router.post('/password', requireAuth, (req, res) => {
  const currentPassword = String(req.body?.currentPassword || '');
  const newUsername = String(req.body?.newUsername || req.user.username).trim();
  const newPassword = String(req.body?.newPassword || '');

  if (!currentPassword) {
    return res.status(400).json({ error: '请输入当前密码' });
  }
  if (!newUsername || newUsername.length < 2 || newUsername.length > 32) {
    return res.status(400).json({ error: '用户名长度需为 2-32 个字符' });
  }
  if (newPassword && newPassword.length < 8) {
    return res.status(400).json({ error: '新密码长度至少为 8 位' });
  }

  const db = getDb();
  const user = db.prepare('SELECT id, username, password_hash FROM users WHERE id = ?').get(req.user.id);
  const ip = getClientIp(req);
  const pwRlKey = `pw:${ip}:${req.user.id}`;
  const rl = checkLoginRateLimit(pwRlKey);
  if (!rl.allowed) {
    return res.status(429).json({ error: `验证失败次数过多，请 ${rl.retryAfterSec} 秒后再试` });
  }
  if (!user || !verifyPassword(currentPassword, user.password_hash)) {
    recordLoginFailure(pwRlKey);
    logAudit('auth.password_change_failed', {
      target: req.user.username,
      ip,
      username: req.user.username,
    });
    return res.status(400).json({ error: '当前密码不正确' });
  }
  clearLoginFailures(pwRlKey);

  const now = Date.now();
  const nextHash = newPassword ? hashPassword(newPassword) : user.password_hash;
  try {
    db.prepare('UPDATE users SET username = ?, password_hash = ?, updated_at = ? WHERE id = ?').run(
      newUsername,
      nextHash,
      now,
      user.id
    );
  } catch (err) {
    if (String(err.message).includes('UNIQUE')) {
      return res.status(409).json({ error: '该用户名已存在' });
    }
    throw err;
  }

  // Remove initial generated credentials file once password is changed
  if (newPassword && fs.existsSync(INIT_CRED_PATH)) {
    try { fs.unlinkSync(INIT_CRED_PATH); } catch (_) {}
  }

  destroyAllUserSessions(user.id, req.sessionHash);
  logAudit('auth.password_updated', {
    target: newUsername,
    detail: newPassword ? '修改了管理员密码' : '修改了管理员用户名',
    ip: getClientIp(req),
    username: newUsername,
  });

  res.json({ ok: true, user: { id: user.id, username: newUsername } });
});

router.get('/sessions', requireAuth, (req, res) => {
  const rows = getDb()
    .prepare(
      'SELECT token_hash, ip, user_agent, created_at, expires_at FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC'
    )
    .all(req.user.id, Date.now());
  res.json({
    sessions: rows.map((r) => ({
      id: r.token_hash.slice(0, 12),
      current: r.token_hash === req.sessionHash,
      ip: r.ip,
      userAgent: r.user_agent,
      createdAt: r.created_at,
      expiresAt: r.expires_at,
    })),
  });
});

router.delete('/sessions/others', requireAuth, (req, res) => {
  destroyAllUserSessions(req.user.id, req.sessionHash);
  logAudit('auth.revoke_other_sessions', {
    ip: getClientIp(req),
    username: req.user.username,
  });
  res.json({ ok: true });
});

module.exports = router;
