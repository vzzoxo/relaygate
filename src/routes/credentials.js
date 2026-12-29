'use strict';

const express = require('express');
const { getDb, logAudit } = require('../services/db');
const { encryptSecret } = require('../services/crypto');
const { getClientIp, requireAuth } = require('../services/auth');

const router = express.Router();
router.use(requireAuth);

function serializeCredential(row, usageMap = new Map()) {
  return {
    id: row.id,
    name: row.name,
    username: row.username,
    authType: row.auth_type,
    hasPassword: Boolean(row.password_enc),
    hasPrivateKey: Boolean(row.private_key_enc),
    hasPassphrase: Boolean(row.passphrase_enc),
    isDefault: Boolean(row.is_default),
    notes: row.notes || '',
    usageCount: usageMap.get(row.id) || 0,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function validateCredentialInput(body, isUpdate = false) {
  const name = String(body?.name || '').trim();
  const username = String(body?.username || 'root').trim();
  const authType = String(body?.authType ?? body?.auth_type ?? 'password').toLowerCase();

  if (!name) return { error: '请填写凭据名称（如：默认 root 密码）' };
  if (!username) return { error: '请填写 SSH 用户名' };
  if (authType !== 'password' && authType !== 'key') {
    return { error: '认证方式仅支持 password 或 key' };
  }
  if (!isUpdate) {
    if (authType === 'password' && !body?.password) {
      return { error: '请填写 SSH 密码' };
    }
    if (authType === 'key' && !body?.privateKey) {
      return { error: '请填写或上传 SSH 私钥' };
    }
  }
  return {
    data: {
      name,
      username,
      authType,
      password: body?.password !== undefined ? String(body.password) : undefined,
      privateKey: body?.privateKey !== undefined ? String(body.privateKey) : undefined,
      passphrase: body?.passphrase !== undefined ? String(body.passphrase) : undefined,
      isDefault: Boolean(body?.isDefault),
      notes: String(body?.notes || '').trim(),
      syncNodes: Boolean(body?.syncNodes),
    },
  };
}

function getUsageMap() {
  const rows = getDb()
    .prepare('SELECT credential_id, COUNT(*) AS cnt FROM nodes WHERE credential_id IS NOT NULL GROUP BY credential_id')
    .all();
  return new Map(rows.map((r) => [r.credential_id, r.cnt]));
}

router.get('/', (req, res) => {
  const rows = getDb().prepare('SELECT * FROM credentials ORDER BY is_default DESC, id ASC').all();
  const usageMap = getUsageMap();
  res.json({ credentials: rows.map((r) => serializeCredential(r, usageMap)) });
});

router.post('/', (req, res) => {
  const parsed = validateCredentialInput(req.body, false);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const d = parsed.data;
  const db = getDb();
  const now = Date.now();

  if (d.isDefault) {
    db.prepare('UPDATE credentials SET is_default = 0').run();
  } else {
    const cnt = db.prepare('SELECT COUNT(*) AS cnt FROM credentials').get()?.cnt || 0;
    if (cnt === 0) d.isDefault = true; // First credential auto-becomes default for convenience
  }

  const result = db
    .prepare(
      `INSERT INTO credentials (name, username, auth_type, password_enc, private_key_enc, passphrase_enc, is_default, notes, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      d.name,
      d.username,
      d.authType,
      d.authType === 'password' ? encryptSecret(d.password) : '',
      d.authType === 'key' ? encryptSecret(d.privateKey) : '',
      d.authType === 'key' && d.passphrase ? encryptSecret(d.passphrase) : '',
      d.isDefault ? 1 : 0,
      d.notes,
      now,
      now
    );

  const created = db.prepare('SELECT * FROM credentials WHERE id = ?').get(result.lastInsertRowid);
  logAudit('credential.create', {
    target: `${d.name} (${d.username})`,
    detail: `认证方式: ${d.authType === 'key' ? '私钥' : '密码'}${d.isDefault ? ' [默认]' : ''}`,
    ip: getClientIp(req),
    username: req.user.username,
  });

  res.status(201).json({ credential: serializeCredential(created, getUsageMap()) });
});

router.put('/:id', (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const existing = db.prepare('SELECT * FROM credentials WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '凭据不存在' });

  const parsed = validateCredentialInput(req.body, true);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const d = parsed.data;

  let passwordEnc = existing.password_enc;
  let privateKeyEnc = existing.private_key_enc;
  let passphraseEnc = existing.passphrase_enc;

  if (d.authType === 'password') {
    if (d.password && d.password.length > 0) {
      passwordEnc = encryptSecret(d.password);
    } else if (!existing.password_enc) {
      return res.status(400).json({ error: '切换到密码认证时请输入密码' });
    }
    privateKeyEnc = '';
    passphraseEnc = '';
  } else {
    if (d.privateKey && d.privateKey.length > 0) {
      privateKeyEnc = encryptSecret(d.privateKey);
      passphraseEnc = d.passphrase ? encryptSecret(d.passphrase) : '';
    } else {
      if (!existing.private_key_enc) {
        return res.status(400).json({ error: '切换到私钥认证时请提供私钥' });
      }
      if (d.passphrase) {
        passphraseEnc = encryptSecret(d.passphrase);
      }
    }
    passwordEnc = '';
  }

  if (d.isDefault) {
    db.prepare('UPDATE credentials SET is_default = 0 WHERE id != ?').run(id);
  }

  const now = Date.now();
  db.prepare(
    `UPDATE credentials SET name=?, username=?, auth_type=?, password_enc=?, private_key_enc=?, passphrase_enc=?, is_default=?, notes=?, updated_at=? WHERE id=?`
  ).run(
    d.name,
    d.username,
    d.authType,
    passwordEnc,
    privateKeyEnc,
    passphraseEnc,
    d.isDefault ? 1 : 0,
    d.notes,
    now,
    id
  );

  let syncedCount = 0;
  if (d.syncNodes) {
    const info = db
      .prepare(
        `UPDATE nodes SET username=?, auth_type=?, password_enc=?, private_key_enc=?, passphrase_enc=?, updated_at=? WHERE credential_id=?`
      )
      .run(d.username, d.authType, passwordEnc, privateKeyEnc, passphraseEnc, now, id);
    syncedCount = Number(info.changes || 0);
  }

  logAudit('credential.update', {
    target: `${d.name} (${d.username})`,
    detail: syncedCount > 0 ? `已同步更新 ${syncedCount} 个关联节点` : '',
    ip: getClientIp(req),
    username: req.user.username,
  });

  const updated = db.prepare('SELECT * FROM credentials WHERE id = ?').get(id);
  res.json({
    credential: serializeCredential(updated, getUsageMap()),
    syncedCount,
  });
});

router.post('/:id/set-default', (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const existing = db.prepare('SELECT * FROM credentials WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '凭据不存在' });

  db.prepare('UPDATE credentials SET is_default = 0').run();
  db.prepare('UPDATE credentials SET is_default = 1, updated_at = ? WHERE id = ?').run(Date.now(), id);

  logAudit('credential.set_default', {
    target: `${existing.name} (${existing.username})`,
    ip: getClientIp(req),
    username: req.user.username,
  });

  const rows = db.prepare('SELECT * FROM credentials ORDER BY is_default DESC, id ASC').all();
  const usageMap = getUsageMap();
  res.json({ ok: true, credentials: rows.map((r) => serializeCredential(r, usageMap)) });
});

router.delete('/:id', (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const existing = db.prepare('SELECT * FROM credentials WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '凭据不存在' });

  // Keep existing node secrets intact; just detach link
  db.prepare('UPDATE nodes SET credential_id = NULL WHERE credential_id = ?').run(id);
  db.prepare('DELETE FROM credentials WHERE id = ?').run(id);

  logAudit('credential.delete', {
    target: `${existing.name} (${existing.username})`,
    ip: getClientIp(req),
    username: req.user.username,
  });
  res.json({ ok: true });
});

module.exports = router;
