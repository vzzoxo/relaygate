'use strict';

const express = require('express');
const { getDb, logAudit } = require('../services/db');
const { getClientIp, requireAuth } = require('../services/auth');

const router = express.Router();
router.use(requireAuth);

function serializeScript(row) {
  return {
    id: row.id,
    name: row.name,
    category: row.category || '自定义',
    command: row.command,
    description: row.description || '',
    confirmBeforeRun: Boolean(row.confirm_before_run),
    sortOrder: Number(row.sort_order || 100),
    isBuiltin: Boolean(row.is_builtin),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function validateScriptInput(body) {
  const name = String(body?.name || '').trim();
  const category = String(body?.category || '自定义').trim() || '自定义';
  const command = String(body?.command || '').replace(/\r\n/g, '\n').trimEnd();
  const description = String(body?.description || '').trim();
  const confirmBeforeRun = Boolean(body?.confirmBeforeRun);
  const sortOrder = Number.isFinite(Number(body?.sortOrder)) ? Number(body.sortOrder) : 100;

  if (!name) return { error: '请填写脚本名称' };
  if (!command.trim()) return { error: '请填写命令或脚本内容' };
  if (command.length > 32768) return { error: '脚本内容过长（上限 32KB）' };

  return { data: { name, category, command, description, confirmBeforeRun, sortOrder } };
}

router.get('/', (req, res) => {
  const rows = getDb()
    .prepare('SELECT * FROM ssh_scripts ORDER BY sort_order ASC, id ASC')
    .all();
  res.json({ scripts: rows.map(serializeScript) });
});

router.post('/', (req, res) => {
  const parsed = validateScriptInput(req.body);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const d = parsed.data;
  const now = Date.now();
  const db = getDb();

  const result = db
    .prepare(
      `INSERT INTO ssh_scripts (name, category, command, description, confirm_before_run, sort_order, is_builtin, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)`
    )
    .run(d.name, d.category, d.command, d.description, d.confirmBeforeRun ? 1 : 0, d.sortOrder, now, now);

  const created = db.prepare('SELECT * FROM ssh_scripts WHERE id = ?').get(result.lastInsertRowid);
  logAudit('script.create', {
    target: `${d.name} [${d.category}]`,
    ip: getClientIp(req),
    username: req.user.username,
  });

  res.status(201).json({ script: serializeScript(created) });
});

router.put('/:id', (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const existing = db.prepare('SELECT * FROM ssh_scripts WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '脚本不存在' });

  const parsed = validateScriptInput({
    name: existing.name,
    category: existing.category,
    command: existing.command,
    description: existing.description,
    confirmBeforeRun: Boolean(existing.confirm_before_run),
    sortOrder: existing.sort_order,
    ...req.body,
  });
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const d = parsed.data;

  db.prepare(
    `UPDATE ssh_scripts SET name=?, category=?, command=?, description=?, confirm_before_run=?, sort_order=?, updated_at=? WHERE id=?`
  ).run(d.name, d.category, d.command, d.description, d.confirmBeforeRun ? 1 : 0, d.sortOrder, Date.now(), id);

  const updated = db.prepare('SELECT * FROM ssh_scripts WHERE id = ?').get(id);
  logAudit('script.update', {
    target: `${d.name} [${d.category}]`,
    ip: getClientIp(req),
    username: req.user.username,
  });
  res.json({ script: serializeScript(updated) });
});

router.delete('/:id', (req, res) => {
  const id = Number(req.params.id);
  const db = getDb();
  const existing = db.prepare('SELECT * FROM ssh_scripts WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: '脚本不存在' });

  db.prepare('DELETE FROM ssh_scripts WHERE id = ?').run(id);
  logAudit('script.delete', {
    target: `${existing.name} [${existing.category}]`,
    ip: getClientIp(req),
    username: req.user.username,
  });
  res.json({ ok: true });
});

module.exports = router;
