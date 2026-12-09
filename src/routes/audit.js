import express from 'express';
import crypto from 'crypto';
import { pool } from '../db.js';
import { requireAuth } from '../middleware/auth.js';

const router = express.Router();

function canonicalDetails(val) {
  if (!val) return '{}';
  const obj = typeof val === 'string' ? JSON.parse(val) : val;
  const sorted = Object.keys(obj).sort().reduce((acc, k) => {
    acc[k] = obj[k];
    return acc;
  }, {});
  return JSON.stringify(sorted);
}

router.get('/', requireAuth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT a.id, a.action, a.document_id, a.details, a.prev_hash, a.entry_hash, a.created_at,
              u.email AS actor_email, d.title AS document_title
       FROM audit_logs a
       LEFT JOIN users u ON u.id = a.actor_id
       LEFT JOIN documents d ON d.id = a.document_id
       WHERE a.actor_id = $1 OR d.owner_id = $1
       ORDER BY a.id DESC
       LIMIT 100`,
      [req.user.id]
    );
    res.json({ logs: rows });
  } catch (err) {
    console.error('Audit list error:', err);
    res.status(500).json({ error: 'Failed to load audit logs' });
  }
});

router.get('/verify', requireAuth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      'SELECT id, actor_id, action, document_id, details, prev_hash, entry_hash, created_at FROM audit_logs ORDER BY id ASC'
    );

    let expectedPrevHash = 'GENESIS_00000000';
    for (const row of rows) {
      if (row.prev_hash !== expectedPrevHash) {
        const msg = `prev_hash mismatch at ID #${row.id}`;
        return res.status(500).json({ valid: false, brokenAtId: row.id, error: msg, reason: msg });
      }

      const timestamp = new Date(row.created_at).toISOString();
      const detailsStr = canonicalDetails(row.details);
      const payload = `${row.prev_hash}|${row.actor_id || 'anon'}|${row.action}|${row.document_id || 'none'}|${detailsStr}|${timestamp}`;
      const recomputedHash = crypto.createHash('sha256').update(payload).digest('hex');

      if (recomputedHash !== row.entry_hash) {
        const msg = `entry_hash mismatch at ID #${row.id}`;
        console.error(msg, { payload, recomputedHash, stored: row.entry_hash });
        return res.status(500).json({ valid: false, brokenAtId: row.id, error: msg, reason: msg });
      }

      expectedPrevHash = row.entry_hash;
    }

    res.json({
      valid: true,
      totalEntriesVerified: rows.length,
      latestHash: expectedPrevHash,
    });
  } catch (err) {
    console.error('Verify error:', err);
    res.status(500).json({ error: err.message });
  }
});

export default router;