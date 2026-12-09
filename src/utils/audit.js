import crypto from 'crypto';
import { pool } from '../db.js';

function canonicalDetails(val) {
  if (!val) return '{}';
  const obj = typeof val === 'string' ? JSON.parse(val) : val;
  const sorted = Object.keys(obj).sort().reduce((acc, k) => {
    acc[k] = obj[k];
    return acc;
  }, {});
  return JSON.stringify(sorted);
}

export async function logAudit({
  actorId = null,
  action,
  documentId = null,
  details = {},
  client = pool,
}) {
  const prevRes = await client.query(
    'SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1'
  );
  const prevHash = prevRes.rows.length > 0 ? prevRes.rows[0].entry_hash : 'GENESIS_00000000';
  const timestamp = new Date().toISOString();
  const detailsStr = canonicalDetails(details);

  const payload = `${prevHash}|${actorId || 'anon'}|${action}|${documentId || 'none'}|${detailsStr}|${timestamp}`;
  const entryHash = crypto.createHash('sha256').update(payload).digest('hex');

  await client.query(
    `INSERT INTO audit_logs (actor_id, action, document_id, details, prev_hash, entry_hash, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [actorId, action, documentId, detailsStr, prevHash, entryHash, timestamp]
  );
}