import { describe, it, expect } from 'vitest';
import request from 'supertest';
import app from '../src/server.js';
import { pool } from '../src/db.js';

describe('TrustVault Security & Tamper-Evident Audit Tests', () => {
  it('1. Rejects unauthenticated access to protected documents & audit routes', async () => {
    const docRes = await request(app).get('/api/documents');
    expect(docRes.status).toBe(401);

    const auditRes = await request(app).get('/api/audit/verify');
    expect(auditRes.status).toBe(401);
  });

  it('2. Rejects forged or tampered JWT tokens', async () => {
    const fakeToken = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpZCI6OTk5fQ.invalid_signature';
    const res = await request(app)
      .get('/api/documents')
      .set('Authorization', `Bearer ${fakeToken}`);
    expect(res.status).toBe(401);
  });

  it('3. Verifies SHA-256 hash chain integrity across existing audit logs', async () => {
    const { rows } = await pool.query(
      'SELECT id, prev_hash, entry_hash FROM audit_logs ORDER BY id ASC'
    );
    let expectedPrev = 'GENESIS_00000000';
    for (const row of rows) {
      expect(row.prev_hash).toBe(expectedPrev);
      expect(row.entry_hash).toHaveLength(64);
      expectedPrev = row.entry_hash;
    }
  });

  it('4. Blocks direct SQL UPDATE tampering on audit_logs via DB trigger', async () => {
    const { rows } = await pool.query('SELECT id FROM audit_logs LIMIT 1');
    if (rows.length > 0) {
      await expect(
        pool.query("UPDATE audit_logs SET action = 'HACKED' WHERE id = $1", [rows[0].id])
      ).rejects.toThrow();
    }
  });
});