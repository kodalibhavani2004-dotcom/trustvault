import express from 'express';
import multer from 'multer';
import path from 'path';
import fs from 'fs';
import { v4 as uuidv4 } from 'uuid';
import { pool } from '../db.js';
import { requireAuth } from '../middleware/auth.js';
import { logAudit } from '../utils/audit.js';

const router = express.Router();
const STORAGE_DIR = path.resolve('storage');

const ALLOWED_MIMES = new Set([
  'application/pdf',
  'text/plain',
  'image/png',
  'image/jpeg',
]);

const upload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, STORAGE_DIR),
    filename: (req, file, cb) => {
      const ext = path.extname(file.originalname).toLowerCase();
      cb(null, `${uuidv4()}${ext}`);
    },
  }),
  limits: { fileSize: 10 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (!ALLOWED_MIMES.has(file.mimetype)) {
      return cb(new Error('Unsupported file type. Allowed: PDF, TXT, PNG, JPG'));
    }
    cb(null, true);
  },
});

async function getDocumentAccess(docId, userId) {
  const docRes = await pool.query('SELECT * FROM documents WHERE id = $1', [docId]);
  if (docRes.rows.length === 0) return { doc: null, access: null };

  const doc = docRes.rows[0];
  if (doc.owner_id === userId) return { doc, access: 'owner' };

  const shareRes = await pool.query(
    'SELECT permission FROM document_shares WHERE document_id = $1 AND user_id = $2',
    [docId, userId]
  );
  if (shareRes.rows.length === 0) return { doc, access: null };

  return { doc, access: shareRes.rows[0].permission };
}

router.post('/upload', requireAuth, (req, res) => {
  upload.single('file')(req, res, async (err) => {
    if (err) return res.status(400).json({ error: err.message });
    if (!req.file) return res.status(400).json({ error: 'File is required' });

    const title = (req.body.title || req.file.originalname).trim();
    try {
      const { rows } = await pool.query(
        `INSERT INTO documents (owner_id, title, original_filename, mime_type, storage_filename, size_bytes)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, title, original_filename, mime_type, size_bytes, created_at`,
        [req.user.id, title, req.file.originalname, req.file.mimetype, req.file.filename, req.file.size]
      );

      await logAudit({
        actorId: req.user.id,
        action: 'UPLOAD',
        documentId: rows[0].id,
        details: { title, filename: req.file.originalname, size: req.file.size },
      });

      res.status(201).json({ document: rows[0] });
    } catch {
      fs.unlink(path.join(STORAGE_DIR, req.file.filename), () => {});
      res.status(500).json({ error: 'Failed to save document metadata' });
    }
  });
});

router.get('/', requireAuth, async (req, res) => {
  const owned = await pool.query(
    `SELECT id, title, original_filename, mime_type, size_bytes, created_at
     FROM documents WHERE owner_id = $1 ORDER BY created_at DESC`,
    [req.user.id]
  );

  const shared = await pool.query(
    `SELECT d.id, d.title, d.original_filename, d.mime_type, d.size_bytes, d.created_at,
            ds.permission, u.name AS owner_name, u.email AS owner_email
     FROM document_shares ds
     JOIN documents d ON d.id = ds.document_id
     JOIN users u ON u.id = d.owner_id
     WHERE ds.user_id = $1
     ORDER BY ds.created_at DESC`,
    [req.user.id]
  );

  res.json({ owned: owned.rows, shared: shared.rows });
});

router.get('/:id/view', requireAuth, async (req, res) => {
  const { doc, access } = await getDocumentAccess(req.params.id, req.user.id);
  if (!doc || !access) return res.status(404).json({ error: 'Document not found' });

  const filePath = path.join(STORAGE_DIR, doc.storage_filename);
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'File missing on server' });

  await logAudit({
    actorId: req.user.id,
    action: 'VIEW',
    documentId: doc.id,
    details: { permissionUsed: access },
  });

  res.setHeader('Content-Type', doc.mime_type);
  res.setHeader('Content-Disposition', `inline; filename="${encodeURIComponent(doc.original_filename)}"`);
  res.setHeader('Cache-Control', 'no-store');
  fs.createReadStream(filePath).pipe(res);
});

router.get('/:id/download', requireAuth, async (req, res) => {
  const { doc, access } = await getDocumentAccess(req.params.id, req.user.id);
  if (!doc || !access) return res.status(404).json({ error: 'Document not found' });

  if (access === 'view') {
    await logAudit({
      actorId: req.user.id,
      action: 'DOWNLOAD_DENIED',
      documentId: doc.id,
      details: { reason: 'view-only permission' },
    });
    return res.status(403).json({ error: 'Download forbidden: you only have view permission' });
  }

  const filePath = path.join(STORAGE_DIR, doc.storage_filename);
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'File missing on server' });

  await logAudit({
    actorId: req.user.id,
    action: 'DOWNLOAD',
    documentId: doc.id,
    details: { permissionUsed: access },
  });

  res.setHeader('Content-Type', doc.mime_type);
  res.setHeader('Content-Disposition', `attachment; filename="${encodeURIComponent(doc.original_filename)}"`);
  res.setHeader('Cache-Control', 'no-store');
  fs.createReadStream(filePath).pipe(res);
});

router.post('/:id/share', requireAuth, async (req, res) => {
  const { email, permission } = req.body;
  if (!email || !['view', 'download'].includes(permission)) {
    return res.status(400).json({ error: 'Valid recipient email and permission (view or download) required' });
  }

  const docRes = await pool.query('SELECT * FROM documents WHERE id = $1', [req.params.id]);
  if (docRes.rows.length === 0) return res.status(404).json({ error: 'Document not found' });
  const doc = docRes.rows[0];

  if (doc.owner_id !== req.user.id) {
    return res.status(403).json({ error: 'Only the document owner can share' });
  }

  const targetRes = await pool.query('SELECT id, name, email FROM users WHERE email = $1', [
    email.trim().toLowerCase(),
  ]);
  if (targetRes.rows.length === 0) return res.status(404).json({ error: 'Target user not found' });
  const targetUser = targetRes.rows[0];

  if (targetUser.id === req.user.id) {
    return res.status(400).json({ error: 'Cannot share document with yourself' });
  }

  await pool.query(
    `INSERT INTO document_shares (document_id, user_id, permission, granted_by)
     VALUES ($1, $2, $3, $4)
     ON CONFLICT (document_id, user_id)
     DO UPDATE SET permission = EXCLUDED.permission, granted_by = EXCLUDED.granted_by, created_at = NOW()`,
    [doc.id, targetUser.id, permission, req.user.id]
  );

  await logAudit({
    actorId: req.user.id,
    action: 'SHARE_GRANTED',
    documentId: doc.id,
    details: { targetUserId: targetUser.id, targetEmail: targetUser.email, permission },
  });

  res.json({ message: `Shared with ${targetUser.email} (${permission})` });
});

router.get('/:id/shares', requireAuth, async (req, res) => {
  const docRes = await pool.query('SELECT owner_id FROM documents WHERE id = $1', [req.params.id]);
  if (docRes.rows.length === 0) return res.status(404).json({ error: 'Document not found' });
  if (docRes.rows[0].owner_id !== req.user.id) return res.status(403).json({ error: 'Forbidden' });

  const shares = await pool.query(
    `SELECT ds.user_id, u.name, u.email, ds.permission, ds.created_at
     FROM document_shares ds
     JOIN users u ON u.id = ds.user_id
     WHERE ds.document_id = $1`,
    [req.params.id]
  );

  res.json({ shares: shares.rows });
});

router.delete('/:id/share/:userId', requireAuth, async (req, res) => {
  const docRes = await pool.query('SELECT owner_id FROM documents WHERE id = $1', [req.params.id]);
  if (docRes.rows.length === 0) return res.status(404).json({ error: 'Document not found' });
  if (docRes.rows[0].owner_id !== req.user.id) return res.status(403).json({ error: 'Forbidden' });

  const delRes = await pool.query(
    'DELETE FROM document_shares WHERE document_id = $1 AND user_id = $2 RETURNING user_id',
    [req.params.id, req.params.userId]
  );

  if (delRes.rowCount === 0) return res.status(404).json({ error: 'Share record not found' });

  await logAudit({
    actorId: req.user.id,
    action: 'SHARE_REVOKED',
    documentId: req.params.id,
    details: { revokedUserId: req.params.userId },
  });

  res.json({ message: 'Access revoked immediately' });
});

router.delete('/:id', requireAuth, async (req, res) => {
  const docRes = await pool.query('SELECT * FROM documents WHERE id = $1', [req.params.id]);
  if (docRes.rows.length === 0) return res.status(404).json({ error: 'Document not found' });
  const doc = docRes.rows[0];

  if (doc.owner_id !== req.user.id) return res.status(403).json({ error: 'Forbidden' });

  await pool.query('DELETE FROM documents WHERE id = $1', [doc.id]);
  fs.unlink(path.join(STORAGE_DIR, doc.storage_filename), () => {});

  await logAudit({
    actorId: req.user.id,
    action: 'DELETE_DOC',
    documentId: doc.id,
    details: { title: doc.title },
  });

  res.json({ message: 'Document deleted' });
});

export default router;