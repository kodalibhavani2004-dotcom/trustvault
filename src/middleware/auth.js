import jwt from 'jsonwebtoken';
import { pool } from '../db.js';

export async function requireAuth(req, res, next) {
  try {
    const token = req.cookies?.tv_session;
    if (!token) return res.status(401).json({ error: 'Authentication required' });

    const decoded = jwt.verify(token, process.env.SESSION_SECRET);
    const { rows } = await pool.query(
      'SELECT id, name, email, role FROM users WHERE id = $1',
      [decoded.userId]
    );

    if (rows.length === 0) return res.status(401).json({ error: 'Invalid session' });
    req.user = rows[0];
    next();
  } catch {
    return res.status(401).json({ error: 'Session expired or invalid' });
  }
}