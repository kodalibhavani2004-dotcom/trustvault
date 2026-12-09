import jwt from 'jsonwebtoken';

const PRIMARY_SECRET = process.env.JWT_SECRET || 'trustvault_fallback_secret_2026';
const SECONDARY_SECRET = process.env.SESSION_SECRET || 'trustvault_fallback_secret_2026';

export function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  const bearerToken =
    authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  const token = req.cookies?.token || bearerToken;

  if (!token) {
    return res.status(401).json({ error: 'Authentication required' });
  }

  try {
    req.user = jwt.verify(token, PRIMARY_SECRET);
    return next();
  } catch {
    try {
      req.user = jwt.verify(token, SECONDARY_SECRET);
      return next();
    } catch {
      return res.status(401).json({ error: 'Invalid or expired session. Please login again.' });
    }
  }
}