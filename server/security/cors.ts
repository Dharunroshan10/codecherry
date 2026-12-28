import type { NextFunction, Request, Response } from 'express';

const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export function getAllowedOrigins(): Set<string> {
  const configured = (process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((o) => o.trim().replace(/\/+$/, ''))
    .filter(Boolean);

  const set = new Set<string>(configured);
  if (process.env.NODE_ENV !== 'production') {
    set.add('http://localhost:3000');
    set.add('http://localhost:5173');
    set.add('http://127.0.0.1:4173');
  }
  return set;
}

export function strictCorsMiddleware(req: Request, res: Response, next: NextFunction): void {
  const existingVary = res.getHeader('Vary');
  res.setHeader('Vary', existingVary ? `${String(existingVary)}, Origin` : 'Origin');

  const rawOrigin = req.header('origin')?.trim();
  if (!rawOrigin) {
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
    return;
  }

  const normalizedOrigin = rawOrigin.replace(/\/+$/, '');
  const allowed = getAllowedOrigins();
  const isAllowed = allowed.has(normalizedOrigin);

  if (!isAllowed) {
    // Never emit Access-Control-Allow-* headers for untrusted origins
    if (req.method === 'OPTIONS' || STATE_CHANGING_METHODS.has(req.method)) {
      res.status(403).json({
        error: 'Origin not permitted by CORS policy.',
        code: 'CORS_FORBIDDEN',
        requestId: (req as Request & { requestId?: string }).requestId,
      });
      return;
    }
    next();
    return;
  }

  res.setHeader('Access-Control-Allow-Origin', normalizedOrigin);
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, Idempotency-Key');

  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return;
  }

  next();
}
