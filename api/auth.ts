import type { IncomingMessage, ServerResponse } from 'node:http';
import { toNodeHandler } from 'better-auth/node';
import {
  getBetterAuthCallbackUrl,
  getBetterAuthInstance,
  isBetterAuthDbReady,
  isBetterAuthGoogleReady,
} from '../server/auth.ts';

/**
 * Single Vercel Serverless Function handling all `/api/auth/*` routes via vercel.json rewrite.
 * Runs 24/7 in the cloud using Supabase Postgres (`POSTGRES_URL` / `DATABASE_URL`).
 */
export default async function handler(
  req: IncomingMessage & { originalUrl?: string },
  res: ServerResponse,
) {
  const rawUrl = req.originalUrl || req.url || '/';
  const host = (req.headers['x-forwarded-host'] as string | undefined)?.split(',')[0]?.trim() ||
    req.headers.host ||
    'localhost';
  const proto =
    (req.headers['x-forwarded-proto'] as string | undefined)?.split(',')[0]?.trim() || 'https';
  const origin = `${proto}://${host}`;
  const pathname = rawUrl.split('?')[0].replace(/\/+$/, '');

  // Public auth status check (zero secrets)
  if (pathname === '/api/auth/config') {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(
      JSON.stringify({
        ok: true,
        provider: 'better-auth',
        dbConfigured: isBetterAuthDbReady(),
        googleConfigured: isBetterAuthGoogleReady(),
        callbackUrl: getBetterAuthCallbackUrl(origin),
      }),
    );
    return;
  }

  // Compatibility shims for frontend apiFetch session bootstrap & logout (prevents noisy 404s on Vercel)
  if (pathname === '/api/auth/session') {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ ok: true, provider: 'better-auth' }));
    return;
  }

  if (pathname === '/api/auth/logout') {
    const isProd = process.env.NODE_ENV === 'production';
    res.statusCode = 200;
    res.setHeader(
      'Set-Cookie',
      [
        'cc_anon_uid=',
        'Path=/',
        'HttpOnly',
        'SameSite=Lax',
        'Max-Age=0',
        ...(isProd ? ['Secure'] : []),
      ].join('; '),
    );
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  try {
    // Ensure req.url retains the full /api/auth/... path for Better Auth
    if (!req.url?.startsWith('/api/auth')) {
      req.url = rawUrl;
    }
    const auth = getBetterAuthInstance();
    const nodeHandler = toNodeHandler(auth);
    await nodeHandler(req, res);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Internal auth error';
    console.error('[api/auth] invocation error:', message);
    if (!res.headersSent) {
      res.statusCode = 500;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(
        JSON.stringify({
          error: 'AUTH_HANDLER_ERROR',
          message,
        }),
      );
    }
  }
}
