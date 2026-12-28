import type { IncomingMessage, ServerResponse } from 'node:http';
import { toNodeHandler } from 'better-auth/node';
import {
  getBetterAuthCallbackUrl,
  getBetterAuthInstance,
  isBetterAuthDbReady,
  isBetterAuthGoogleReady,
} from '../../server/auth.ts';

/**
 * Vercel Serverless Function catch-all for Better Auth (`/api/auth/*`).
 * Runs 24/7 in the cloud on Vercel using Supabase Postgres (`POSTGRES_URL` / `DATABASE_URL`).
 */
export default async function handler(req: IncomingMessage, res: ServerResponse) {
  const url = req.url || '/';
  const host = req.headers.host || 'localhost';
  const proto =
    (req.headers['x-forwarded-proto'] as string | undefined)?.split(',')[0]?.trim() || 'https';
  const origin = `${proto}://${host}`;

  // Lightweight status endpoint used by the Login Page before redirecting to Google
  if (url.startsWith('/api/auth/config')) {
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

  const nodeHandler = toNodeHandler(getBetterAuthInstance());
  return nodeHandler(req, res);
}
