import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { fromNodeHeaders } from 'better-auth/node';
import { getBetterAuthInstance, isBetterAuthDbReady } from '../auth.ts';
import type { AuditDatabase } from '../storage/database.ts';
import type { AuditReport } from '../types.ts';
import { safeFetch } from './ssrfGuard.ts';

export const SESSION_COOKIE_NAME = 'codecherry_session';

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// Non-production ephemeral per-process fallback secret; production requires explicit SUPABASE_JWT_SECRET or SESSION_SECRET.
const DEV_EPHEMERAL_SECRET = crypto.randomBytes(32).toString('hex');

export interface AuthenticatedUser {
  id: string;
  role: 'authenticated' | 'service';
  source?: 'better-auth' | 'supabase' | 'anon';
}

export class UnauthorizedError extends Error {
  public readonly statusCode = 401;
  public readonly code = 'UNAUTHORIZED';
  constructor(message = 'Authentication required.') {
    super(message);
    this.name = 'UnauthorizedError';
  }
}

export class ForbiddenError extends Error {
  public readonly statusCode = 403;
  public readonly code = 'FORBIDDEN';
  constructor(message = 'Access denied.') {
    super(message);
    this.name = 'ForbiddenError';
  }
}

export class NotFoundError extends Error {
  public readonly statusCode = 404;
  public readonly code = 'NOT_FOUND';
  constructor(message = 'Resource not found.') {
    super(message);
    this.name = 'NotFoundError';
  }
}

export function isValidUuid(id: string): boolean {
  return UUID_REGEX.test(id);
}

export function getJwtSecret(): string {
  const configured =
    process.env.SUPABASE_JWT_SECRET?.trim() || process.env.SESSION_SECRET?.trim();
  if (configured) return configured;
  if (process.env.NODE_ENV === 'production') {
    throw new UnauthorizedError(
      'Server authentication secret is not configured for production.',
    );
  }
  return DEV_EPHEMERAL_SECRET;
}

function b64urlEncode(buf: Buffer | string): string {
  return Buffer.from(buf).toString('base64url');
}

export function signAuthJwt(params: {
  sub: string;
  role?: 'authenticated' | 'service';
  source?: 'supabase' | 'anon';
  expiresInSec?: number;
  secret?: string;
}): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = b64urlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = b64urlEncode(
    JSON.stringify({
      sub: params.sub,
      role: params.role ?? 'authenticated',
      ...(params.source ? { src: params.source } : {}),
      iat: nowSec,
      exp: nowSec + (params.expiresInSec ?? 3600),
    }),
  );
  const key = params.secret ?? getJwtSecret();
  const sig = crypto.createHmac('sha256', key).update(`${header}.${payload}`).digest('base64url');
  return `${header}.${payload}.${sig}`;
}

export function verifyAuthJwt(token: string, overrideSecret?: string): AuthenticatedUser | null {
  const parts = token.trim().split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  if (!headerB64 || !payloadB64 || !sigB64) return null;

  let header: { alg?: string };
  let payload: { sub?: unknown; role?: unknown; exp?: unknown; src?: unknown };
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8')) as { alg?: string };
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
      sub?: unknown;
      role?: unknown;
      exp?: unknown;
      src?: unknown;
    };
  } catch {
    return null;
  }

  if (header.alg !== 'HS256') return null;

  const secret = overrideSecret ?? getJwtSecret();
  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(`${headerB64}.${payloadB64}`)
    .digest();

  let providedSig: Buffer;
  try {
    providedSig = Buffer.from(sigB64, 'base64url');
  } catch {
    return null;
  }

  if (providedSig.length !== expectedSig.length) return null;
  if (!crypto.timingSafeEqual(providedSig, expectedSig)) return null;

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp === 'number' && payload.exp <= nowSec) return null;

  if (typeof payload.sub !== 'string' || !/^[a-zA-Z0-9._:@-]{2,128}$/.test(payload.sub)) {
    return null;
  }

  return {
    id: payload.sub,
    role: payload.role === 'service' ? 'service' : 'authenticated',
    source: payload.src === 'supabase' ? 'supabase' : payload.src === 'anon' ? 'anon' : undefined,
  };
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const map: Record<string, string> = {};
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      map[key] = decodeURIComponent(val);
    } catch {
      map[key] = val;
    }
  }
  return map;
}

async function verifyViaSupabaseAuthApi(bearerToken: string): Promise<AuthenticatedUser | null> {
  const supabaseUrl = (process.env.SUPABASE_URL || process.env.VITE_SUPABASE_URL)?.trim();
  const anonOrServiceKey = (
    process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.VITE_SUPABASE_PUBLISHABLE_KEY
  )?.trim();
  if (!supabaseUrl || !anonOrServiceKey) return null;

  try {
    const { response } = await safeFetch(
      `${supabaseUrl.replace(/\/+$/, '')}/auth/v1/user`,
      {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${bearerToken}`,
          apikey: anonOrServiceKey,
        },
      },
      { maxRedirects: 1, timeoutMs: 4000 },
    );
    if (!response.ok) return null;
    const data = (await response.json()) as { id?: unknown; role?: unknown };
    if (typeof data.id !== 'string' || !/^[a-zA-Z0-9._:@-]{2,128}$/.test(data.id)) return null;
    return { id: data.id, role: 'authenticated' };
  } catch {
    return null;
  }
}

export async function verifyBearerToken(rawToken: string): Promise<AuthenticatedUser | null> {
  const localUser = verifyAuthJwt(rawToken);
  if (localUser) return { ...localUser, source: localUser.source ?? 'supabase' };

  // Fallback to live Supabase /auth/v1/user check when local HS256 secret doesn't match (e.g. ES256 Supabase JWKs)
  const remoteUser = await verifyViaSupabaseAuthApi(rawToken);
  if (remoteUser) return { ...remoteUser, source: 'supabase' };

  return null;
}

/**
 * Cryptographically verifies the logged-in user strictly from Bearer JWT or server-signed session cookie.
 * NEVER trusts user_id, plan, or credits in request bodies, query strings, or unverified headers like x-user-id.
 */
export async function requireAuthUser(req: Request): Promise<AuthenticatedUser> {
  const authHeader = req.header('authorization')?.trim();
  if (authHeader?.toLowerCase().startsWith('bearer ')) {
    const rawToken = authHeader.slice(7).trim();
    const verified = await verifyBearerToken(rawToken);
    if (verified) return verified;

    throw new UnauthorizedError('Invalid or expired authorization token.');
  }

  const cookies = parseCookies(req.header('cookie'));

  // 1. Verify Better Auth session cookie when database is configured
  if (
    isBetterAuthDbReady() &&
    (cookies['better-auth.session_token'] || cookies['__Secure-better-auth.session_token'])
  ) {
    try {
      const baSession = await getBetterAuthInstance().api.getSession({
        headers: fromNodeHeaders(req.headers),
      });
      if (baSession?.user?.id) {
        return {
          id: baSession.user.id,
          role: 'authenticated',
          source: 'better-auth',
        };
      }
    } catch {
      // Fall through to signed cookie check
    }
  }

  // 2. Verify signed CodeCherry HttpOnly session cookie
  const sessionCookie = cookies[SESSION_COOKIE_NAME];
  if (sessionCookie) {
    const cookieUser = verifyAuthJwt(sessionCookie);
    if (
      cookieUser &&
      (process.env.REQUIRE_SUPABASE_JWT !== 'true' || cookieUser.source === 'supabase')
    ) {
      return cookieUser;
    }
  }

  throw new UnauthorizedError('Authentication required.');
}

export function requireAuthMiddleware(
  req: Request,
  _res: Response,
  next: NextFunction,
): void {
  void requireAuthUser(req)
    .then((user) => {
      (req as Request & { authUser?: AuthenticatedUser }).authUser = user;
      next();
    })
    .catch((err) => next(err));
}

export function getRequestUser(req: Request): AuthenticatedUser {
  const u = (req as Request & { authUser?: AuthenticatedUser }).authUser;
  if (!u) throw new UnauthorizedError('Authentication required.');
  return u;
}

/**
 * Server-side IDOR guard for every audit-scoped route.
 * - Rejects malformed non-UUID auditIds before hitting DB.
 * - Enforces BOTH id AND user_id ownership.
 * - Returns 404 Not Found (never 403) so audit IDs cannot be enumerated.
 */
export function requireAuditOwner(
  db: AuditDatabase,
  auditId: string,
  userId: string,
): AuditReport {
  if (!isValidUuid(auditId)) {
    throw new NotFoundError('Audit not found.');
  }
  const report = db.getReportForUser(auditId, userId);
  if (!report) {
    throw new NotFoundError('Audit not found.');
  }
  return report;
}

export function mintSessionCookie(
  res: Response,
  userId: string = crypto.randomUUID(),
  source: 'supabase' | 'anon' = 'anon',
): { userId: string; token: string } {
  const token = signAuthJwt({
    sub: userId,
    role: 'authenticated',
    source,
    expiresInSec: 7 * 24 * 3600,
  });
  const isProd = process.env.NODE_ENV === 'production';
  const attrs = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${7 * 24 * 3600}`,
    ...(isProd ? ['Secure'] : []),
  ];
  res.setHeader('Set-Cookie', attrs.join('; '));
  return { userId, token };
}

export function clearSessionCookie(res: Response): void {
  const isProd = process.env.NODE_ENV === 'production';
  const attrs = [
    `${SESSION_COOKIE_NAME}=`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    'Max-Age=0',
    ...(isProd ? ['Secure'] : []),
  ];
  res.setHeader('Set-Cookie', attrs.join('; '));
}
