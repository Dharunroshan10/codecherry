import crypto from 'node:crypto';
import { betterAuth } from 'better-auth';
import { getSharedDatabaseUrl, getSharedPgPool } from './storage/pgPool.ts';

const DEV_EPHEMERAL_SECRET = crypto.randomBytes(32).toString('hex');

function getDatabaseUrl(): string {
  return getSharedDatabaseUrl();
}

function getAuthSecret(): string {
  return (
    process.env.BETTER_AUTH_SECRET?.trim() ||
    process.env.SESSION_SECRET?.trim() ||
    process.env.SUPABASE_JWT_SECRET?.trim() ||
    DEV_EPHEMERAL_SECRET
  );
}

function getTrustedOrigins(): string[] {
  const origins = new Set<string>();

  const configured = (process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((o) => o.trim().replace(/\/+$/, ''))
    .filter(Boolean);
  for (const o of configured) origins.add(o);

  const baseUrl = process.env.BETTER_AUTH_URL?.trim().replace(/\/+$/, '');
  if (baseUrl) origins.add(baseUrl);

  if (process.env.VERCEL_URL?.trim()) {
    origins.add(`https://${process.env.VERCEL_URL.trim()}`);
  }
  if (process.env.VERCEL_PROJECT_PRODUCTION_URL?.trim()) {
    origins.add(`https://${process.env.VERCEL_PROJECT_PRODUCTION_URL.trim()}`);
  }

  if (process.env.NODE_ENV !== 'production') {
    origins.add('http://localhost:5173');
    origins.add('http://127.0.0.1:5173');
    origins.add('http://localhost:4173');
    origins.add('http://127.0.0.1:4173');
    origins.add('http://localhost:3000');
  }

  return Array.from(origins);
}

function createBetterAuth() {
  const sharedPool = getSharedPgPool();
  const googleClientId = process.env.GOOGLE_CLIENT_ID?.trim();
  const googleClientSecret = process.env.GOOGLE_CLIENT_SECRET?.trim();

  return betterAuth({
    database: sharedPool ?? undefined,
    secret: getAuthSecret(),
    baseURL: process.env.BETTER_AUTH_URL?.trim() || undefined,
    trustedOrigins: getTrustedOrigins(),
    emailAndPassword: {
      enabled: true,
    },
    socialProviders:
      googleClientId && googleClientSecret
        ? {
            google: {
              clientId: googleClientId,
              clientSecret: googleClientSecret,
              prompt: 'select_account',
            },
          }
        : {},
    session: {
      cookieCache: {
        enabled: true,
        maxAge: 5 * 60,
      },
    },
    rateLimit: {
      enabled: process.env.NODE_ENV === 'production',
      storage: 'memory',
      window: 60,
      max: 30,
    },
  });
}

let cachedAuth: ReturnType<typeof createBetterAuth> | null = null;

export function isBetterAuthDbReady(): boolean {
  return Boolean(getDatabaseUrl());
}

export function isBetterAuthGoogleReady(): boolean {
  return Boolean(
    process.env.GOOGLE_CLIENT_ID?.trim() && process.env.GOOGLE_CLIENT_SECRET?.trim(),
  );
}

export function getBetterAuthCallbackUrl(origin?: string): string {
  const base =
    origin?.replace(/\/+$/, '') ||
    process.env.BETTER_AUTH_URL?.trim().replace(/\/+$/, '') ||
    (process.env.VERCEL_PROJECT_PRODUCTION_URL
      ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL.trim()}`
      : 'http://127.0.0.1:4173');
  return `${base}/api/auth/callback/google`;
}

export function getBetterAuthInstance() {
  if (!cachedAuth) {
    cachedAuth = createBetterAuth();
  }
  return cachedAuth;
}
