import { Pool } from 'pg';

declare global {
  var __codecherryPgPool: Pool | undefined;
  var __codecherryPgPoolUrl: string | undefined;
}

export function getSharedDatabaseUrl(): string {
  return (
    process.env.DATABASE_URL?.trim() ||
    process.env.POSTGRES_URL?.trim() ||
    process.env.POSTGRES_URL_NON_POOLING?.trim() ||
    ''
  );
}

export function buildServerlessPgPool(rawConnectionString: string): Pool {
  const isLocal =
    rawConnectionString.includes('localhost') || rawConnectionString.includes('127.0.0.1');

  let connectionString = rawConnectionString;
  if (!isLocal) {
    try {
      const parsed = new URL(rawConnectionString);
      parsed.searchParams.delete('sslmode');
      parsed.searchParams.delete('uselibpqcompat');
      connectionString = parsed.toString();
    } catch {
      connectionString = rawConnectionString;
    }
  }

  const isServerless = Boolean(process.env.VERCEL) || process.env.NODE_ENV === 'production';

  const pool = new Pool({
    connectionString,
    ssl: isLocal ? undefined : { rejectUnauthorized: false },
    // Keep per-container pool tiny so Supabase Session pooler (max 15 clients total) is never exhausted
    max: isServerless ? 2 : 5,
    idleTimeoutMillis: isServerless ? 5_000 : 15_000,
    connectionTimeoutMillis: 8_000,
    allowExitOnIdle: true,
  });

  pool.on('error', () => undefined);
  return pool;
}

/**
 * Single process-wide shared pg.Pool reused by Better Auth, Wallet Store,
 * GitHub OAuth Connections, Audit Store, Activity Store, and pgvector Store.
 * Reduces max concurrent clients per Vercel container from 24 -> 2 (12x reduction).
 */
export function getSharedPgPool(): Pool | null {
  const url = getSharedDatabaseUrl();
  if (!url) return null;

  if (!globalThis.__codecherryPgPool || globalThis.__codecherryPgPoolUrl !== url) {
    globalThis.__codecherryPgPool = buildServerlessPgPool(url);
    globalThis.__codecherryPgPoolUrl = url;
  }

  return globalThis.__codecherryPgPool;
}
