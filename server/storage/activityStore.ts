import crypto from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import { Pool } from 'pg';
import { scrubSecrets } from '../security/logScrubber.ts';

function getDatabaseUrl(): string {
  return (
    process.env.DATABASE_URL?.trim() ||
    process.env.POSTGRES_URL?.trim() ||
    process.env.POSTGRES_URL_NON_POOLING?.trim() ||
    ''
  );
}

function buildPgPool(rawConnectionString: string): Pool {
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

  const pool = new Pool({
    connectionString,
    ssl: isLocal ? undefined : { rejectUnauthorized: false },
    max: 4,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 8_000,
  });
  pool.on('error', () => undefined);
  return pool;
}

let cachedPool: Pool | null = null;

function getPool(): Pool | null {
  const dbUrl = getDatabaseUrl();
  if (!dbUrl) return null;
  if (!cachedPool) {
    cachedPool = buildPgPool(dbUrl);
  }
  return cachedPool;
}

export type ActivityEventType =
  | 'guest_continue'
  | 'login_google'
  | 'login_email'
  | 'signup_email'
  | 'logout'
  | 'scan_started'
  | 'scan_completed'
  | 'chat_asked'
  | 'report_viewed'
  | 'fix_prompt_copied';

export function extractRequestClientMeta(req: IncomingMessage): {
  ipAddress: string | null;
  userAgent: string | null;
} {
  const forwarded = req.headers['x-forwarded-for'];
  const rawIp = Array.isArray(forwarded)
    ? forwarded[0]
    : typeof forwarded === 'string'
      ? forwarded.split(',')[0]
      : req.socket?.remoteAddress;
  const ipAddress = rawIp ? rawIp.trim().slice(0, 64) : null;
  const uaRaw = req.headers['user-agent'];
  const userAgent = typeof uaRaw === 'string' ? uaRaw.trim().slice(0, 220) : null;
  return { ipAddress, userAgent };
}

export async function recordUserActivity(params: {
  userId: string;
  isAuthenticated?: boolean;
  eventType: ActivityEventType | string;
  sourceKind?: string | null;
  targetLabel?: string | null;
  metadata?: Record<string, unknown>;
  ipAddress?: string | null;
  userAgent?: string | null;
}): Promise<boolean> {
  const pool = getPool();
  if (!pool) return false;

  const id = crypto.randomUUID();
  const safeTarget = params.targetLabel ? scrubSecrets(params.targetLabel).slice(0, 180) : null;
  const safeSourceKind = params.sourceKind ? params.sourceKind.slice(0, 40) : null;
  const safeEvent = params.eventType.slice(0, 60);

  let safeMeta: Record<string, unknown> = {};
  if (params.metadata) {
    try {
      safeMeta = JSON.parse(scrubSecrets(JSON.stringify(params.metadata))) as Record<
        string,
        unknown
      >;
    } catch {
      safeMeta = {};
    }
  }

  try {
    await pool.query(
      `INSERT INTO user_activity
         (id, user_id, is_authenticated, event_type, source_kind, target_label, metadata, ip_address, user_agent)
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9)`,
      [
        id,
        params.userId,
        Boolean(params.isAuthenticated),
        safeEvent,
        safeSourceKind,
        safeTarget,
        JSON.stringify(safeMeta),
        params.ipAddress ?? null,
        params.userAgent ?? null,
      ],
    );
    return true;
  } catch {
    return false;
  }
}
