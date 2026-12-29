import { Pool } from 'pg';
import type { AuditReport, CodeChunk } from '../types.ts';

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
    max: 5,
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

export interface StoredServerlessAudit {
  id: string;
  userId: string;
  sourceKind: string;
  sourceLabel: string;
  score: number;
  report: AuditReport;
  chunks: CodeChunk[];
  createdAt: string;
}

const MAX_MEMORY_ENTRIES = 25;
const memoryFallback = new Map<string, StoredServerlessAudit>();

function saveToMemory(entry: StoredServerlessAudit): void {
  if (memoryFallback.has(entry.id)) {
    memoryFallback.delete(entry.id);
  }
  memoryFallback.set(entry.id, entry);
  while (memoryFallback.size > MAX_MEMORY_ENTRIES) {
    const oldestKey = memoryFallback.keys().next().value;
    if (oldestKey === undefined) break;
    memoryFallback.delete(oldestKey);
  }
}

export function isPgAuditStoreReady(): boolean {
  return Boolean(getDatabaseUrl());
}

export async function saveServerlessAudit(params: {
  id: string;
  userId: string;
  sourceKind: string;
  sourceLabel: string;
  score: number;
  report: AuditReport;
  chunks: CodeChunk[];
}): Promise<boolean> {
  const entry: StoredServerlessAudit = {
    id: params.id,
    userId: params.userId,
    sourceKind: params.sourceKind,
    sourceLabel: params.sourceLabel,
    score: params.score,
    report: params.report,
    chunks: params.chunks.slice(0, 220),
    createdAt: params.report.createdAt || new Date().toISOString(),
  };

  // Always keep hot copy for immediate follow-up chat in same process
  saveToMemory(entry);

  const pool = getPool();
  if (!pool) return false;

  try {
    await pool.query(
      `INSERT INTO serverless_audits (id, user_id, source_kind, source_label, score, report_json, chunks_json, created_at)
       VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8::timestamptz)
       ON CONFLICT (id) DO UPDATE SET
         score = EXCLUDED.score,
         report_json = EXCLUDED.report_json,
         chunks_json = EXCLUDED.chunks_json`,
      [
        entry.id,
        entry.userId,
        entry.sourceKind,
        entry.sourceLabel,
        entry.score,
        JSON.stringify(entry.report),
        JSON.stringify(entry.chunks),
        entry.createdAt,
      ],
    );
    return true;
  } catch {
    return false;
  }
}

export async function listServerlessAuditsForUser(
  userId: string,
  limit = 20,
): Promise<AuditReport[]> {
  const safeLimit = Math.max(1, Math.min(50, limit));
  const pool = getPool();
  if (pool) {
    try {
      const res = await pool.query<{ report_json: AuditReport }>(
        `SELECT report_json
         FROM serverless_audits
         WHERE user_id = $1
         ORDER BY created_at DESC
         LIMIT $2`,
        [userId, safeLimit],
      );
      return res.rows.map((r) => r.report_json);
    } catch {
      // Fall through to in-memory fallback
    }
  }

  return [...memoryFallback.values()]
    .filter((entry) => entry.userId === userId)
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
    .slice(0, safeLimit)
    .map((entry) => entry.report);
}

export async function getServerlessAuditForUser(
  auditId: string,
  userId: string,
): Promise<{ report: AuditReport; chunks: CodeChunk[] } | null> {
  const pool = getPool();
  if (pool) {
    try {
      const res = await pool.query<{
        report_json: AuditReport;
        chunks_json: CodeChunk[] | null;
      }>(
        `SELECT report_json, chunks_json
         FROM serverless_audits
         WHERE id = $1 AND user_id = $2
         LIMIT 1`,
        [auditId, userId],
      );
      const row = res.rows[0];
      if (!row) return null;
      return {
        report: row.report_json,
        chunks: Array.isArray(row.chunks_json) ? row.chunks_json : [],
      };
    } catch {
      // Fall through to in-memory fallback
    }
  }

  const mem = memoryFallback.get(auditId);
  if (!mem || mem.userId !== userId) return null;
  return { report: mem.report, chunks: mem.chunks };
}
