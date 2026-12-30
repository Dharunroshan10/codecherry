import fs from 'node:fs';
import path from 'node:path';
import { Pool } from 'pg';
import { loadDotEnv } from '../envLoader.ts';

loadDotEnv();

const rawConnectionString =
  process.env.DATABASE_URL?.trim() ||
  process.env.POSTGRES_URL_NON_POOLING?.trim() ||
  process.env.POSTGRES_URL?.trim();

if (!rawConnectionString) {
  console.error('DATABASE_URL or POSTGRES_URL is required to run lazy stale-hold migration.');
  process.exit(1);
}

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
});

try {
  const migrationPath = path.resolve('supabase/migrations/0012_lazy_stale_hold_cleanup.sql');
  const sql = fs.readFileSync(migrationPath, 'utf8');
  await pool.query(sql);

  const idxCheck = await pool.query<{ indexname: string }>(
    `SELECT indexname FROM pg_indexes
     WHERE schemaname = 'public'
       AND tablename = 'credit_reservations'
       AND indexname = 'idx_credit_reservations_user_active_expiry'`,
  );

  const fnCheck = await pool.query<{ proname: string; has_lazy_cleanup: boolean }>(
    `SELECT proname, (prosrc LIKE '%FOR UPDATE SKIP LOCKED%') AS has_lazy_cleanup
     FROM pg_proc p
     JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'public' AND proname IN ('reserve_credits', 'reap_stale_reservations')
     ORDER BY proname`,
  );

  console.log('Index verified:', idxCheck.rows.map((r) => r.indexname));
  console.log('RPCs verified:', fnCheck.rows);
} finally {
  await pool.end();
}
