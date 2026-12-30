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
  console.error('DATABASE_URL or POSTGRES_URL is required to run metered billing migration.');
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
  const migrationPath = path.resolve('supabase/migrations/0011_metered_wallet_razorpay.sql');
  const sql = fs.readFileSync(migrationPath, 'utf8');
  await pool.query(sql);

  const tables = await pool.query<{ table_name: string }>(
    `SELECT table_name
     FROM information_schema.tables
     WHERE table_schema = 'public'
       AND table_name IN (
         'user_wallets',
         'credit_reservations',
         'wallet_ledger',
         'ai_usage_ledger',
         'razorpay_transactions',
         'platform_prepay_tracker'
       )
     ORDER BY table_name`,
  );

  const routines = await pool.query<{ routine_name: string }>(
    `SELECT routine_name
     FROM information_schema.routines
     WHERE routine_schema = 'public'
       AND routine_name IN (
         'ensure_user_wallet',
         'reserve_credits',
         'settle_reservation',
         'release_reservation',
         'grant_razorpay_credits',
         'reap_stale_reservations'
       )
     ORDER BY routine_name`,
  );

  console.log('Metered billing tables verified:', tables.rows.map((r) => r.table_name));
  console.log('Metered billing RPCs verified:', routines.rows.map((r) => r.routine_name));
} finally {
  await pool.end();
}
