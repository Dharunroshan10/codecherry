import fs from 'node:fs';
import path from 'node:path';
import { Pool } from 'pg';
import { loadDotEnv } from '../envLoader.ts';

loadDotEnv();

const connectionString =
  process.env.DATABASE_URL?.trim() ||
  process.env.POSTGRES_URL_NON_POOLING?.trim() ||
  process.env.POSTGRES_URL?.trim();

if (!connectionString) {
  console.error('DATABASE_URL or POSTGRES_URL is required to run serverless_audits migration.');
  process.exit(1);
}

const isLocal =
  connectionString.includes('localhost') || connectionString.includes('127.0.0.1');

const pool = new Pool({
  connectionString,
  ssl: isLocal ? undefined : { rejectUnauthorized: false },
});

try {
  const migrationPath = path.resolve('supabase/migrations/0009_serverless_audits.sql');
  const sql = fs.readFileSync(migrationPath, 'utf8');
  await pool.query(sql);

  const check = await pool.query<{ table_name: string }>(
    `SELECT table_name FROM information_schema.tables
     WHERE table_schema = 'public' AND table_name = 'serverless_audits'`,
  );
  console.log('Serverless audits table verified:', check.rows.map((r) => r.table_name));
} finally {
  await pool.end();
}
