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
  console.error('DATABASE_URL or POSTGRES_URL is required to run user_activity migration.');
  process.exit(1);
}

const isLocal =
  connectionString.includes('localhost') || connectionString.includes('127.0.0.1');

const pool = new Pool({
  connectionString,
  ssl: isLocal ? undefined : { rejectUnauthorized: false },
});

try {
  const migrationPath = path.resolve('supabase/migrations/0010_user_activity.sql');
  const sql = fs.readFileSync(migrationPath, 'utf8');
  await pool.query(sql);

  const check = await pool.query<{ table_name: string; table_type: string }>(
    `SELECT table_name, table_type FROM information_schema.tables
     WHERE table_schema = 'public' AND table_name IN ('user_activity', 'user_activity_feed')
     ORDER BY table_name`,
  );
  console.log('Activity objects verified:', check.rows);
} finally {
  await pool.end();
}
