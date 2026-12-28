import pg from 'pg';
import { safeLog } from '../security/logScrubber.ts';
import type { CodeChunk } from '../types.ts';

const { Pool } = pg;

let pool: pg.Pool | null = null;

function getPool(): pg.Pool | null {
  const url = process.env.DATABASE_URL?.trim();
  if (!url) return null;
  if (!pool) {
    pool = new Pool({ connectionString: url, max: 6, idleTimeoutMillis: 30_000 });
  }
  return pool;
}

function toPgVectorLiteral(vec: number[]): string {
  return `[${vec.map((n) => Number.isFinite(n) ? n.toFixed(5) : '0').join(',')}]`;
}

/**
 * Syncs AST-bounded code chunks and 256-dim embeddings into PostgreSQL + pgvector
 * when DATABASE_URL is configured (matches supabase/migrations/0002_audit_engine_pgvector.sql).
 */
export async function syncChunksToPgVector(
  repoId: string,
  commitSha: string,
  chunks: CodeChunk[],
): Promise<boolean> {
  const dbPool = getPool();
  if (!dbPool || chunks.length === 0) return false;

  const client = await dbPool.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      'DELETE FROM code_chunks WHERE repo_id = $1 AND commit_sha = $2',
      [repoId, commitSha],
    );

    const insertSql = `
      INSERT INTO code_chunks (
        id, repo_id, commit_sha, file_path, symbol_name, start_line, end_line, content, embedding
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::vector)
      ON CONFLICT (id) DO UPDATE SET
        content = EXCLUDED.content,
        embedding = EXCLUDED.embedding
    `;

    for (const c of chunks) {
      await client.query(insertSql, [
        `${repoId}:${commitSha}:${c.id}`,
        repoId,
        commitSha,
        c.file,
        c.symbolName ?? null,
        c.startLine,
        c.endLine,
        c.content,
        toPgVectorLiteral(c.embedding),
      ]);
    }

    await client.query('COMMIT');
    return true;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    safeLog('warn', `pgvector sync skipped: ${err instanceof Error ? err.message : 'db error'}`);
    return false;
  } finally {
    client.release();
  }
}

export interface PgHybridHit {
  id: string;
  file: string;
  symbolName?: string;
  startLine: number;
  endLine: number;
  content: string;
  score: number;
}

/**
 * Hybrid pgvector cosine similarity + Postgres tsvector BM25-like ranking scoped by repo_id + commit_sha.
 */
export async function searchPgVectorHybrid(
  repoId: string,
  commitSha: string,
  query: string,
  queryVec: number[],
  topK = 6,
): Promise<PgHybridHit[]> {
  const dbPool = getPool();
  if (!dbPool) return [];

  const sql = `
    WITH vec_hits AS (
      SELECT id, file_path, symbol_name, start_line, end_line, content,
             ROW_NUMBER() OVER (ORDER BY embedding <=> $3::vector) AS r_vec
      FROM code_chunks
      WHERE repo_id = $1 AND commit_sha = $2
      LIMIT 40
    ),
    fts_hits AS (
      SELECT id, file_path, symbol_name, start_line, end_line, content,
             ROW_NUMBER() OVER (ORDER BY ts_rank_cd(search_tsv, plainto_tsquery('english', $4)) DESC) AS r_fts
      FROM code_chunks
      WHERE repo_id = $1 AND commit_sha = $2
        AND search_tsv @@ plainto_tsquery('english', $4)
      LIMIT 40
    )
    SELECT
      COALESCE(v.id, f.id) AS id,
      COALESCE(v.file_path, f.file_path) AS file_path,
      COALESCE(v.symbol_name, f.symbol_name) AS symbol_name,
      COALESCE(v.start_line, f.start_line) AS start_line,
      COALESCE(v.end_line, f.end_line) AS end_line,
      COALESCE(v.content, f.content) AS content,
      (COALESCE(1.0 / (60 + v.r_vec), 0) + COALESCE(1.0 / (60 + f.r_fts), 0)) AS rrf_score
    FROM vec_hits v
    FULL OUTER JOIN fts_hits f ON v.id = f.id
    ORDER BY rrf_score DESC
    LIMIT $5
  `;

  const res = await dbPool.query(sql, [
    repoId,
    commitSha,
    toPgVectorLiteral(queryVec),
    query,
    topK,
  ]);

  return res.rows.map((r: Record<string, unknown>) => ({
    id: String(r.id),
    file: String(r.file_path),
    symbolName: r.symbol_name ? String(r.symbol_name) : undefined,
    startLine: Number(r.start_line),
    endLine: Number(r.end_line),
    content: String(r.content),
    score: Number(r.rrf_score),
  }));
}
