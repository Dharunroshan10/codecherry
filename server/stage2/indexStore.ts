import type { AuditDatabase } from '../storage/database.ts';
import type { CodeChunk, CodeEdge, CodeSymbol } from '../types.ts';
import { computeLocalEmbedding } from './chunker.ts';

export interface HybridSearchHit {
  chunk: CodeChunk;
  score: number;
  bm25Score: number;
  vectorScore: number;
}

function tokenize(text: string): string[] {
  return (
    text
      .replace(/([a-z])([A-Z])/g, '$1 $2')
      .toLowerCase()
      .match(/[a-z0-9_]{2,}/g) ?? []
  );
}

function cosineSimilarity(a: number[], b: number[]): number {
  const len = Math.min(a.length, b.length);
  let dot = 0;
  for (let i = 0; i < len; i++) dot += a[i] * b[i];
  return dot;
}

export function searchHybrid(
  db: AuditDatabase,
  repoId: string,
  commitSha: string,
  query: string,
  topK = 6,
): HybridSearchHit[] {
  const chunks = db.getChunksForScope(repoId, commitSha);
  if (chunks.length === 0) return [];

  const queryTokens = [...new Set(tokenize(query))];
  const queryVec = computeLocalEmbedding(query);

  // Compute BM25 stats across scoped corpus
  const docTokens = chunks.map((c) => tokenize(`${c.file} ${c.symbolName ?? ''} ${c.content}`));
  const avgDocLen =
    docTokens.reduce((sum, toks) => sum + toks.length, 0) / Math.max(1, docTokens.length);
  const df = new Map<string, number>();
  for (const qt of queryTokens) {
    let count = 0;
    for (const toks of docTokens) {
      if (toks.includes(qt)) count++;
    }
    df.set(qt, count);
  }

  const N = chunks.length;
  const k1 = 1.5;
  const b = 0.75;

  const bm25Scores = chunks.map((_, idx) => {
    const toks = docTokens[idx];
    const dl = toks.length || 1;
    let score = 0;
    for (const qt of queryTokens) {
      let tf = 0;
      for (const t of toks) if (t === qt) tf++;
      if (tf === 0) continue;
      const nq = df.get(qt) ?? 0;
      const idf = Math.log(1 + (N - nq + 0.5) / (nq + 0.5));
      score += idf * ((tf * (k1 + 1)) / (tf + k1 * (1 - b + b * (dl / Math.max(1, avgDocLen)))));
    }
    return score;
  });

  const vectorScores = chunks.map((c) => cosineSimilarity(queryVec, c.embedding));

  // Reciprocal Rank Fusion (RRF) combining BM25 + vector cosine similarity
  const bm25Rank = chunks
    .map((_, idx) => idx)
    .sort((a, b) => bm25Scores[b] - bm25Scores[a]);
  const vecRank = chunks
    .map((_, idx) => idx)
    .sort((a, b) => vectorScores[b] - vectorScores[a]);

  const rrf = new Float64Array(chunks.length);
  const K = 60;
  bm25Rank.forEach((docIdx, r) => {
    if (bm25Scores[docIdx] > 0) rrf[docIdx] += 1 / (K + r + 1);
  });
  vecRank.forEach((docIdx, r) => {
    if (vectorScores[docIdx] > 0.05) rrf[docIdx] += 1 / (K + r + 1);
  });

  return chunks
    .map((chunk, idx) => ({
      chunk,
      score: Number(rrf[idx].toFixed(5)),
      bm25Score: Number(bm25Scores[idx].toFixed(3)),
      vectorScore: Number(vectorScores[idx].toFixed(3)),
    }))
    .filter((hit) => hit.score > 0 || hit.vectorScore > 0.05)
    .sort((a, b) => b.score - a.score)
    .slice(0, topK);
}

export function getOneHopNeighbors(
  symbols: CodeSymbol[],
  edges: CodeEdge[],
  seedFiles: Set<string>,
): { neighborFiles: Set<string>; callers: CodeEdge[]; callees: CodeEdge[] } {
  const neighborFiles = new Set<string>();
  const callers: CodeEdge[] = [];
  const callees: CodeEdge[] = [];

  for (const edge of edges) {
    if (seedFiles.has(edge.fromFile)) {
      callees.push(edge);
      if (edge.toFile && edge.toFile !== edge.fromFile && !edge.toFile.startsWith('@')) {
        neighborFiles.add(edge.toFile);
      }
    }
    if (seedFiles.has(edge.toFile)) {
      callers.push(edge);
      if (edge.fromFile && edge.fromFile !== edge.toFile) {
        neighborFiles.add(edge.fromFile);
      }
    }
  }

  // Always pull auth middleware & RLS SQL files connected conceptually in diff mode
  for (const s of symbols) {
    if (s.isAuthMiddleware || s.kind === 'policy') {
      neighborFiles.add(s.file);
    }
  }

  return { neighborFiles, callers, callees };
}
