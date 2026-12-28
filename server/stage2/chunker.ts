import type { CodeChunk, CodeSymbol, CollectedFile } from '../types.ts';

const MAX_CHUNK_LINES = 110;
const CHUNK_OVERLAP_LINES = 6;

export const EMBEDDING_DIM = 256;

function fnv1aHash(str: string): number {
  let hash = 2166136261;
  for (let i = 0; i < str.length; i++) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

/**
 * Computes a deterministic, normalized 256-dim dense embedding vector combining
 * camelCase/snake_case identifier tokens, file-path tokens, and character trigrams.
 * Works offline at 1,000+ file scale with zero API latency and plugs cleanly into pgvector(256).
 */
export function computeLocalEmbedding(text: string): number[] {
  const vec = new Float32Array(EMBEDDING_DIM);
  const expanded = text
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .toLowerCase();
  const tokens = expanded.match(/[a-z0-9_]{2,}/g) ?? [];

  for (const tok of tokens) {
    const h1 = fnv1aHash(tok);
    const idx = h1 % EMBEDDING_DIM;
    const sign = (h1 & 1) === 0 ? 1 : -1;
    vec[idx] += sign * 1.4;

    if (tok.length >= 4) {
      for (let i = 0; i <= tok.length - 3; i++) {
        const tri = tok.slice(i, i + 3);
        const th = fnv1aHash(tri);
        vec[th % EMBEDDING_DIM] += ((th & 1) === 0 ? 1 : -1) * 0.35;
      }
    }
  }

  let norm = 0;
  for (let i = 0; i < EMBEDDING_DIM; i++) norm += vec[i] * vec[i];
  norm = Math.sqrt(norm);
  if (norm > 0) {
    for (let i = 0; i < EMBEDDING_DIM; i++) vec[i] /= norm;
  }

  return Array.from(vec, (v) => Number(v.toFixed(5)));
}

export function chunkFileByAst(
  file: CollectedFile,
  symbols: Omit<CodeSymbol, 'repoId' | 'commitSha'>[],
): Array<Omit<CodeChunk, 'repoId' | 'commitSha'>> {
  const lines = file.content.split(/\r?\n/);
  const chunks: Array<Omit<CodeChunk, 'repoId' | 'commitSha'>> = [];

  // Keep short header imports for context across chunks
  const importHeader = lines
    .slice(0, 20)
    .filter((l) => /^\s*(?:import|from|require|const\s+\{.*\}\s*=\s*require)/i.test(l))
    .slice(0, 8)
    .join('\n');

  const sortedSymbols = [...symbols]
    .filter((s) => s.endLine >= s.startLine && s.startLine >= 1)
    .sort((a, b) => a.startLine - b.startLine);

  if (sortedSymbols.length === 0) {
    for (let start = 0; start < lines.length; start += MAX_CHUNK_LINES - CHUNK_OVERLAP_LINES) {
      const end = Math.min(lines.length, start + MAX_CHUNK_LINES);
      const body = lines.slice(start, end).join('\n');
      const fullText = `${file.path}\n${body}`;
      chunks.push({
        id: `${file.path}:${start + 1}-${end}`,
        file: file.path,
        startLine: start + 1,
        endLine: end,
        content: body,
        embedding: computeLocalEmbedding(fullText),
      });
      if (end >= lines.length) break;
    }
    return chunks;
  }

  for (const sym of sortedSymbols) {
    const startIdx = Math.max(0, sym.startLine - 1);
    const endIdx = Math.min(lines.length, sym.endLine);
    const span = endIdx - startIdx;

    if (span <= MAX_CHUNK_LINES) {
      const body = lines.slice(startIdx, endIdx).join('\n');
      const enriched = importHeader && startIdx > 5 ? `${importHeader}\n// ...\n${body}` : body;
      chunks.push({
        id: `${file.path}:${sym.name}:${sym.startLine}-${sym.endLine}`,
        file: file.path,
        symbolName: sym.name,
        startLine: sym.startLine,
        endLine: sym.endLine,
        content: enriched,
        embedding: computeLocalEmbedding(`${file.path} ${sym.name} ${sym.kind}\n${body}`),
      });
    } else {
      for (let s = startIdx; s < endIdx; s += MAX_CHUNK_LINES - CHUNK_OVERLAP_LINES) {
        const e = Math.min(endIdx, s + MAX_CHUNK_LINES);
        const body = lines.slice(s, e).join('\n');
        chunks.push({
          id: `${file.path}:${sym.name}:${s + 1}-${e}`,
          file: file.path,
          symbolName: sym.name,
          startLine: s + 1,
          endLine: e,
          content: body,
          embedding: computeLocalEmbedding(`${file.path} ${sym.name} ${sym.kind}\n${body}`),
        });
        if (e >= endIdx) break;
      }
    }
  }

  // Cap per-file chunks to prevent pathological giant files from exploding index size
  return chunks.slice(0, 40);
}
