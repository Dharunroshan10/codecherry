import type { AuditDatabase } from '../storage/database.ts';
import type { CollectedFile, ManifestFile, NormalizedFinding, ScanDepth } from '../types.ts';
import { scanDependencies } from './dependencyScanner.ts';
import { scanFileForSast } from './sastScanner.ts';
import { scanFileForSecrets } from './secretScanner.ts';

export interface Stage1Result {
  findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>;
  cacheHits: number;
  cacheMisses: number;
  notes: string[];
}

export async function runStage1Deterministic(params: {
  files: CollectedFile[];
  manifests: ManifestFile[];
  db: AuditDatabase;
  depth: ScanDepth;
  onProgress?: (processed: number, total: number, currentFile: string, cacheHitRatio: number) => void;
}): Promise<Stage1Result> {
  const { files, manifests, db, depth, onProgress } = params;
  const allFindings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> = [];
  let cacheHits = 0;
  let cacheMisses = 0;
  const shardSize = 16;

  // Bounded parallel shard execution with SHA-256 cache reuse
  for (let i = 0; i < files.length; i += shardSize) {
    const shard = files.slice(i, i + shardSize);
    for (const file of shard) {
      const cached = db.getFileCache(file.sha256);
      if (cached && depth === 'deep') {
        cacheHits++;
        for (const f of cached.findings) {
          allFindings.push({ ...f, file: file.path });
        }
        continue;
      }

      // Check cache for any depth by filtering after reuse
      if (cached) {
        cacheHits++;
        for (const f of cached.findings) {
          if (depth === 'fast' && f.severity !== 'CRITICAL' && f.severity !== 'HIGH') continue;
          if (depth === 'quick' && f.severity === 'LOW') continue;
          allFindings.push({ ...f, file: file.path });
        }
        continue;
      }

      cacheMisses++;
      const secretHits = scanFileForSecrets(file.path, file.content);
      const sastHits = scanFileForSast(file.path, file.content, depth);
      const combined = [...secretHits, ...sastHits];
      allFindings.push(...combined);
    }

    const processed = Math.min(files.length, i + shard.length);
    const ratio = processed > 0 ? cacheHits / processed : 0;
    onProgress?.(processed, files.length, shard[shard.length - 1]?.path ?? '', ratio);
    await new Promise((r) => setImmediate(r));
  }

  // Dependency supply-chain scan
  const depResult = await scanDependencies(manifests, db);
  allFindings.push(...depResult.findings);

  return {
    findings: allFindings,
    cacheHits,
    cacheMisses,
    notes: depResult.notes,
  };
}
