import crypto from 'node:crypto';
import type { NormalizedFinding, VerificationSummary } from '../types.ts';

export function normalizeSnippetForHash(snippet: string): string {
  return snippet.trim().replace(/\s+/g, ' ').slice(0, 120);
}

export function computeFindingFingerprint(params: {
  ruleId: string;
  file: string;
  symbol?: string;
  snippet: string;
}): string {
  const normFile = params.file.replace(/\\/g, '/').toLowerCase();
  const anchor = params.symbol?.trim() || normalizeSnippetForHash(params.snippet);
  const raw = `${params.ruleId}:${normFile}:${anchor}`;
  return crypto.createHash('sha256').update(raw).digest('hex').slice(0, 24);
}

export function computeVerificationDiff(params: {
  previousAuditId: string;
  currentFindings: NormalizedFinding[];
  previousFindings: Array<{ fingerprint: string; ruleId: string; file: string; title: string }>;
  ancestorFixedFingerprints: Set<string>;
}): { findings: NormalizedFinding[]; summary: VerificationSummary } {
  const prevByFp = new Map(params.previousFindings.map((f) => [f.fingerprint, f]));
  const currentFps = new Set(params.currentFindings.map((f) => f.fingerprint));

  let newCount = 0;
  let persistentCount = 0;
  let regressionCount = 0;

  const updated = params.currentFindings.map((f) => {
    if (prevByFp.has(f.fingerprint)) {
      persistentCount++;
      return { ...f, verificationStatus: 'PERSISTENT' as const };
    }
    if (params.ancestorFixedFingerprints.has(f.fingerprint)) {
      regressionCount++;
      return { ...f, verificationStatus: 'REGRESSION' as const };
    }
    newCount++;
    return { ...f, verificationStatus: 'NEW' as const };
  });

  const verifiedFixedTitles: VerificationSummary['verifiedFixedTitles'] = [];
  for (const prev of params.previousFindings) {
    if (!currentFps.has(prev.fingerprint)) {
      verifiedFixedTitles.push({
        ruleId: prev.ruleId,
        file: prev.file,
        title: prev.title,
        fingerprint: prev.fingerprint,
      });
    }
  }

  return {
    findings: updated,
    summary: {
      previousAuditId: params.previousAuditId,
      newCount,
      persistentCount,
      verifiedFixedCount: verifiedFixedTitles.length,
      regressionCount,
      verifiedFixedFingerprints: verifiedFixedTitles.map((v) => v.fingerprint),
      verifiedFixedTitles,
    },
  };
}
