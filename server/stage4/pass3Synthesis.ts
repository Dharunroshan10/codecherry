import type {
  FixPromptPayload,
  NormalizedFinding,
  SeverityLevel,
  ToolTarget,
} from '../types.ts';

const SEVERITY_ORDER: Record<SeverityLevel, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

const TOOL_LABELS: Record<ToolTarget, string> = {
  antigravity: 'Antigravity',
  cursor: 'Cursor',
  'claude-code': 'Claude Code',
  lovable: 'Lovable',
  bolt: 'Bolt',
  replit: 'Replit',
  codex: 'Codex',
};

function buildInvariantsForFinding(
  f: Omit<NormalizedFinding, 'rank' | 'verificationStatus'>,
  repoGuidance: string[] = [],
): string[] {
  const base = [
    'Apply a minimal, surgical fix — do NOT refactor unrelated code or rename public exports.',
    'Keep existing API response shapes and happy-path user flows intact.',
    'Never commit secrets or hardcode fallback credentials.',
  ];
  if (f.category === 'Database') {
    base.unshift(
      'Authenticated owners must still read/write their own rows after tightening RLS; anonymous/cross-tenant queries must return 0 rows or 403.',
    );
  } else if (f.category === 'Payments') {
    base.unshift(
      'Valid signed provider webhooks must continue processing with HTTP 200 and idempotent event.id handling.',
    );
  } else if (f.category === 'Auth' || f.category === 'CORS') {
    base.unshift(
      'Legitimate logged-in sessions from allowed origins must continue working; unauthenticated requests must return 401/403.',
    );
  }
  for (const rule of repoGuidance.slice(0, 2)) {
    base.push(`Repo rule: ${rule}`);
  }
  return base;
}

function buildVerificationCommand(f: Omit<NormalizedFinding, 'rank' | 'verificationStatus'>): string {
  const fileRef = f.file;
  if (f.ruleId === 'permissive-rls') {
    return `psql "$DATABASE_URL" -c "SELECT policyname, qual, with_check FROM pg_policies;" && re-run CodeCherry rescan`;
  }
  if (f.ruleId.startsWith('secret-')) {
    return `git grep -n "${f.symbol ?? 'SECRET'}" "${fileRef}" || echo "Clean" && rotate exposed key in provider dashboard`;
  }
  if (f.ruleId === 'dep-known-cve' || f.ruleId === 'dep-possible-typosquat' || f.ruleId === 'dep-unpinned-package') {
    return fileRef.endsWith('requirements.txt')
      ? 'pip-audit -r requirements.txt'
      : 'npm audit --omit=dev && npx tsc --noEmit';
  }
  if (f.sourceStage === 'stage3_dast') {
    return `curl -sI "${f.file}" | grep -iE "strict-transport|content-security|x-frame|x-content-type|access-control"`;
  }
  return `npx tsc --noEmit && npm test (verify ${fileRef}:${f.line} and downstream callers pass)`;
}

/**
 * FEATURE 2: 1-Click "Prompt for AI Agents" Generator
 * Produces a self-contained, copy-pasteable prompt tailored for Antigravity, Cursor,
 * Claude Code, Lovable, Bolt, Replit, and Codex containing:
 * - Exact file path, line numbers, and function/symbol name
 * - Root cause + downstream Blast Radius files to verify
 * - Minimal surgical fix instruction (do not refactor unrelated code)
 * - Concrete verification command or test step to prove the fix works.
 */
export function buildToolPromptsForFinding(
  f: Omit<NormalizedFinding, 'rank' | 'verificationStatus'>,
  repoGuidance: string[] = [],
): Record<ToolTarget, FixPromptPayload> {
  const invariants = buildInvariantsForFinding(f, repoGuidance);
  const verificationCommand = buildVerificationCommand(f);
  const symText = f.symbol ? ` · Symbol: \`${f.symbol}\`` : '';
  const blastFiles = f.blastRadiusFiles ?? [];
  const blastSection =
    blastFiles.length > 0
      ? `Downstream Blast Radius (${blastFiles.length} dependent file${blastFiles.length === 1 ? '' : 's'} to verify after patching): ${blastFiles.slice(0, 6).map((bf) => `\`${bf}\``).join(', ')}${blastFiles.length > 6 ? ` (+${blastFiles.length - 6} more)` : ''}`
      : 'Downstream Blast Radius: 0 dependent files (isolated leaf module).';
  const reachText = f.reachability
    ? `Entrypoint Reachability: ${f.reachability}${f.entryPoints && f.entryPoints.length > 0 ? ` via ${f.entryPoints.slice(0, 2).join(', ')}` : ''}`
    : '';

  const coreFix = [
    `Target: \`${f.file}\` (line ${f.line}${symText})`,
    `Finding [${f.severity}${typeof f.findingRiskScore === 'number' ? ` · Risk ${f.findingRiskScore}/100` : ''}]: ${f.title}`,
    `Root Cause: ${f.summary}`,
    `Evidence: ${f.evidence}`,
    reachText,
    blastSection,
    `Flagged Code: \`${f.snippet.slice(0, 160)}\``,
    '',
    'Surgical Fix Instructions (DO NOT refactor unrelated code):',
    ...invariants.map((inv, idx) => `${idx + 1}. ${inv}`),
    '',
    `Verification Command: \`${verificationCommand}\``,
  ]
    .filter((line) => line !== '')
    .join('\n');

  const tools: ToolTarget[] = [
    'antigravity',
    'cursor',
    'claude-code',
    'lovable',
    'bolt',
    'replit',
    'codex',
  ];
  const result = {} as Record<ToolTarget, FixPromptPayload>;

  for (const tool of tools) {
    let prefix = '';
    switch (tool) {
      case 'antigravity':
        prefix = `Read \`${f.file}\` around line ${f.line}, apply a minimal surgical fix for the issue below without touching unrelated modules, check any listed Blast Radius callers, and run the verification command to confirm.\n\n`;
        break;
      case 'cursor':
        prefix = `@${f.file} — Apply a minimal, surgical security patch at line ${f.line} (do not refactor unrelated code) and verify downstream callers.\n\n`;
        break;
      case 'claude-code':
        prefix = `Inspect \`${f.file}:${f.line}\`, patch the root cause with a minimal diff, verify the listed Blast Radius files still typecheck, and run the verification command.\n\n`;
        break;
      case 'lovable':
        prefix = `Update \`${f.file}\` safely with a surgical fix — keep all UI and unrelated logic untouched:\n\n`;
        break;
      case 'bolt':
        prefix = `Patch \`${f.file}\` at line ${f.line} only without altering project structure:\n\n`;
        break;
      case 'replit':
        prefix = `Move any secrets to Replit Secrets and apply this surgical patch to \`${f.file}:${f.line}\`:\n\n`;
        break;
      case 'codex':
        prefix = `Minimal-diff task on \`${f.file}:${f.line}\`: fix root cause, preserve invariants & Blast Radius callers, and run verification.\n\n`;
        break;
    }

    result[tool] = {
      tool,
      label: TOOL_LABELS[tool],
      prompt: `${prefix}${coreFix}`,
      invariants,
      verificationCommand,
    };
  }

  return result;
}

export function runPass3Synthesis(params: {
  candidates: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>;
  falsePositiveKeys: Set<string>;
  confidenceOverrides: Map<string, number>;
  repoGuidance?: string[];
}): {
  findings: NormalizedFinding[];
  score: number;
  verdict: string;
  totalFixUsd: number;
  counts: Record<SeverityLevel, number>;
} {
  const byDedup = new Map<string, Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>();

  for (const cand of params.candidates) {
    const key = `${cand.ruleId}:${cand.file}`;
    if (params.falsePositiveKeys.has(key) && cand.sourceStage === 'stage1_sast') {
      continue;
    }

    const overrideConf = params.confidenceOverrides.get(key);
    const enriched = overrideConf !== undefined ? { ...cand, confidence: overrideConf } : cand;

    const dedupKey = `${cand.ruleId}:${cand.file.toLowerCase()}:${cand.line}`;
    const existing = byDedup.get(dedupKey);
    if (!existing) {
      byDedup.set(dedupKey, enriched);
    } else if (enriched.confidence > existing.confidence) {
      byDedup.set(dedupKey, {
        ...enriched,
        evidence: `${existing.evidence} | ${enriched.evidence}`,
      });
    }
  }

  const sorted = [...byDedup.values()].sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    const riskDiff = (b.findingRiskScore ?? 0) - (a.findingRiskScore ?? 0);
    if (riskDiff !== 0) return riskDiff;
    if (b.confidence !== a.confidence) return b.confidence - a.confidence;
    return b.fixEstimateUsd - a.fixEstimateUsd;
  });

  const seenIds = new Set<string>();
  const findings: NormalizedFinding[] = sorted.map((item, idx) => {
    const toolPrompts = buildToolPromptsForFinding(item, params.repoGuidance);
    let uniqueId = item.id;
    if (seenIds.has(uniqueId)) {
      uniqueId = `${item.id}-${idx + 1}`;
    }
    seenIds.add(uniqueId);
    return {
      ...item,
      id: uniqueId,
      rank: idx + 1,
      verificationStatus: 'NEW',
      toolPrompts,
      fixPrompt: toolPrompts.antigravity.prompt,
    };
  });

  const counts: Record<SeverityLevel, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
  let penalty = 0;
  let totalFixUsd = 0;

  for (const f of findings) {
    counts[f.severity]++;
    totalFixUsd += f.fixEstimateUsd;
    if (f.severity === 'CRITICAL') penalty += 22;
    else if (f.severity === 'HIGH') penalty += 11;
    else if (f.severity === 'MEDIUM') penalty += 5;
    else penalty += 2;
  }

  const score = Math.max(8, Math.min(100, 100 - penalty));
  const verdict =
    counts.CRITICAL > 0
      ? `Exposed. ${counts.CRITICAL} critical issue${counts.CRITICAL === 1 ? '' : 's'} need fixing before you grow.`
      : counts.HIGH > 0
        ? `Working, with risk. ${counts.HIGH} high-priority issue${counts.HIGH === 1 ? '' : 's'} should be patched next.`
        : counts.MEDIUM > 0
          ? 'Mostly solid — a few hardening items worth cleaning up.'
          : 'Looking clean. No critical or high-severity exposures detected.';

  return { findings, score, verdict, totalFixUsd, counts };
}
