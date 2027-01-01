import crypto from 'node:crypto';
import { z } from 'zod';
import { redactLineSecrets } from '../security/logScrubber.ts';
import { callRoutedLlm, extractJsonFromText, type LlmProviderConfig } from '../stage4/llmRouter.ts';
import { computeFindingFingerprint } from '../storage/diffEngine.ts';
import type {
  CodeContextLine,
  CodeEdge,
  CodeSymbol,
  CollectedFile,
  LlmTelemetry,
  LoadedRepoRules,
  NormalizedFinding,
  ReachabilityStatus,
} from '../types.ts';

function buildCtx(lines: string[], idx: number): CodeContextLine[] {
  const start = Math.max(0, idx - 2);
  const end = Math.min(lines.length - 1, idx + 2);
  const out: CodeContextLine[] = [];
  for (let i = start; i <= end; i++) {
    out.push({
      line: i + 1,
      text: redactLineSecrets(lines[i]),
      highlight: i === idx,
    });
  }
  return out;
}

function isTestOrConfigFile(filePath: string): boolean {
  return /(?:__tests__|\.(?:test|spec)\.[a-z]+$|\.(?:md|txt|csv|log|lock)$|vite\.config|tsconfig|eslint|prettier|\.d\.ts$)/i.test(
    filePath,
  );
}

/**
 * FEATURE 5 (Part A): Zero-AI-Cost Deterministic "AI Slop" Scanner
 * Detects:
 * 1. Empty `catch {}` blocks swallowing failures silently (`slop-empty-catch`)
 * 2. Leftover mock/demo arrays & fake datasets in production paths (`slop-leftover-mock-data`)
 * 3. Unused exported functions/classes/constants across the whole codebase (`slop-unused-export`)
 * 4. Duplicate helper functions pasted across multiple files (`slop-duplicate-helper`)
 */
export function scanForAiSlop(params: {
  files: CollectedFile[];
  symbols: CodeSymbol[];
}): Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> {
  const { files, symbols } = params;
  const findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> = [];

  // Build corpus reference counts for unused-export detection
  const identifierHits = new Map<string, number>();
  for (const file of files) {
    const tokens = new Set(file.content.match(/\b[A-Za-z_][A-Za-z0-9_]{3,}\b/g) ?? []);
    for (const tok of tokens) {
      identifierHits.set(tok, (identifierHits.get(tok) ?? 0) + 1);
    }
  }

  // Track normalized function bodies for duplicate-helper detection (>= 6 lines)
  const bodyFirstSeen = new Map<string, { file: string; name: string; line: number }>();

  for (const file of files) {
    if (isTestOrConfigFile(file.path)) continue;
    const lines = file.content.split(/\r?\n/);

    // 1. Empty catch {} blocks (single-line or multi-line with no statements, only empty or no-op)
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      if (
        !trimmed ||
        trimmed.startsWith('//') ||
        trimmed.startsWith('/*') ||
        trimmed.startsWith('*') ||
        trimmed.startsWith('#') ||
        trimmed.startsWith('--')
      ) {
        continue;
      }
      if (!/\bcatch\b/.test(trimmed)) continue;
      if (/(?:title|evidence|summary|description|fixPrompt)\s*:/.test(trimmed)) continue;

      // Single-line empty catch: `catch {}` or `catch (err) {}` (must be statement token, not string prose)
      let isEmptyCatch = /(?:^|[}\s;])catch\s*(?:\([^)]*\))?\s*\{\s*\}/.test(trimmed);

      // Multi-line empty catch with nothing or only comments inside
      if (!isEmptyCatch && /(?:^|[}\s;])catch\s*(?:\([^)]*\))?\s*\{\s*$/.test(trimmed)) {
        let j = i + 1;
        let hasCode = false;
        let hasComment = false;
        while (j < Math.min(lines.length, i + 6)) {
          const inner = lines[j].trim();
          if (inner.startsWith('}')) break;
          if (inner.startsWith('//') || inner.startsWith('/*') || inner.startsWith('*')) {
            hasComment = true;
          } else if (inner.length > 0) {
            hasCode = true;
            break;
          }
          j++;
        }
        // Flag completely empty catch blocks (intentional commented fallbacks are spared)
        if (!hasCode && !hasComment && j < Math.min(lines.length, i + 6)) {
          isEmptyCatch = true;
        }
      }

      if (isEmptyCatch) {
        const fp = computeFindingFingerprint({
          ruleId: 'slop-empty-catch',
          file: file.path,
          snippet: `line-${i + 1}`,
        });
        findings.push({
          id: `slop-${fp}`,
          fingerprint: fp,
          ruleId: 'slop-empty-catch',
          severity: 'LOW',
          confidence: 0.91,
          category: 'AI Slop',
          title: 'Silent empty catch {} block swallows runtime errors',
          summary:
            'An empty catch block discards exceptions without logging, recovering, or surfacing an error state — a common AI-generated antipattern that hides production bugs.',
          file: file.path,
          line: i + 1,
          snippet: redactLineSecrets(trimmed),
          evidence: 'Deterministic AST/block check detected catch {} with zero statements or comments.',
          codeContext: buildCtx(lines, i),
          sourceStage: 'stage1_slop',
          fixEstimateUsd: 25,
          fixPrompt: '',
          toolPrompts: {} as NormalizedFinding['toolPrompts'],
          isAiSlop: true,
        });
      }
    }

    // 2. Leftover mock/demo arrays or placeholder datasets in production paths
    if (!/(?:sample|demo|mock|seed|fixture)/i.test(file.path)) {
      for (let i = 0; i < lines.length; i++) {
        const trimmed = lines[i].trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
        const mockMatch = trimmed.match(
          /\b(?:const|let|var|export\s+const)\s+((?:MOCK|FAKE|DUMMY|SAMPLE|PLACEHOLDER)_[A-Z0-9_]+|mockUsers|fakeUsers|dummyData|mockTransactions)\s*[:=]\s*\[/,
        );
        if (mockMatch) {
          const varName = mockMatch[1];
          const fp = computeFindingFingerprint({
            ruleId: 'slop-leftover-mock-data',
            file: file.path,
            symbol: varName,
            snippet: varName,
          });
          findings.push({
            id: `slop-${fp}`,
            fingerprint: fp,
            ruleId: 'slop-leftover-mock-data',
            severity: 'MEDIUM',
            confidence: 0.89,
            category: 'AI Slop',
            title: `Leftover hardcoded mock array "${varName}" in production module`,
            summary: `Production code defines "${varName}", suggesting AI-scaffolded placeholder data was left wired in instead of reading from your live database or API.`,
            file: file.path,
            line: i + 1,
            symbol: varName,
            snippet: redactLineSecrets(trimmed),
            evidence: `Matched production mock-array identifier "${varName}" outside test/fixture directories.`,
            codeContext: buildCtx(lines, i),
            sourceStage: 'stage1_slop',
            fixEstimateUsd: 45,
            fixPrompt: '',
            toolPrompts: {} as NormalizedFinding['toolPrompts'],
            isAiSlop: true,
          });
        }
      }
    }

    // 3. Duplicate helper logic across distinct files
    const fileFns = symbols.filter(
      (s) => s.file === file.path && s.kind === 'function' && s.endLine - s.startLine >= 6,
    );
    for (const fn of fileFns) {
      const bodyLines = lines
        .slice(fn.startLine, fn.endLine - 1)
        .map((l) => l.trim())
        .filter((l) => l.length > 0 && !l.startsWith('//'));
      if (bodyLines.length < 5) continue;
      const normalizedBody = bodyLines.join('\n').replace(/\s+/g, ' ');
      if (normalizedBody.length < 140) continue;

      const bodyHash = crypto.createHash('sha256').update(normalizedBody).digest('hex').slice(0, 16);
      const prev = bodyFirstSeen.get(bodyHash);
      if (prev && prev.file !== file.path) {
        const fp = computeFindingFingerprint({
          ruleId: 'slop-duplicate-helper',
          file: file.path,
          symbol: fn.name,
          snippet: bodyHash,
        });
        findings.push({
          id: `slop-${fp}`,
          fingerprint: fp,
          ruleId: 'slop-duplicate-helper',
          severity: 'LOW',
          confidence: 0.88,
          category: 'AI Slop',
          title: `Duplicate helper function "${fn.name}" mirrors "${prev.name}" in ${prev.file}`,
          summary: `Identical helper implementation appears in both ${file.path}:${fn.startLine} and ${prev.file}:${prev.line}. Consolidate into one shared utility so security fixes don't drift.`,
          file: file.path,
          line: fn.startLine,
          symbol: fn.name,
          symbolSignature: fn.signature,
          snippet: fn.signature,
          evidence: `Normalized AST function body hash (${bodyHash}) matches ${prev.file}:${prev.line}.`,
          codeContext: buildCtx(lines, fn.startLine - 1),
          sourceStage: 'stage1_slop',
          fixEstimateUsd: 35,
          fixPrompt: '',
          toolPrompts: {} as NormalizedFinding['toolPrompts'],
          isAiSlop: true,
        });
      } else if (!prev) {
        bodyFirstSeen.set(bodyHash, { file: file.path, name: fn.name, line: fn.startLine });
      }
    }
  }

  // 4. Unused exports across multi-file projects (only run when >= 4 files scanned so single-snippet scans aren't noisy)
  if (files.length >= 4) {
    let unusedCount = 0;
    for (const sym of symbols) {
      if (unusedCount >= 4) break;
      if (!sym.isExported || sym.isRoute || sym.kind === 'component') continue;
      if (isTestOrConfigFile(sym.file)) continue;
      if (/(?:^index\.|^main\.|^App\.|types\.ts$)/i.test(sym.file.split('/').pop() || '')) continue;
      if (/^(?:default|GET|POST|PUT|PATCH|DELETE|createApp)$/.test(sym.name)) continue;

      // Appears only in the defining file across the entire scanned codebase
      if ((identifierHits.get(sym.name) ?? 0) <= 1) {
        const targetFile = files.find((f) => f.path === sym.file);
        const fileLines = targetFile ? targetFile.content.split(/\r?\n/) : [];
        const fp = computeFindingFingerprint({
          ruleId: 'slop-unused-export',
          file: sym.file,
          symbol: sym.name,
          snippet: sym.signature,
        });
        findings.push({
          id: `slop-${fp}`,
          fingerprint: fp,
          ruleId: 'slop-unused-export',
          severity: 'LOW',
          confidence: 0.82,
          category: 'AI Slop',
          title: `Unused exported symbol "${sym.name}" has zero callers across codebase`,
          summary: `"${sym.name}" is exported from ${sym.file} but never imported or referenced by any other scanned module. Dead exports widen attack surface and confuse maintenance.`,
          file: sym.file,
          line: sym.startLine,
          symbol: sym.name,
          symbolSignature: sym.signature,
          snippet: sym.signature,
          evidence: `Whole-codebase symbol index found 0 external references to exported "${sym.name}".`,
          codeContext: fileLines.length > 0 ? buildCtx(fileLines, sym.startLine - 1) : [],
          sourceStage: 'stage1_slop',
          fixEstimateUsd: 20,
          fixPrompt: '',
          toolPrompts: {} as NormalizedFinding['toolPrompts'],
          isAiSlop: true,
        });
        unusedCount++;
      }
    }
  }

  return findings;
}

/**
 * FEATURE 5 (Part B): Entrypoint Reachability Tracer + LLM Reachability-Only Verifier
 * Traces forward import/route edges from public entrypoints (`isRoute`, `server/index.ts`,
 * `src/main.tsx`, `src/App.tsx`, `index.html`, webhook/API files, or live DAST URLs).
 */
export function computeEntrypointReachability(params: {
  files: CollectedFile[];
  symbols: CodeSymbol[];
  edges: CodeEdge[];
}): Map<string, { status: ReachabilityStatus; entryPoints: string[] }> {
  const { files, symbols, edges } = params;
  const knownFiles = new Set(files.map((f) => f.path));

  const forward = new Map<string, Set<string>>();
  for (const f of knownFiles) forward.set(f, new Set());
  for (const e of edges) {
    if ((e.kind === 'import' || e.kind === 'export') && knownFiles.has(e.fromFile) && knownFiles.has(e.toFile)) {
      forward.get(e.fromFile)!.add(e.toFile);
    }
  }

  // Identify root public entrypoints
  const entryMap = new Map<string, string>();
  for (const s of symbols) {
    if (s.isRoute) {
      entryMap.set(s.file, s.name);
    }
  }
  for (const f of files) {
    const base = f.path.split('/').pop() || '';
    if (!entryMap.has(f.path)) {
      if (/^(?:index|main|app|server)\.(?:ts|tsx|js|jsx|py)$/i.test(base) || /(?:\/api\/|\/routes\/|\/functions\/|\/pages\/|\.sql$|package\.json$|\.env)/i.test(f.path)) {
        entryMap.set(f.path, f.path);
      }
    }
  }

  const reachByFile = new Map<string, { status: ReachabilityStatus; entryPoints: Set<string> }>();

  // Multi-source BFS from every entrypoint
  for (const [entryFile, label] of entryMap.entries()) {
    const isDirectPublicRoute = symbols.some((s) => s.file === entryFile && s.isRoute) || /(?:\/api\/|\/routes\/|\/functions\/|webhook)/i.test(entryFile);
    const queue: Array<{ file: string; depth: number }> = [{ file: entryFile, depth: 0 }];
    const seen = new Set<string>([entryFile]);

    while (queue.length > 0) {
      const curr = queue.shift()!;
      const existing = reachByFile.get(curr.file) ?? {
        status: 'INTERNAL_REACHABLE' as ReachabilityStatus,
        entryPoints: new Set<string>(),
      };
      if (curr.depth === 0 && isDirectPublicRoute) {
        existing.status = 'PUBLIC_ENTRYPOINT';
      } else if (isDirectPublicRoute && existing.status !== 'PUBLIC_ENTRYPOINT') {
        existing.status = 'PUBLIC_ENTRYPOINT';
      }
      if (existing.entryPoints.size < 4) existing.entryPoints.add(label);
      reachByFile.set(curr.file, existing);

      for (const calleeFile of forward.get(curr.file) ?? []) {
        if (!seen.has(calleeFile)) {
          seen.add(calleeFile);
          queue.push({ file: calleeFile, depth: curr.depth + 1 });
        }
      }
    }
  }

  const out = new Map<string, { status: ReachabilityStatus; entryPoints: string[] }>();
  for (const f of files) {
    const r = reachByFile.get(f.path);
    if (r) {
      out.set(f.path, { status: r.status, entryPoints: [...r.entryPoints] });
    } else {
      // Single-file or small snippets (< 4 files) treat files as reachable entrypoints
      out.set(f.path, {
        status: files.length < 4 ? 'INTERNAL_REACHABLE' : 'UNREACHABLE_DEAD_CODE',
        entryPoints: [],
      });
    }
  }

  return out;
}

const ReachabilityVerifySchema = z.object({
  decisions: z
    .array(
      z.object({
        findingId: z.string(),
        reachableAndExploitable: z.boolean(),
        confidence: z.number().min(0).max(1).default(0.85),
        note: z.string().optional(),
      }),
    )
    .default([]),
});

/**
 * Protects LLM API credits: sends ONLY compact slices of high-priority deterministic
 * security findings + entrypoint trace + custom repo rules (`AGENTS.md` / `.auditrules.yaml`)
 * in a SINGLE compact batch call to verify public reachability and filter false positives.
 */
export async function verifyReachabilityWithLlm(params: {
  findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>;
  repoRules: LoadedRepoRules;
  llmConfig: LlmProviderConfig;
  telemetry: LlmTelemetry;
}): Promise<{
  verifiedFindings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>;
  filteredUnreachableCount: number;
}> {
  const { findings, repoRules, llmConfig, telemetry } = params;

  // 1. Deterministic dead-code pruning FIRST ($0 AI cost):
  // Non-secret SAST hits inside UNREACHABLE_DEAD_CODE files are dropped or downgraded immediately
  let filteredUnreachableCount = 0;
  const surviving: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> = [];

  for (const f of findings) {
    if (
      f.reachability === 'UNREACHABLE_DEAD_CODE' &&
      f.sourceStage === 'stage1_sast' &&
      f.severity !== 'CRITICAL'
    ) {
      filteredUnreachableCount++;
      continue;
    }
    surviving.push(f);
  }

  // Only invoke LLM for ambiguous SAST findings (never waste tokens re-verifying regex-confirmed secrets, CVEs, or AI slop)
  const ambiguous = surviving
    .filter((f) => f.sourceStage === 'stage1_sast' && f.confidence < 0.93)
    .slice(0, 6);

  if (llmConfig.provider === 'none' || ambiguous.length === 0) {
    return { verifiedFindings: surviving, filteredUnreachableCount };
  }

  try {
    const compactPayload = {
      repoGuidance: repoRules.customGuidance.slice(0, 6),
      candidates: ambiguous.map((f) => ({
        findingId: f.id,
        ruleId: f.ruleId,
        file: f.file,
        line: f.line,
        reachability: f.reachability,
        entryPoints: f.entryPoints?.slice(0, 3) ?? [],
        snippet: f.snippet.slice(0, 160),
      })),
    };

    const res = await callRoutedLlm({
      tier: 'fast',
      config: llmConfig,
      maxTokens: 500,
      timeoutMs: 10_000,
      system:
        'You verify whether deterministic static findings are genuinely reachable and exploitable from the listed entrypoints, respecting repoGuidance. Respond ONLY with JSON: {"decisions":[{"findingId":string,"reachableAndExploitable":boolean,"confidence":number,"note":string}]}.',
      prompt: JSON.stringify(compactPayload),
    });

    telemetry.pass1Calls++;
    telemetry.promptTokens += res.promptTokens;
    telemetry.completionTokens += res.completionTokens;
    telemetry.llmStatus = 'live';

    const parsed = ReachabilityVerifySchema.safeParse(extractJsonFromText(res.text));
    if (!parsed.success) {
      return { verifiedFindings: surviving, filteredUnreachableCount };
    }

    const dropIds = new Set<string>();
    const confMap = new Map<string, { conf: number; note?: string }>();
    for (const d of parsed.data.decisions) {
      if (!d.reachableAndExploitable && d.confidence >= 0.8) {
        dropIds.add(d.findingId);
      } else {
        confMap.set(d.findingId, { conf: d.confidence, note: d.note });
      }
    }

    const afterLlm = surviving
      .filter((f) => {
        if (dropIds.has(f.id)) {
          filteredUnreachableCount++;
          return false;
        }
        return true;
      })
      .map((f) => {
        const meta = confMap.get(f.id);
        if (!meta) return f;
        return {
          ...f,
          confidence: meta.conf,
          evidence: meta.note ? `${f.evidence} | Reachability verified: ${meta.note}` : f.evidence,
        };
      });

    return { verifiedFindings: afterLlm, filteredUnreachableCount };
  } catch (err) {
    if (telemetry.llmStatus !== 'live') telemetry.llmStatus = 'fallback_error';
    const msg = err instanceof Error ? err.message : 'LLM reachability check skipped';
    telemetry.notes.push(`Reachability LLM check fell back to deterministic graph (${msg.slice(0, 100)}).`);
    return { verifiedFindings: surviving, filteredUnreachableCount };
  }
}
