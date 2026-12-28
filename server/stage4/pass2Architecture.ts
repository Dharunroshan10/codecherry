import { z } from 'zod';
import { computeFindingFingerprint } from '../storage/diffEngine.ts';
import type {
  CodeSymbol,
  CollectedFile,
  LlmTelemetry,
  NormalizedFinding,
} from '../types.ts';
import { callRoutedLlm, extractJsonFromText, type LlmProviderConfig } from './llmRouter.ts';

const CrossFileSchema = z.object({
  systemicIssues: z
    .array(
      z.object({
        title: z.string().min(5),
        severity: z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']),
        category: z.string().default('Architecture'),
        file: z.string(),
        line: z.number().default(1),
        summary: z.string().min(10),
        evidence: z.string().min(5),
        confidence: z.number().min(0).max(1).default(0.8),
      }),
    )
    .default([]),
});

export interface DomainClusterSummary {
  domain: 'auth' | 'payments' | 'database' | 'api' | 'frontend' | 'config';
  fileCount: number;
  routesCount: number;
  authProtectedRoutes: number;
  unprotectedRoutes: number;
  keySymbols: string[];
  deterministicSummary: string[];
}

function buildClusterSummaries(
  files: CollectedFile[],
  symbols: CodeSymbol[],
  findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>,
): DomainClusterSummary[] {
  const classify = (p: string): DomainClusterSummary['domain'] => {
    if (/(stripe|billing|payment|checkout|webhook|subscription)/i.test(p)) return 'payments';
    if (/(\.sql$|supabase|prisma|migration|schema|model|db)/i.test(p)) return 'database';
    if (/(auth|login|signin|signup|session|jwt|middleware)/i.test(p)) return 'auth';
    if (/(api|route|server|controller|handler|functions?)/i.test(p)) return 'api';
    if (/(config|env|dockerfile|package\.json|vite\.config|next\.config)/i.test(p)) return 'config';
    return 'frontend';
  };

  const domains: DomainClusterSummary['domain'][] = ['auth', 'payments', 'database', 'api', 'config', 'frontend'];
  return domains
    .map((domain) => {
      const domFiles = files.filter((f) => classify(f.path) === domain);
      const domSyms = symbols.filter((s) => classify(s.file) === domain);
      const domRoutes = domSyms.filter((s) => s.isRoute);
      const protectedCount = domRoutes.filter((r) => r.isAuthMiddleware).length;
      const domFindings = findings.filter((f) => classify(f.file) === domain);
      return {
        domain,
        fileCount: domFiles.length,
        routesCount: domRoutes.length,
        authProtectedRoutes: protectedCount,
        unprotectedRoutes: Math.max(0, domRoutes.length - protectedCount),
        keySymbols: domSyms.slice(0, 8).map((s) => `${s.file}:${s.name}`),
        deterministicSummary: domFindings.slice(0, 6).map((f) => `[${f.severity}] ${f.ruleId} at ${f.file}:${f.line}`),
      };
    })
    .filter((c) => c.fileCount > 0 || c.deterministicSummary.length > 0);
}

function runDeterministicCrossFileChecks(
  files: CollectedFile[],
  symbols: CodeSymbol[],
  existingFindings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>,
): Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> {
  const crossFindings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> = [];

  // 1. Conflicting / inconsistent auth middleware across sibling routes
  const mutatingRoutes = symbols.filter(
    (s) => s.isRoute && /^(POST|PUT|PATCH|DELETE)\s+/i.test(s.name) && !/(login|signup|signin|register|webhook|health|public|auth|reset)/i.test(s.name),
  );
  const protectedMut = mutatingRoutes.filter((r) => r.isAuthMiddleware);
  const unprotectedMut = mutatingRoutes.filter((r) => !r.isAuthMiddleware);
  if (protectedMut.length > 0 && unprotectedMut.length > 0) {
    const sample = unprotectedMut[0];
    const fp = computeFindingFingerprint({
      ruleId: 'arch-inconsistent-auth-routes',
      file: sample.file,
      symbol: sample.name,
      snippet: sample.name,
    });
    crossFindings.push({
      id: `s4b-${fp}`,
      fingerprint: fp,
      ruleId: 'arch-inconsistent-auth-routes',
      severity: 'HIGH',
      confidence: 0.84,
      category: 'Architecture',
      title: 'Inconsistent auth enforcement across mutating API routes',
      summary: `${protectedMut.length} mutating route(s) attach auth middleware, while ${unprotectedMut.length} (${unprotectedMut.slice(0, 3).map((r) => r.name).join(', ')}) do not visibly enforce it.`,
      file: sample.file,
      line: sample.startLine,
      symbol: sample.name,
      snippet: sample.signature,
      evidence: `Cross-file route matrix: ${protectedMut.length} protected vs ${unprotectedMut.length} unprotected mutating route(s).`,
      codeContext: [{ line: sample.startLine, text: sample.signature, highlight: true }],
      sourceStage: 'stage4_cross_file',
      fixEstimateUsd: 110,
      fixPrompt: '',
      toolPrompts: {} as NormalizedFinding['toolPrompts'],
    });
  }

  // 2. Payment webhook missing idempotency key tracking
  for (const file of files) {
    if (!/(webhook|stripe|billing|payment)/i.test(file.path)) continue;
    if (!/(checkout\.session\.completed|invoice\.paid|charge\.succeeded|payment_intent\.succeeded)/i.test(file.content)) continue;
    if (/(idempoten|event\.id|processed_events|stripe_event_id|already\s*processed)/i.test(file.content)) continue;

    const lineIdx = Math.max(
      0,
      file.content.split(/\r?\n/).findIndex((l) => /(checkout\.session\.completed|invoice\.paid|payment_intent\.succeeded)/i.test(l)),
    );
    const fp = computeFindingFingerprint({
      ruleId: 'arch-billing-no-idempotency',
      file: file.path,
      snippet: 'webhook-idempotency',
    });
    crossFindings.push({
      id: `s4b-${fp}`,
      fingerprint: fp,
      ruleId: 'arch-billing-no-idempotency',
      severity: 'MEDIUM',
      confidence: 0.82,
      category: 'Payments',
      title: 'Payment webhook handler lacks idempotency deduplication',
      summary: 'Stripe and payment providers retry webhooks on timeouts. Without recording processed event IDs, a retried event can double-credit subscriptions or send duplicate fulfillments.',
      file: file.path,
      line: lineIdx + 1,
      snippet: 'Missing event.id idempotency check in payment webhook',
      evidence: `Cross-file billing check found payment event handling in ${file.path} with no event.id deduplication.`,
      codeContext: [],
      sourceStage: 'stage4_cross_file',
      fixEstimateUsd: 80,
      fixPrompt: '',
      toolPrompts: {} as NormalizedFinding['toolPrompts'],
    });
  }

  // 3. Static-vs-live mismatch correlation check
  const correlatedDast = existingFindings.filter(
    (f) => f.sourceStage === 'stage3_dast' && f.correlatedStaticFile,
  );
  if (correlatedDast.length > 0 && existingFindings.some((f) => f.sourceStage === 'stage1_sast' && f.category === 'CORS')) {
    const dast = correlatedDast[0];
    const fp = computeFindingFingerprint({
      ruleId: 'arch-static-live-mismatch',
      file: dast.correlatedStaticFile!,
      snippet: dast.ruleId,
    });
    crossFindings.push({
      id: `s4b-${fp}`,
      fingerprint: fp,
      ruleId: 'arch-static-live-mismatch',
      severity: 'HIGH',
      confidence: 0.88,
      category: 'Static-vs-Live',
      title: `Live runtime exposure confirmed against static source (${dast.correlatedStaticFile})`,
      summary: `Dynamic probing observed "${dast.title}" on the running app and correlated it directly to ${dast.correlatedStaticFile}.`,
      file: dast.correlatedStaticFile!,
      line: 1,
      symbol: dast.correlatedSymbol,
      snippet: dast.snippet,
      evidence: `Correlated Stage 3 DAST finding (${dast.ruleId}) with Stage 2 AST symbol in ${dast.correlatedStaticFile}.`,
      codeContext: [],
      sourceStage: 'stage4_cross_file',
      fixEstimateUsd: 95,
      fixPrompt: '',
      toolPrompts: {} as NormalizedFinding['toolPrompts'],
    });
  }

  return crossFindings;
}

export async function runPass2Architecture(params: {
  files: CollectedFile[];
  symbols: CodeSymbol[];
  findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>;
  llmConfig: LlmProviderConfig;
  telemetry: LlmTelemetry;
}): Promise<{ findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>; clusters: DomainClusterSummary[] }> {
  const clusters = buildClusterSummaries(params.files, params.symbols, params.findings);
  const crossFindings = runDeterministicCrossFileChecks(params.files, params.symbols, params.findings);

  if (params.llmConfig.provider === 'none' || clusters.length === 0) {
    return { findings: crossFindings, clusters };
  }

  try {
    const res = await callRoutedLlm({
      tier: 'reasoning',
      config: params.llmConfig,
      maxTokens: 1100,
      timeoutMs: 18_000,
      system:
        'You are a principal security architect reviewing compact cross-file cluster summaries (NOT raw files). Identify up to 3 systemic issues (inconsistent auth, race conditions, billing idempotency gaps, N+1 cross-layer queries, static-vs-live mismatches). Respond ONLY in JSON: {"systemicIssues":[{"title":string,"severity":"CRITICAL"|"HIGH"|"MEDIUM"|"LOW","category":string,"file":string,"line":number,"summary":string,"evidence":string,"confidence":number}]}.',
      prompt: JSON.stringify({ clusters }),
    });

    params.telemetry.pass2Calls++;
    params.telemetry.promptTokens += res.promptTokens;
    params.telemetry.completionTokens += res.completionTokens;
    params.telemetry.llmStatus = 'live';

    const parsed = CrossFileSchema.safeParse(extractJsonFromText(res.text));
    if (parsed.success) {
      for (const issue of parsed.data.systemicIssues.slice(0, 3)) {
        const fp = computeFindingFingerprint({
          ruleId: 'arch-ai-synthesis',
          file: issue.file,
          snippet: issue.title,
        });
        crossFindings.push({
          id: `s4b-${fp}`,
          fingerprint: fp,
          ruleId: 'arch-ai-synthesis',
          severity: issue.severity,
          confidence: issue.confidence,
          category: issue.category,
          title: issue.title,
          summary: issue.summary,
          file: issue.file,
          line: Math.max(1, issue.line),
          snippet: `${issue.file}:${issue.line}`,
          evidence: issue.evidence,
          codeContext: [],
          sourceStage: 'stage4_cross_file',
          fixEstimateUsd: issue.severity === 'CRITICAL' ? 140 : issue.severity === 'HIGH' ? 95 : 65,
          fixPrompt: '',
          toolPrompts: {} as NormalizedFinding['toolPrompts'],
        });
      }
    }
  } catch (err) {
    if (params.telemetry.llmStatus !== 'live') {
      params.telemetry.llmStatus = 'fallback_error';
    }
    const msg = err instanceof Error ? err.message : 'Cross-file LLM error';
    params.telemetry.notes.push(`Pass 2 reasoning call fell back to deterministic cross-file checks (${msg.slice(0, 120)}).`);
  }

  return { findings: crossFindings, clusters };
}
