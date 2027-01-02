import crypto from 'node:crypto';
import { z } from 'zod';
import { redactLineSecrets, scrubSecrets } from '../security/logScrubber.ts';
import type { FileBlastInfo } from '../stage2/blastRadius.ts';
import { computeFindingFingerprint } from '../storage/diffEngine.ts';
import type {
  ArchitectureOverview,
  CodeContextLine,
  CodeEdge,
  CodeSymbol,
  CollectedFile,
  LlmTelemetry,
  ManifestFile,
  NormalizedFinding,
  SeverityLevel,
} from '../types.ts';
import {
  callRoutedLlmWithFailover,
  extractJsonFromText,
  resolveAllLlmProviders,
  type LlmProviderConfig,
} from './llmRouter.ts';
import type { MeteredCallInput, MeteredCallResult } from '../../src/lib/ai/metered-gateway.ts';

const AiFindingSchema = z.object({
  severity: z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']),
  category: z.string().min(2).max(40),
  title: z.string().min(4).max(120),
  summary: z.string().min(8).max(420),
  file: z.string().min(1).max(260),
  line: z.coerce.number().int().min(1).default(1),
  evidence: z.string().max(260).default(''),
  fixEstimateUsd: z.coerce.number().int().min(0).max(2500).default(75),
  fixPrompt: z.string().min(20).max(2400),
});

const ArchitectureAnalysisSchema = z.object({
  projectSummary: z.string().min(10).max(700),
  techStack: z.array(z.string().min(1).max(60)).max(16).default([]),
  structureNotes: z.array(z.string().min(4).max(260)).max(10).default([]),
  aiFindings: z.array(AiFindingSchema).max(10).default([]),
});

const MANIFEST_TECH_MAP: Array<[string, string]> = [
  ['next', 'Next.js'],
  ['react', 'React'],
  ['vue', 'Vue'],
  ['svelte', 'Svelte'],
  ['astro', 'Astro'],
  ['vite', 'Vite'],
  ['express', 'Express'],
  ['fastify', 'Fastify'],
  ['hono', 'Hono'],
  ['@supabase/supabase-js', 'Supabase'],
  ['better-auth', 'Better Auth'],
  ['@clerk/nextjs', 'Clerk'],
  ['next-auth', 'Auth.js'],
  ['prisma', 'Prisma'],
  ['@prisma/client', 'Prisma'],
  ['drizzle-orm', 'Drizzle ORM'],
  ['mongoose', 'MongoDB / Mongoose'],
  ['pg', 'PostgreSQL'],
  ['stripe', 'Stripe'],
  ['razorpay', 'Razorpay'],
  ['openai', 'OpenAI SDK'],
  ['@anthropic-ai/sdk', 'Anthropic SDK'],
  ['@google/genai', 'Google GenAI'],
  ['tailwindcss', 'Tailwind CSS'],
  ['zod', 'Zod'],
  ['typescript', 'TypeScript'],
  ['framer-motion', 'Framer Motion'],
  ['bullmq', 'BullMQ'],
  ['ioredis', 'Redis'],
];

function detectBaselineTechStack(
  files: CollectedFile[],
  manifests: ManifestFile[],
): string[] {
  const stack = new Set<string>();

  for (const manifest of manifests) {
    if (manifest.path.endsWith('package.json')) {
      try {
        const parsed = JSON.parse(manifest.content) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        const deps = {
          ...(parsed.dependencies ?? {}),
          ...(parsed.devDependencies ?? {}),
        };
        for (const [pkg, label] of MANIFEST_TECH_MAP) {
          if (pkg in deps) stack.add(label);
        }
      } catch {
        // Ignore malformed package.json
      }
    } else if (manifest.path.endsWith('requirements.txt') || manifest.path.endsWith('pyproject.toml')) {
      stack.add('Python');
      if (/fastapi/i.test(manifest.content)) stack.add('FastAPI');
      if (/django/i.test(manifest.content)) stack.add('Django');
      if (/flask/i.test(manifest.content)) stack.add('Flask');
      if (/supabase/i.test(manifest.content)) stack.add('Supabase');
      if (/stripe/i.test(manifest.content)) stack.add('Stripe');
    } else if (manifest.path.endsWith('go.mod')) {
      stack.add('Go');
    } else if (manifest.path.endsWith('Cargo.toml')) {
      stack.add('Rust');
    }
  }

  if (files.some((f) => f.language === 'sql')) stack.add('SQL / Migrations');
  if (files.some((f) => f.language === 'tsx' || f.language === 'jsx')) stack.add('React / TSX');
  if (files.some((f) => f.language === 'typescript')) stack.add('TypeScript');
  if (files.some((f) => f.language === 'python')) stack.add('Python');
  if (files.some((f) => /vercel\.json$/i.test(f.path))) stack.add('Vercel');
  if (files.some((f) => /dockerfile/i.test(f.path))) stack.add('Docker');

  return [...stack].slice(0, 12);
}

function detectEntrypoints(files: CollectedFile[], symbols: CodeSymbol[]): string[] {
  const entries = new Set<string>();
  for (const s of symbols) {
    if (s.isRoute) entries.add(`${s.file}:${s.startLine}`);
  }
  for (const f of files) {
    if (/(^|\/)(index|main|app|server|layout|route|page|api\/.+)\.(ts|tsx|js|jsx|py|go)$/i.test(f.path)) {
      entries.add(f.path);
    }
  }
  return [...entries].slice(0, 15);
}

function buildCodeContext(content: string, lineOneBased: number, radius = 2): CodeContextLine[] {
  const lines = content.split(/\r?\n/);
  const clamped = Math.max(1, Math.min(lines.length, lineOneBased));
  const start = Math.max(1, clamped - radius);
  const end = Math.min(lines.length, clamped + radius);
  const ctx: CodeContextLine[] = [];
  for (let i = start; i <= end; i++) {
    ctx.push({
      line: i,
      text: redactLineSecrets(lines[i - 1] ?? ''),
      highlight: i === clamped,
    });
  }
  return ctx;
}

function selectHighSignalCodeSlices(params: {
  files: CollectedFile[];
  existingFindings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>;
  blastByFile: Map<string, FileBlastInfo>;
  maxChars?: number;
}): Array<{ file: string; lines: string; reason: string; code: string }> {
  const maxChars = params.maxChars ?? 13_000; // ~3,250 tokens for code slices
  const findingCountByFile = new Map<string, number>();
  for (const f of params.existingFindings) {
    findingCountByFile.set(f.file, (findingCountByFile.get(f.file) ?? 0) + 1);
  }

  const scored = params.files.map((file) => {
    const blast = params.blastByFile.get(file.path);
    const hits = findingCountByFile.get(file.path) ?? 0;
    let score = hits * 30 + (blast?.fileRiskScore ?? 0);
    if (/(auth|login|oauth|session|jwt|security|webhook|stripe|payment|billing|rls|migration|\.sql$)/i.test(file.path)) {
      score += 45;
    }
    if (/(^|\/)(api|server|routes?|handlers?|middleware|supabase|db|storage)\//i.test(file.path)) {
      score += 32;
    }
    if (/(^|\/)(package\.json|vercel\.json|next\.config\.|vite\.config\.|app\.tsx|main\.tsx|index\.ts|server\.ts)$/i.test(file.path)) {
      score += 28;
    }
    if (/\.md$/i.test(file.path) && !/readme\.md|agents\.md|claude\.md/i.test(file.path)) {
      score -= 40;
    }
    const reason =
      hits > 0
        ? `${hits} static finding(s)`
        : blast?.isCriticalPath
          ? 'critical path'
          : blast?.hasPublicRoute
            ? 'public route'
            : 'architecture sample';
    return { file, score, reason };
  });

  scored.sort((a, b) => b.score - a.score || a.file.path.localeCompare(b.file.path));

  const slices: Array<{ file: string; lines: string; reason: string; code: string }> = [];
  let used = 0;

  for (const item of scored.slice(0, 12)) {
    if (used >= maxChars) break;
    const rawLines = item.file.content.split(/\r?\n/);
    const maxLinesForFile = slices.length < 4 ? 70 : 42;
    const sliceLines = rawLines.slice(0, maxLinesForFile);
    const numbered = sliceLines
      .map((line, idx) => `${idx + 1}: ${redactLineSecrets(line).slice(0, 180)}`)
      .join('\n');

    const remaining = maxChars - used;
    if (remaining < 240) break;
    const code = numbered.length > remaining ? numbered.slice(0, remaining) : numbered;
    used += code.length;
    slices.push({
      file: item.file.path,
      lines: `1-${Math.min(rawLines.length, maxLinesForFile)}`,
      reason: item.reason,
      code,
    });
  }

  return slices;
}

function estimateTokensFromChars(chars: number): number {
  return Math.ceil(chars / 4);
}

const SYSTEM_PROMPT = `You are CodeCherry, a senior application security engineer and code architect reviewing a real codebase or live web app for its founder.

Your job is TWO things:
1. PROVE you actually read the project structure and code by explaining in plain English what this specific app does, its real tech stack, and 3-6 concrete architectural/structure observations referencing REAL files and folders from \`fileTree\`.
2. Catch deep REAL vulnerabilities or engineering flaws that regex scanners miss:
   - Missing server-side authentication / ownership checks (IDOR)
   - Unverified webhooks, client-side-only paywalls, or missing payment idempotency
   - SQL/NoSQL/command injection, SSRF, open redirects, unsafe DOM/XSS sinks
   - Hardcoded secrets, permissive CORS, insecure cookie/session handling, missing rate limits
   - Broken error handling, silent failures, or race conditions visible directly in the code

STRICT GROUNDING RULES:
- NEVER invent files, folders, dependencies, or line numbers that are not in \`fileTree\` or \`codeSlices\`.
- Every item in \`aiFindings\` MUST reference an exact \`file\` path from \`codeSlices\` (or \`targetUrl\` if web-only) and a real line number.
- Skip duplicates of \`existingFindings\` unless you're adding a genuinely distinct vulnerability.
- Write \`title\`, \`summary\`, and \`projectSummary\` in crisp, plain English.
- Write each \`fixPrompt\` as a concrete, self-contained copy-paste prompt tailored to \`targetTool\`.
- If the code shown is genuinely clean with no extra vulnerabilities, return \`"aiFindings": []\` — NEVER invent fake issues!

RETURN VALID JSON ONLY matching this exact schema (no markdown fences, no extra prose):
{
  "projectSummary": "2-3 sentence summary of what this specific codebase/app actually builds and how its folders are organized.",
  "techStack": ["React", "TypeScript"],
  "structureNotes": ["Concrete note referencing real paths from fileTree"],
  "aiFindings": [
    {
      "severity": "CRITICAL | HIGH | MEDIUM | LOW",
      "category": "Auth | Database | API | Payments | Secrets | Logic | Config",
      "title": "Plain-English title (max 12 words)",
      "summary": "1-2 sentences explaining real business risk",
      "file": "exact/path/from/codeSlices.ts",
      "line": 12,
      "evidence": "Short verbatim excerpt from that line",
      "fixEstimateUsd": 75,
      "fixPrompt": "Complete copy-ready fix prompt naming exact file and lines"
    }
  ]
}`;

export async function analyzeCodebaseWithAi(params: {
  sourceLabel: string;
  files: CollectedFile[];
  manifests: ManifestFile[];
  fileTree: string[];
  symbols: CodeSymbol[];
  edges: CodeEdge[];
  blastByFile: Map<string, FileBlastInfo>;
  existingFindings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>;
  targetUrl?: string | null;
  targetTool: 'cursor' | 'lovable' | 'bolt' | 'replit';
  telemetry: LlmTelemetry;
  /** When supplied by runMeteredAuditSession, routes Stage 4 strictly through Master Metered Gemini Gateway. */
  meteredCall?: (call: MeteredCallInput) => Promise<MeteredCallResult>;
  providersOverride?: LlmProviderConfig[];
}): Promise<{
  overview: ArchitectureOverview;
  aiFindings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>;
}> {
  const baselineTree =
    params.fileTree.length > 0
      ? params.fileTree.slice(0, 200)
      : params.files.map((f) => f.path).slice(0, 200);
  const baselineStack = detectBaselineTechStack(params.files, params.manifests);
  const entrypoints = detectEntrypoints(params.files, params.symbols);

  const fallbackOverview: ArchitectureOverview = {
    projectSummary:
      params.files.length > 0
        ? `Analyzed ${params.files.length} file(s) across ${params.sourceLabel}${baselineStack.length > 0 ? ` (${baselineStack.join(', ')})` : ''} with ${params.symbols.length} indexed symbol(s) and ${params.edges.length} dependency edge(s).`
        : `Probed live endpoint ${params.targetUrl || params.sourceLabel} for security headers, cookies, CORS, exposed scripts, and API posture.`,
    techStack: baselineStack,
    structureNotes: [
      ...(baselineTree.length > 0
        ? [`Mapped ${baselineTree.length} file path(s) in project tree.`]
        : []),
      ...(entrypoints.length > 0
        ? [`Detected ${entrypoints.length} key entrypoint/route file(s): ${entrypoints.slice(0, 4).join(', ')}.`]
        : []),
      ...(params.existingFindings.length > 0
        ? [`Static & dynamic scanners flagged ${params.existingFindings.length} deterministic finding(s).`]
        : ['Zero deterministic regex/pattern exposures flagged in scanned files.']),
    ],
    fileTree: baselineTree,
    entrypoints,
  };

  const providers = params.providersOverride ?? resolveAllLlmProviders();
  if (!params.meteredCall && providers.length === 0) {
    params.telemetry.llmStatus = 'fallback_no_key';
    params.telemetry.notes.push(
      'No LLM API key configured (GEMINI_API_KEY) — ran deterministic AST, static, and dependency analysis only.',
    );
    return { overview: fallbackOverview, aiFindings: [] };
  }

  const codeSlices = selectHighSignalCodeSlices({
    files: params.files,
    existingFindings: params.existingFindings,
    blastByFile: params.blastByFile,
  });

  const payload = {
    sourceLabel: params.sourceLabel,
    targetUrl: params.targetUrl ?? null,
    targetTool: params.targetTool,
    totalFiles: params.files.length,
    detectedStack: baselineStack,
    fileTree: baselineTree.slice(0, 140),
    entrypoints: entrypoints.slice(0, 12),
    topSymbols: params.symbols
      .filter((s) => s.isRoute || s.isAuthMiddleware || s.isExported || s.kind === 'policy')
      .slice(0, 24)
      .map((s) => `${s.file}:${s.startLine} (${s.kind}) ${s.name}`),
    existingFindings: params.existingFindings.slice(0, 15).map((f) => ({
      severity: f.severity,
      ruleId: f.ruleId,
      title: f.title,
      file: f.file,
      line: f.line,
    })),
    codeSlices,
  };

  const promptStr = JSON.stringify(payload);
  params.telemetry.pass2Calls += 1;

  try {
    let rawText = '';
    let resolvedProvider: LlmTelemetry['provider'] = 'gemini';
    let resolvedModel = 'gemini-2.5-flash';
    let usedPromptTokens = 0;
    let usedCompletionTokens = 0;
    const failoverEvents: string[] = [];

    if (params.meteredCall) {
      const metered = await params.meteredCall({
        featureTag: 'pass_b_review',
        modelTier: 'reasoning',
        systemPrompt: SYSTEM_PROMPT,
        prompt: promptStr,
        maxOutputTokens: 2400,
        temperature: 0.1,
        jsonMode: true,
      });
      if (metered.haltedForBudget) {
        params.telemetry.notes.push(
          'Session AI budget ceiling reached — returned verified Layer 1 & partial findings safely.',
        );
        return { overview: fallbackOverview, aiFindings: [] };
      }
      rawText = metered.text;
      resolvedProvider = 'gemini';
      resolvedModel = metered.model;
      usedPromptTokens = metered.inputTokens + metered.cachedInputTokens;
      usedCompletionTokens = metered.outputTokens;
    } else {
      const routed = await callRoutedLlmWithFailover({
        tier: 'reasoning',
        system: SYSTEM_PROMPT,
        prompt: promptStr,
        maxTokens: 2400,
        timeoutMs: 32_000,
        temperature: 0.1,
        jsonMode: true,
        providers,
      });
      rawText = routed.result.text;
      resolvedProvider = routed.result.provider;
      resolvedModel = routed.result.model;
      usedPromptTokens =
        routed.result.promptTokens || estimateTokensFromChars(promptStr.length + SYSTEM_PROMPT.length);
      usedCompletionTokens =
        routed.result.completionTokens || estimateTokensFromChars(routed.result.text.length);
      failoverEvents.push(...routed.failoverEvents);
    }

    params.telemetry.provider = resolvedProvider;
    params.telemetry.reasoningModel = resolvedModel;
    params.telemetry.llmStatus = 'live';
    params.telemetry.promptTokens += usedPromptTokens;
    params.telemetry.completionTokens += usedCompletionTokens;

    if (failoverEvents.length > 0) {
      params.telemetry.notes.push(
        `LLM failover used (${resolvedProvider}:${resolvedModel}) after: ${failoverEvents.join('; ')}`,
      );
    }

    const parsedRaw = extractJsonFromText<unknown>(rawText);
    const parsed = ArchitectureAnalysisSchema.safeParse(parsedRaw);
    if (!parsed.success) {
      params.telemetry.notes.push(
        'AI structure review returned invalid JSON schema — keeping deterministic overview and findings.',
      );
      return { overview: fallbackOverview, aiFindings: [] };
    }

    const data = parsed.data;
    const fileMap = new Map(params.files.map((f) => [f.path, f]));
    const normalizedFileLookup = new Map(
      params.files.map((f) => [f.path.replace(/\\/g, '/').toLowerCase(), f]),
    );

    // Hard grounding guardrail: drop hallucinated files and deduplicate against existing findings
    const existingKeys = new Set(
      params.existingFindings.map((f) => `${f.file.toLowerCase()}::${f.title.toLowerCase().slice(0, 28)}`),
    );

    const validatedFindings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> = [];

    for (const rawFinding of data.aiFindings) {
      const cleanPath = rawFinding.file.replace(/\\/g, '/').replace(/^\.\//, '');
      const matchedFile =
        fileMap.get(cleanPath) ??
        normalizedFileLookup.get(cleanPath.toLowerCase()) ??
        params.files.find((f) => f.path.toLowerCase().endsWith(cleanPath.toLowerCase()));

      const isWebTarget = Boolean(
        params.targetUrl &&
          (cleanPath.startsWith('http://') || cleanPath.startsWith('https://')),
      );

      if (!matchedFile && !isWebTarget) {
        continue; // Drop hallucinated citation
      }

      const resolvedPath = matchedFile ? matchedFile.path : (params.targetUrl as string);
      const maxLine = matchedFile ? Math.max(1, matchedFile.lines) : 1;
      const lineNum = Math.max(1, Math.min(maxLine, rawFinding.line || 1));

      // Skip if near duplicate of an existing deterministic finding at the same file & line range
      const nearDuplicate = params.existingFindings.some(
        (ef) =>
          ef.file === resolvedPath &&
          (Math.abs(ef.line - lineNum) <= 4 ||
            ef.title.toLowerCase() === rawFinding.title.toLowerCase()),
      );
      const dedupeKey = `${resolvedPath.toLowerCase()}::${rawFinding.title.toLowerCase().slice(0, 28)}`;
      if (nearDuplicate || existingKeys.has(dedupeKey)) continue;
      existingKeys.add(dedupeKey);

      const snippet = matchedFile
        ? redactLineSecrets(
            matchedFile.content.split(/\r?\n/)[lineNum - 1] ?? rawFinding.evidence,
          )
        : rawFinding.evidence || resolvedPath;

      const ruleId = `ai-review-${rawFinding.category.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
      const fingerprint = computeFindingFingerprint({
        ruleId,
        file: resolvedPath,
        snippet: `${rawFinding.title}:${lineNum}`,
      });
      const blast = params.blastByFile.get(resolvedPath);
      const sev: SeverityLevel = rawFinding.severity;

      validatedFindings.push({
        id: `ai-${crypto.createHash('sha1').update(fingerprint).digest('hex').slice(0, 12)}`,
        fingerprint,
        ruleId,
        severity: sev,
        category: rawFinding.category,
        title: rawFinding.title,
        summary: rawFinding.summary,
        file: resolvedPath,
        line: lineNum,
        snippet: snippet.slice(0, 260),
        evidence: scrubSecrets(rawFinding.evidence || snippet).slice(0, 240),
        confidence: 0.86,
        sourceStage: 'stage4_ai_triage',
        codeContext: matchedFile
          ? buildCodeContext(matchedFile.content, lineNum)
          : [{ line: 1, text: snippet.slice(0, 200), highlight: true }],
        fixEstimateUsd: rawFinding.fixEstimateUsd,
        fixPrompt: rawFinding.fixPrompt,
        toolPrompts: {} as NormalizedFinding['toolPrompts'],
        blastRadiusCount: blast?.downstreamFiles.length ?? 0,
        blastRadiusFiles: blast?.downstreamFiles.slice(0, 12) ?? [],
        semanticStack: blast?.stack,
        reachability: 'INTERNAL_REACHABLE',
      });
    }

    const mergedStack = [...new Set([...baselineStack, ...data.techStack])].slice(0, 14);
    const overview: ArchitectureOverview = {
      projectSummary: data.projectSummary,
      techStack: mergedStack,
      structureNotes:
        data.structureNotes.length > 0 ? data.structureNotes : fallbackOverview.structureNotes,
      fileTree: baselineTree,
      entrypoints,
    };

    if (validatedFindings.length > 0) {
      params.telemetry.notes.push(
        `Live AI (${resolvedProvider}:${resolvedModel}) read ${codeSlices.length} high-signal file(s) and added ${validatedFindings.length} grounded logic/architecture finding(s).`,
      );
    } else {
      params.telemetry.notes.push(
        `Live AI (${resolvedProvider}:${resolvedModel}) reviewed ${codeSlices.length} high-signal file(s) and project structure.`,
      );
    }

    return { overview, aiFindings: validatedFindings };
  } catch (err) {
    // Propagate metering/prepay errors so runMeteredAuditSession can release reservations and surface 402/503
    if (
      err &&
      typeof err === 'object' &&
      'statusCode' in err &&
      ((err as { statusCode?: number }).statusCode === 402 ||
        (err as { statusCode?: number }).statusCode === 503 ||
        (err as { statusCode?: number }).statusCode === 429)
    ) {
      throw err;
    }
    const msg = scrubSecrets(err instanceof Error ? err.message : 'AI analysis unavailable');
    params.telemetry.llmStatus = 'fallback_error';
    params.telemetry.notes.push(`AI deep review fallback (${msg.slice(0, 140)}).`);
    return { overview: fallbackOverview, aiFindings: [] };
  }
}
