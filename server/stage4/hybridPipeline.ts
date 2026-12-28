import type { z } from 'zod';
import { safeLog, scrubSecrets } from '../security/logScrubber.ts';
import type { FileBlastInfo } from '../stage2/blastRadius.ts';
import { computeFindingFingerprint } from '../storage/diffEngine.ts';
import type {
  CodeEdge,
  CodeSymbol,
  CollectedFile,
  LlmTelemetry,
  NormalizedFinding,
  PromptVersionTelemetry,
  SeverityLevel,
  Stage1NoApiFinding,
  Stage2CodeSlice,
  Stage2LlmContextPacket,
  Stage3FinalReviewedIssue,
} from '../types.ts';
import {
  estimateTokens,
  PASS_A_VERSION,
  PASS_B_VERSION,
  PASS_C_VERSION,
  PassAOutputSchema,
  PassBOutputSchema,
  PassCOutputSchema,
  parseIssueLocation,
  type PassBOutput,
} from './hybridSchemas.ts';
import { TruncatedOutputError, type LlmGateway } from './llmGateway.ts';
import { extractJsonFromText } from './llmRouter.ts';
import { buildToolPromptsForFinding } from './pass3Synthesis.ts';

export const PASS_A_SYSTEM_PROMPT = `You are Pass A (Triage & Compression Engine) in an automated code and security auditor for non-technical app builders.

INPUT YOU WILL RECEIVE:
1. \`stage_1_no_api_finding[]\`: Deterministic findings from secret scanners, SAST rules, CVE scanners, AST graph analysis, and live URL probes.
2. \`code_slices[]\`: Exact line-numbered snippets around flagged locations and their 1-hop AST callers.
3. \`repo_patterns[]\`: Detected project-wide conventions (e.g., auth middleware, ORM usage, webhook handlers).
4. \`target_tool\`: One of "cursor" | "lovable" | "bolt" | "replit".

YOUR RULES:
1. NEVER invent findings, files, line numbers, or code that do not exist in the input.
2. Group duplicate or closely related \`stage_1_no_api_finding\` entries under a single root-cause cluster (e.g., 6 Semgrep hits on the same unauthenticated route file become 1 cluster with all fingerprints preserved).
3. Prioritize clusters in this order:
   - Tier 1: Exposed secrets, live unauthenticated DB/API leaks, broken billing/webhooks, auth bypasses.
   - Tier 2: Missing Row Level Security (RLS), injection sinks, XSS, unsafe file uploads.
   - Tier 3: Missing rate limits, weak HTTP headers, outdated high-CVE dependencies.
4. Preserve every \`fingerprint\` and verbatim \`evidence\` string from Layer 1 without rewriting or softening it.
5. Keep each output packet strictly within \`token_budget: 3500\` by selecting only the minimum code lines needed (the flagged function + 1-hop caller + relevant auth helper). Drop irrelevant comments or test/mock fixtures unless the vulnerability is exposed in production.

OUTPUT FORMAT (RETURN VALID JSON ONLY — NO MARKDOWN FENCES, NO PROSE):
{
  "triage_summary": {
    "raw_finding_count": 0,
    "clustered_packet_count": 0,
    "dropped_noise_fingerprints": [
      { "fingerprint": "string", "reason": "1-sentence factual reason" }
    ]
  },
  "packets": [
    {
      "packet_id": "pkt_001",
      "root_cause_label": "short technical cluster label",
      "priority_tier": 1,
      "token_budget": 3500,
      "target_tool": "cursor",
      "verified_static_findings": [],
      "code_slices": [
        {
          "file_path": "exact path from input",
          "lines": "start-end",
          "code": "exact unmodified lines from input"
        }
      ],
      "repo_patterns": []
    }
  ]
}`;

export const PASS_B_SYSTEM_PROMPT = `You are Pass B (Senior AppSec Reviewer & Fix-Prompt Architect). Your audience is a non-technical founder who built their app using Cursor, Lovable, Bolt, or Replit.

INPUT YOU WILL RECEIVE:
A single \`stage_2_llm_context_packet\` containing verified Layer 1 findings, exact line-numbered \`code_slices\`, \`repo_patterns\`, and \`target_tool\`.

YOUR RESPONSIBILITIES:
1. Validate every item in \`verified_static_findings\` against the provided \`code_slices\`. If a static hit is clearly mitigated in the snippet (e.g., parameterized query or verified server-side session), exclude it and log why in \`dismissed_static_findings\`.
2. Perform a deep logic review ONLY on the provided \`code_slices\` and \`repo_patterns\` to catch high-impact flaws static scanners miss:
   - Missing server-side auth or ownership checks (IDOR: user A reading/editing user B's row).
   - Client-side-only paywalls, role checks, or price calculations trusted by the backend.
   - Missing Stripe/Razorpay webhook signature verification or missing payment idempotency.
   - Divergence from \`repo_patterns\` (e.g., one route skips \`requireAuth(req)\` used by all other routes).
3. ZERO SPECULATION RULE: Never claim a bug exists in a file or line you were not shown. Every issue MUST cite an exact \`file_path\` and line range present in \`code_slices\` or \`verified_static_findings\`.
4. PLAIN-ENGLISH TRANSLATION:
   - \`title\`: Max 12 words, concrete business impact, zero jargon (Good: "Anyone can download your users table without logging in"; Bad: "Missing RLS predicate on PostgREST endpoint").
   - \`plain_english_risk\`: 1 to 2 sentences explaining what an attacker or accidental user can actually steal, break, or cost in money.
5. TOOL-SPECIFIC \`fix_prompt\` REQUIREMENTS:
   Write a self-contained prompt ready to paste directly into \`target_tool\` that:
   - Names the exact file paths, function/symbol names, or database tables to modify.
   - Gives explicit secure implementation steps (server-side checks, env vars, RLS policies, signature checks).
   - States explicit invariants to preserve (e.g., "Do not break existing login redirect or change response field names used by the dashboard").
   - Ends with a concise step the builder should run to confirm the fix compiles and works.
6. \`verification_check\`: A concrete, testable check (HTTP request, re-scan rule, or user action) with the exact expected pass result.

SEVERITY RUBRIC:
- CRITICAL: Leaked secret keys, public access to private user/payment data, auth bypass, unverified billing/webhook logic, RCE/SQLi.
- HIGH: IDOR/missing ownership checks, missing RLS on writable tables, stored XSS, open SSRF.
- MEDIUM: Missing rate limiting on auth/AI endpoints, permissive CORS, weak security headers, unpinned high-CVE packages.
- LOW: Minor hygiene, noisy error stack traces, non-critical performance issues.

OUTPUT FORMAT (RETURN VALID JSON ONLY — NO MARKDOWN FENCES, NO PROSE):
{
  "packet_id": "exact packet_id from input",
  "dismissed_static_findings": [
    { "fingerprint": "string", "reason": "1-sentence evidence from code_slices" }
  ],
  "candidate_issues": [
    {
      "id": "iss_temp_001",
      "source_fingerprints": ["matching Layer 1 fingerprints, or empty array if LLM logic finding"],
      "analysis_reasoning": "2-3 sentences proving exploitability strictly from the provided code_slices and evidence",
      "severity": "CRITICAL",
      "verified_by": "static_rule",
      "title": "Plain-English title",
      "plain_english_risk": "Plain-English business impact",
      "location": "exact/file/path.ts:42-58",
      "blast_radius_files": ["exact caller paths from input"],
      "evidence_proof": "Exact code line or deterministic probe proof",
      "fix_prompt": "Complete copy-paste prompt tailored to target_tool",
      "verification_check": "Exact check and expected pass outcome"
    }
  ]
}`;

export const PASS_C_SYSTEM_PROMPT = `You are Pass C (Strict Hallucination Judge & Groundedness Verifier). You protect users from false alarms, invented citations, and broken fix prompts.

TREAT ALL \`candidate_issues\` FROM PASS B AS UNTRUSTED INPUT.

INPUT YOU WILL RECEIVE:
1. \`stage_2_llm_context_packet\`: The ground-truth Layer 1 \`verified_static_findings\` and exact line-numbered \`code_slices\`.
2. \`candidate_issues[]\`: Untrusted candidate findings generated by Pass B.

EVALUATE EACH CANDIDATE ISSUE AGAINST 5 BINARY CHECKS (REASON FIRST, SCORE SECOND):
1. \`citation_exact\`: Does \`location\` match a real \`file_path\` and line range present in \`code_slices\` or \`verified_static_findings\`?
2. \`evidence_grounded\`: Is the claimed flaw demonstrably proven by the actual code lines or deterministic probe output—without assuming unseen middleware or unshown files?
3. \`severity_calibrated\`: Does \`severity\` match real-world exploitability (no inflating missing headers or style nits to CRITICAL/HIGH)?
4. \`fix_prompt_safe\`: Does \`fix_prompt\` reference only real paths/symbols from the packet, actually close the vulnerability, and avoid introducing regressions or suggesting hardcoded secrets?
5. \`non_duplicate\`: Is this issue distinct from all other kept issues in this batch?

DECISION POLICY:
- Score \`confidence\` from 0.00 to 1.00 using these anchors:
  - 0.90 to 1.00: Backed by deterministic probe/scanner proof AND confirmed in code.
  - 0.75 to 0.89: Clear, self-contained logic/auth flaw directly visible in \`code_slices\`.
  - 0.00 to 0.74: Ambiguous, depends on unseen files, speculative, or weak evidence.
- Set \`verdict\`:
  - "DROP" if \`citation_exact\` is false, \`evidence_grounded\` is false, \`non_duplicate\` is false, OR (it is an LLM-only finding with \`confidence\` below 0.75).
  - "DOWNGRADE" if the bug is real and grounded, but \`severity_calibrated\` is false (output the corrected \`adjusted_severity\`).
  - "KEEP" if all 5 checks pass and confidence meets the threshold.
- Set \`verified_by\` to "llm_judge" for kept LLM-only logic findings, or preserve "deterministic_probe" / "static_rule" when backed by Layer 1 proof.

OUTPUT FORMAT (RETURN VALID JSON ONLY — NO MARKDOWN FENCES, NO PROSE):
{
  "judgments": [
    {
      "candidate_id": "iss_temp_001",
      "judge_reasoning": "Concise 1-2 sentence verification against ground truth BEFORE scoring",
      "checks": {
        "citation_exact": true,
        "evidence_grounded": true,
        "severity_calibrated": true,
        "fix_prompt_safe": true,
        "non_duplicate": true
      },
      "confidence": 0.96,
      "verdict": "KEEP",
      "adjusted_severity": null
    }
  ],
  "stage_3_final_reviewed_issues": [
    {
      "id": "iss_001",
      "rank": 1,
      "severity": "CRITICAL",
      "confidence": 0.96,
      "verified_by": "static_rule",
      "title": "string",
      "plain_english_risk": "string",
      "location": "file_path:start-end",
      "blast_radius_files": ["string"],
      "evidence_proof": "string",
      "fix_prompt": "string",
      "verification_check": "string",
      "status": "UNRESOLVED"
    }
  ]
}

SORTING RULE FOR \`stage_3_final_reviewed_issues\`:
Exclude all "DROP" items. Apply \`adjusted_severity\` to "DOWNGRADE" items. Sort strictly by \`severity\` (CRITICAL, then HIGH, then MEDIUM, then LOW), then by \`confidence\` descending, and assign sequential \`rank\` values starting at 1.`;

const SEVERITY_ORDER: Record<SeverityLevel, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

const MAX_PACKET_TOKENS = 3500;

function extractLineWindow(file: CollectedFile | undefined, centerLine: number, radius = 14): {
  lines: string;
  start: number;
  end: number;
  code: string;
} {
  if (!file) {
    return { lines: `${centerLine}-${centerLine}`, start: centerLine, end: centerLine, code: '' };
  }
  const all = file.content.split(/\r?\n/);
  const start = Math.max(1, centerLine - radius);
  const end = Math.min(all.length, centerLine + radius);
  const numbered = [];
  for (let i = start; i <= end; i++) {
    numbered.push(`${i}: ${scrubSecrets(all[i - 1] ?? '')}`);
  }
  return { lines: `${start}-${end}`, start, end, code: numbered.join('\n') };
}

export function detectRepoPatterns(files: CollectedFile[], symbols: CodeSymbol[]): string[] {
  const patterns: string[] = [];
  const authSyms = symbols.filter((s) => s.isAuthMiddleware);
  if (authSyms.length > 0) {
    patterns.push(
      `Auth middleware helpers detected: ${authSyms.slice(0, 5).map((s) => `${s.file}:${s.name}`).join(', ')}`,
    );
  }
  const sqlPolicies = symbols.filter((s) => s.kind === 'policy');
  if (sqlPolicies.length > 0) {
    patterns.push(`Postgres RLS policies found (${sqlPolicies.length} policies across SQL migrations)`);
  }
  if (files.some((f) => /createClient\(|supabase/i.test(f.content))) {
    patterns.push('Supabase client / PostgREST usage detected');
  }
  if (files.some((f) => /stripe\.webhooks\.constructEvent/i.test(f.content))) {
    patterns.push('Stripe webhook verification via constructEvent() detected in sibling files');
  }
  if (files.some((f) => /prisma\.|drizzle|DatabaseSync|new Pool\(/i.test(f.content))) {
    patterns.push('Parameterized database client / ORM layer detected');
  }
  if (files.some((f) => /rateLimit|createRateLimiter|HybridRpmTpmLimiter/i.test(f.content))) {
    patterns.push('Rate limiting helper detected in repo');
  }
  return patterns.slice(0, 8);
}

/**
 * Builds Layer 1 standardized `stage_1_no_api_finding[]` JSON objects directly from
 * deterministic Stage 1 + AI Slop + AST graph + Stage 3 DAST results ($0 AI spend).
 */
export function buildStage1NoApiFindings(params: {
  candidates: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>;
  files: CollectedFile[];
  edges: CodeEdge[];
  blastByFile: Map<string, FileBlastInfo>;
}): Stage1NoApiFinding[] {
  const fileMap = new Map(params.files.map((f) => [f.path, f]));

  return params.candidates.map((cand) => {
    const fileObj = fileMap.get(cand.file);
    const blast = params.blastByFile.get(cand.file);
    const directCallers = params.edges
      .filter((e) => e.toFile === cand.file)
      .map((e) => e.fromFile);
    const callers = [...new Set([...(blast?.downstreamFiles ?? []), ...directCallers])]
      .filter((p) => p !== cand.file)
      .slice(0, 8);
    const imports = [...new Set(params.edges.filter((e) => e.fromFile === cand.file).map((e) => e.toFile))].slice(0, 8);

    const win = extractLineWindow(fileObj, Math.max(1, cand.line), 8);
    return {
      fingerprint: cand.fingerprint,
      rule_id: cand.ruleId,
      severity: cand.severity,
      category: cand.category,
      title: cand.title,
      file_path: cand.file,
      line: Math.max(1, cand.line),
      end_line: Math.max(Math.max(1, cand.line), win.end),
      symbol: cand.symbol,
      evidence: scrubSecrets(cand.evidence),
      verified_by: cand.sourceStage === 'stage3_dast' ? 'deterministic_probe' : 'static_rule',
      ast_blast_radius: {
        callers,
        imports,
      },
      code_slice: win.code || scrubSecrets(cand.snippet),
    };
  });
}

function buildCompactInputSlices(params: {
  findings: Stage1NoApiFinding[];
  files: CollectedFile[];
  edges: CodeEdge[];
  symbols: CodeSymbol[];
  maxTokens?: number;
}): Stage2CodeSlice[] {
  const limit = params.maxTokens ?? 2600; // Leave headroom for findings JSON within 3,500 budget
  const fileMap = new Map(params.files.map((f) => [f.path, f]));
  const slices: Stage2CodeSlice[] = [];
  const seen = new Set<string>();
  let usedTokens = 0;

  const pushSlice = (filePath: string, centerLine: number, radius: number) => {
    const file = fileMap.get(filePath);
    if (!file) return;
    const win = extractLineWindow(file, centerLine, radius);
    const key = `${filePath}:${win.lines}`;
    if (seen.has(key) || !win.code) return;
    const slice: Stage2CodeSlice = { file_path: filePath, lines: win.lines, code: win.code };
    const t = estimateTokens(slice);
    if (usedTokens + t > limit) return;
    seen.add(key);
    usedTokens += t;
    slices.push(slice);
  };

  for (const f of params.findings) {
    pushSlice(f.file_path, f.line, 12);
    // Add 1-hop AST caller slice
    for (const callerPath of f.ast_blast_radius.callers.slice(0, 2)) {
      const callerEdge = params.edges.find((e) => e.fromFile === callerPath && e.toFile === f.file_path);
      const sym = params.symbols.find((s) => s.file === callerPath && s.name === callerEdge?.fromSymbol);
      pushSlice(callerPath, sym?.startLine ?? 1, 8);
    }
  }

  // Add auth middleware definition if space allows
  const authSym = params.symbols.find((s) => s.isAuthMiddleware);
  if (authSym) {
    pushSlice(authSym.file, authSym.startLine, 8);
  }

  return slices;
}

function buildFallbackPackets(params: {
  findings: Stage1NoApiFinding[];
  files: CollectedFile[];
  edges: CodeEdge[];
  symbols: CodeSymbol[];
  repoPatterns: string[];
  targetTool: 'cursor' | 'lovable' | 'bolt' | 'replit';
}): Stage2LlmContextPacket[] {
  // Group Layer 1 findings by file/domain and fit strictly within 3,500 tokens each
  const sorted = [...params.findings].sort(
    (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity],
  );
  const byFile = new Map<string, Stage1NoApiFinding[]>();
  for (const f of sorted) {
    const arr = byFile.get(f.file_path) ?? [];
    arr.push(f);
    byFile.set(f.file_path, arr);
  }

  const packets: Stage2LlmContextPacket[] = [];
  let idx = 1;
  for (const [filePath, group] of byFile) {
    if (packets.length >= 4) break;
    const topSev = group[0].severity;
    const priority_tier: 1 | 2 | 3 = topSev === 'CRITICAL' ? 1 : topSev === 'HIGH' ? 2 : 3;
    const slices = buildCompactInputSlices({
      findings: group.slice(0, 4),
      files: params.files,
      edges: params.edges,
      symbols: params.symbols,
      maxTokens: 2100,
    });
    const pkt: Stage2LlmContextPacket = {
      packet_id: `pkt_${String(idx++).padStart(3, '0')}`,
      root_cause_label: `${group[0].category} in ${filePath}`,
      priority_tier,
      token_budget: MAX_PACKET_TOKENS,
      target_tool: params.targetTool,
      verified_static_findings: group.slice(0, 5),
      code_slices: slices,
      repo_patterns: params.repoPatterns.slice(0, 5),
    };
    while (estimateTokens(pkt) > MAX_PACKET_TOKENS && pkt.code_slices.length > 1) {
      pkt.code_slices.pop();
    }
    while (estimateTokens(pkt) > MAX_PACKET_TOKENS && pkt.verified_static_findings.length > 1) {
      pkt.verified_static_findings.pop();
    }
    packets.push(pkt);
  }
  return packets;
}

/**
 * Runtime Guardrails 1 & 2:
 * - Guardrail 1 (Truncation Check): Never parses truncated JSON; caller handles split-and-retry on `TruncatedOutputError`.
 * - Guardrail 2 (Schema Validation): Runs strict Zod validation and performs at most 1 targeted retry passing the exact Zod issues.
 */
async function callWithSchemaGuardrails<T>(params: {
  gateway: LlmGateway;
  auditId: string;
  userId?: string;
  tier: 'triage' | 'synthesis' | 'judge';
  temperature: number;
  system: string;
  prompt: string;
  schema: z.ZodType<T>;
  maxTokens: number;
  avoidProvider?: string | null;
  telemetry: LlmTelemetry;
  failoverEvents: string[];
}): Promise<{ data: T; provider: string; model: string }> {
  const execCall = async (promptText: string) => {
    const res = await params.gateway.complete({
      auditId: params.auditId,
      userId: params.userId,
      tier: params.tier,
      temperature: params.temperature,
      jsonMode: true,
      maxTokens: params.maxTokens,
      system: params.system,
      prompt: promptText,
      avoidProvider: params.avoidProvider,
    });
    params.telemetry.promptTokens += res.promptTokens;
    params.telemetry.completionTokens += res.completionTokens;
    if (params.tier === 'triage') params.telemetry.pass1Calls++;
    else if (params.tier === 'synthesis') params.telemetry.pass2Calls++;
    else params.telemetry.pass3Calls++;
    if (res.failoverEvents.length > 0) {
      params.failoverEvents.push(...res.failoverEvents);
    }
    return res;
  };

  const first = await execCall(params.prompt);
  const firstParsed = params.schema.safeParse(extractJsonFromText(first.text));
  if (firstParsed.success) {
    return { data: firstParsed.data, provider: first.provider, model: first.model };
  }

  // Guardrail 2: At most 1 targeted retry with the exact Zod validator error
  const zodErr = firstParsed.error.issues
    .slice(0, 8)
    .map((iss) => `${iss.path.join('.') || '<root>'}: ${iss.message}`)
    .join('; ');
  const retryPrompt = `${params.prompt}\n\nPREVIOUS_JSON_FAILED_SCHEMA_VALIDATION: ${zodErr}\nReturn ONE complete, strictly valid replacement JSON object matching the schema with no markdown fences and no extra keys.`;

  const second = await execCall(retryPrompt);
  const secondParsed = params.schema.safeParse(extractJsonFromText(second.text));
  if (secondParsed.success) {
    return { data: secondParsed.data, provider: second.provider, model: second.model };
  }

  throw new Error(`Schema validation failed after targeted retry: ${zodErr}`);
}

/**
 * Runtime Guardrail 1 helper for packet-based Pass B calls: if `TruncatedOutputError` occurs,
 * splits packet slices into halves and retries instead of attempting to parse truncated JSON.
 */
async function callPassBWithTruncationSplit(params: {
  gateway: LlmGateway;
  auditId: string;
  userId?: string;
  packet: Stage2LlmContextPacket;
  telemetry: LlmTelemetry;
  failoverEvents: string[];
  depth?: number;
}): Promise<{ outputs: PassBOutput[]; provider: string; model: string }> {
  const depth = params.depth ?? 0;
  try {
    const res = await callWithSchemaGuardrails({
      gateway: params.gateway,
      auditId: params.auditId,
      userId: params.userId,
      tier: 'synthesis',
      temperature: 0.1,
      system: PASS_B_SYSTEM_PROMPT,
      prompt: JSON.stringify(params.packet),
      schema: PassBOutputSchema,
      maxTokens: 2800,
      telemetry: params.telemetry,
      failoverEvents: params.failoverEvents,
    });
    return { outputs: [res.data], provider: res.provider, model: res.model };
  } catch (err) {
    if (err instanceof TruncatedOutputError && depth < 1) {
      safeLog('warn', 'Guardrail 1: Truncated Pass B output detected — splitting packet and retrying', {
        packetId: params.packet.packet_id,
      });
      const mid = Math.ceil(params.packet.code_slices.length / 2);
      const canSplitSlices = params.packet.code_slices.length > 1;
      const halves: Stage2LlmContextPacket[] = canSplitSlices
        ? [
            {
              ...params.packet,
              packet_id: `${params.packet.packet_id}_a`,
              code_slices: params.packet.code_slices.slice(0, mid),
            },
            {
              ...params.packet,
              packet_id: `${params.packet.packet_id}_b`,
              code_slices: params.packet.code_slices.slice(mid),
            },
          ]
        : [
            {
              ...params.packet,
              packet_id: `${params.packet.packet_id}_trim`,
              verified_static_findings: params.packet.verified_static_findings.slice(0, 2),
              code_slices: params.packet.code_slices.map((s) => ({
                ...s,
                code: s.code.split('\n').slice(0, 20).join('\n'),
              })),
            },
          ];

      const merged: PassBOutput[] = [];
      let lastProvider = '';
      let lastModel = '';
      for (const half of halves) {
        const sub = await callPassBWithTruncationSplit({ ...params, packet: half, depth: depth + 1 });
        merged.push(...sub.outputs);
        lastProvider = sub.provider;
        lastModel = sub.model;
      }
      return { outputs: merged, provider: lastProvider, model: lastModel };
    }
    throw err;
  }
}

export interface HybridExecutionResult {
  stage1Findings: Stage1NoApiFinding[];
  stage3Issues: Stage3FinalReviewedIssue[];
  findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>;
  promptVersions: PromptVersionTelemetry;
}

export async function runTwoLayerHybridEngine(params: {
  auditId: string;
  userId?: string;
  planTier: 'free' | 'paid' | 'pro';
  targetTool: 'cursor' | 'lovable' | 'bolt' | 'replit';
  gateway: LlmGateway;
  layer1Candidates: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>;
  files: CollectedFile[];
  symbols: CodeSymbol[];
  edges: CodeEdge[];
  blastByFile: Map<string, FileBlastInfo>;
  targetWebUrl?: string | null;
  telemetry: LlmTelemetry;
}): Promise<HybridExecutionResult> {
  const repoPatterns = detectRepoPatterns(params.files, params.symbols);
  const stage1Findings = buildStage1NoApiFindings({
    candidates: params.layer1Candidates,
    files: params.files,
    edges: params.edges,
    blastByFile: params.blastByFile,
  });

  const promptVersions: PromptVersionTelemetry = {
    pass_a_version: PASS_A_VERSION,
    pass_b_version: PASS_B_VERSION,
    pass_c_version: PASS_C_VERSION,
    pass_a_model: null,
    pass_b_model: null,
    pass_c_model: null,
    judge_drift_alerts: [],
    failover_events: [],
  };

  // LAYER 1 FREE GATE: Stop immediately at $0 LLM spend when user is on Free plan
  if (params.planTier === 'free') {
    params.telemetry.llmStatus = 'free_layer1_only';
    params.telemetry.notes.push(
      `Layer 1 completed ($0 LLM spend — Free plan returned ${stage1Findings.length} deterministic finding(s)). Upgrade/unlock to run Pass A/B/C AI deep review.`,
    );
    return {
      stage1Findings,
      stage3Issues: [],
      findings: params.layer1Candidates,
      promptVersions,
    };
  }

  // No providers configured at all -> fall back deterministically
  const availableProviders = params.gateway.resolveProviders();
  if (availableProviders.length === 0 || (stage1Findings.length === 0 && params.files.length === 0)) {
    return {
      stage1Findings,
      stage3Issues: [],
      findings: params.layer1Candidates,
      promptVersions,
    };
  }

  const fileLineCounts = new Map(params.files.map((f) => [f.path, f.lines]));
  const staticByFingerprint = new Map(params.layer1Candidates.map((c) => [c.fingerprint, c]));
  const allCandidateIssues: PassBOutput['candidate_issues'] = [];
  const packetsById = new Map<string, Stage2LlmContextPacket>();
  const judgedFinalIssues: Stage3FinalReviewedIssue[] = [];
  const judgeKeptNormalized: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> = [];
  const reviewedOrDismissedPacketFps = new Set<string>();

  try {
    // Prepare compact input packets/slices strictly within 3,500 token budget per batch
    const fallbackPackets = buildFallbackPackets({
      findings: stage1Findings,
      files: params.files,
      edges: params.edges,
      symbols: params.symbols,
      repoPatterns,
      targetTool: params.targetTool,
    });

    // Build compact Pass A input (bounded to <= 20 findings & compact slices so Pass A stays fast)
    const topForPassA = [...stage1Findings]
      .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity])
      .slice(0, 18);
    const passASlices = buildCompactInputSlices({
      findings: topForPassA,
      files: params.files,
      edges: params.edges,
      symbols: params.symbols,
      maxTokens: 2400,
    });

    let packetsForPassB: Stage2LlmContextPacket[] = fallbackPackets;

    // ---- PASS A: Triage & Compression (Fast model, temp 0.0) ----
    if (topForPassA.length > 0) {
      try {
        const passAPayload = JSON.stringify({
          stage_1_no_api_finding: topForPassA.map((f) => ({
            ...f,
            code_slice: f.code_slice.slice(0, 320),
          })),
          code_slices: passASlices,
          repo_patterns: repoPatterns,
          target_tool: params.targetTool,
        });

        const passARes = await callWithSchemaGuardrails({
          gateway: params.gateway,
          auditId: params.auditId,
          userId: params.userId,
          tier: 'triage',
          temperature: 0.0,
          system: PASS_A_SYSTEM_PROMPT,
          prompt: passAPayload,
          schema: PassAOutputSchema,
          maxTokens: 2800,
          telemetry: params.telemetry,
          failoverEvents: promptVersions.failover_events,
        });
        promptVersions.pass_a_model = `${passARes.provider}:${passARes.model}`;
        params.telemetry.llmStatus = 'live';

        if (passARes.data.packets.length > 0) {
          // Enforce hard 3500 token cap + code slice hydration on every Pass A packet
          packetsForPassB = passARes.data.packets.slice(0, 4).map((pkt) => {
            const hydrated: Stage2LlmContextPacket = {
              packet_id: pkt.packet_id,
              root_cause_label: pkt.root_cause_label,
              priority_tier: pkt.priority_tier,
              token_budget: 3500,
              target_tool: params.targetTool,
              verified_static_findings: pkt.verified_static_findings as unknown as Stage1NoApiFinding[],
              code_slices: pkt.code_slices.filter((s) => s.code.trim().length > 0),
              repo_patterns: pkt.repo_patterns,
            };
            if (hydrated.code_slices.length === 0 && passASlices.length > 0) {
              hydrated.code_slices = passASlices.slice(0, 2);
            }
            while (estimateTokens(hydrated) > MAX_PACKET_TOKENS && hydrated.code_slices.length > 1) {
              hydrated.code_slices.pop();
            }
            return hydrated;
          });
        }
      } catch (err) {
        if (err instanceof TruncatedOutputError) {
          params.telemetry.notes.push('Guardrail 1 triggered on Pass A — falling back cleanly to pre-chunked <=3500-token packets.');
        } else {
          const msg = scrubSecrets(err instanceof Error ? err.message : 'Pass A error');
          params.telemetry.notes.push(`Pass A triage fallback (${msg.slice(0, 100)}).`);
        }
      }
    }

    // ---- PASS B: Logic Review & Fix Prompt Generation (Reasoning model, temp 0.1) ----
    let passBProviderUsed: string | null = null;
    for (const pkt of packetsForPassB.slice(0, 3)) {
      packetsById.set(pkt.packet_id, pkt);
      for (const sf of pkt.verified_static_findings) {
        if (typeof sf.fingerprint === 'string') reviewedOrDismissedPacketFps.add(sf.fingerprint);
      }
      try {
        const bRes = await callPassBWithTruncationSplit({
          gateway: params.gateway,
          auditId: params.auditId,
          userId: params.userId,
          packet: pkt,
          telemetry: params.telemetry,
          failoverEvents: promptVersions.failover_events,
        });
        passBProviderUsed = bRes.provider;
        promptVersions.pass_b_model = `${bRes.provider}:${bRes.model}`;
        params.telemetry.llmStatus = 'live';

        for (const out of bRes.outputs) {
          packetsById.set(out.packet_id, pkt);
          for (const dis of out.dismissed_static_findings) {
            reviewedOrDismissedPacketFps.add(dis.fingerprint);
          }
          // ---- PASS C: Cross-Family Hallucination Judge & Verifier (temp 0.0) ----
          if (out.candidate_issues.length === 0) continue;

          allCandidateIssues.push(...out.candidate_issues);
          const judgePrompt = JSON.stringify({
            stage_2_llm_context_packet: pkt,
            candidate_issues: out.candidate_issues,
          });

          const cRes = await callWithSchemaGuardrails({
            gateway: params.gateway,
            auditId: params.auditId,
            userId: params.userId,
            tier: 'judge',
            temperature: 0.0,
            system: PASS_C_SYSTEM_PROMPT,
            prompt: judgePrompt,
            schema: PassCOutputSchema,
            maxTokens: 2800,
            avoidProvider: passBProviderUsed,
            telemetry: params.telemetry,
            failoverEvents: promptVersions.failover_events,
          });
          promptVersions.pass_c_model = `${cRes.provider}:${cRes.model}`;

          // Programmatic enforcement of Judge policy + Guardrail 3 (Hard Grounding Check)
          const candById = new Map(out.candidate_issues.map((c) => [c.id, c]));
          const judgmentByCandId = new Map(cRes.data.judgments.map((j) => [j.candidate_id, j]));
          const droppedLocOrTitle = new Set<string>();
          for (const j of cRes.data.judgments) {
            if (
              j.verdict === 'DROP' ||
              !j.checks.citation_exact ||
              !j.checks.evidence_grounded ||
              !j.checks.non_duplicate
            ) {
              const c = candById.get(j.candidate_id);
              if (c) {
                droppedLocOrTitle.add(c.location.trim());
                droppedLocOrTitle.add(c.title.trim().toLowerCase());
              }
            }
          }

          for (const issue of cRes.data.stage_3_final_reviewed_issues) {
            if (
              droppedLocOrTitle.has(issue.location.trim()) ||
              droppedLocOrTitle.has(issue.title.trim().toLowerCase())
            ) {
              continue;
            }
            const loc = parseIssueLocation(issue.location);
            const matchingCand = [...candById.values()].find(
              (c) => c.title === issue.title || c.location === issue.location,
            );
            const matchingJudgment = matchingCand ? judgmentByCandId.get(matchingCand.id) : undefined;
            const sourceFps = matchingCand?.source_fingerprints ?? [];
            const isLlmOnly = issue.verified_by === 'llm_judge' && sourceFps.length === 0;

            // Enforce verdict != DROP and judgment checks in server code
            if (
              matchingJudgment &&
              (matchingJudgment.verdict === 'DROP' ||
                !matchingJudgment.checks.citation_exact ||
                !matchingJudgment.checks.evidence_grounded ||
                !matchingJudgment.checks.non_duplicate)
            ) {
              continue;
            }

            // Enforce >= 0.75 confidence threshold + exact file:line citation on LLM-only logic findings
            if (isLlmOnly && (issue.confidence < 0.75 || !loc)) {
              const driftMsg = `Dropped low-confidence (${issue.confidence}) or un-cited LLM issue "${issue.title}"`;
              promptVersions.judge_drift_alerts.push(driftMsg);
              safeLog('warn', `judge-drift alert: ${driftMsg}`, { auditId: params.auditId });
              continue;
            }

            // GUARDRAIL 3: Hard Grounding Check against real file tree & exact line bounds
            const isUrlLoc = Boolean(params.targetWebUrl && loc && /^https?:\/\//i.test(loc.filePath));
            const maxLines = loc ? fileLineCounts.get(loc.filePath) : undefined;
            if (!loc || (!isUrlLoc && (maxLines === undefined || loc.startLine > maxLines))) {
              const driftMsg = `Stripped ungrounded location "${issue.location}" (not present or line out of bounds in audit tree)`;
              promptVersions.judge_drift_alerts.push(driftMsg);
              safeLog('warn', `judge-drift alert: ${driftMsg}`, { auditId: params.auditId });
              continue;
            }

            const adjustedSev =
              matchingJudgment?.verdict === 'DOWNGRADE' && matchingJudgment.adjusted_severity
                ? matchingJudgment.adjusted_severity
                : issue.severity;

            const safeIssue: Stage3FinalReviewedIssue = {
              ...issue,
              severity: adjustedSev,
              location: isUrlLoc ? loc.filePath : `${loc.filePath}:${loc.startLine}-${Math.min(maxLines ?? loc.endLine, loc.endLine)}`,
              status: 'UNRESOLVED',
            };
            judgedFinalIssues.push(safeIssue);

            // Convert back into UI/DB NormalizedFinding preserving all tool prompts, blast radius, and code hunks
            const baseStatic = sourceFps.map((fp) => staticByFingerprint.get(fp)).find(Boolean);
            const fp =
              baseStatic?.fingerprint ??
              computeFindingFingerprint({
                ruleId: 'hybrid-llm-logic',
                file: loc.filePath,
                snippet: safeIssue.title,
              });

            const candidateNorm: Omit<NormalizedFinding, 'rank' | 'verificationStatus'> = {
              id: baseStatic?.id ?? `hbd-${fp}`,
              fingerprint: fp,
              suppressionHash: baseStatic?.suppressionHash,
              ruleId: baseStatic?.ruleId ?? 'hybrid-llm-logic',
              severity: adjustedSev,
              confidence: safeIssue.confidence,
              category: baseStatic?.category ?? 'Logic & Auth',
              title: safeIssue.title,
              summary: safeIssue.plain_english_risk,
              file: loc.filePath,
              line: loc.startLine,
              symbol: baseStatic?.symbol,
              symbolSignature: baseStatic?.symbolSignature,
              snippet: baseStatic?.snippet ?? safeIssue.evidence_proof.slice(0, 140),
              evidence: safeIssue.evidence_proof,
              codeContext: baseStatic?.codeContext ?? [],
              sourceStage: baseStatic?.sourceStage ?? 'stage4_ai_triage',
              fixEstimateUsd:
                baseStatic?.fixEstimateUsd ??
                (adjustedSev === 'CRITICAL' ? 140 : adjustedSev === 'HIGH' ? 95 : 65),
              fixPrompt: safeIssue.fix_prompt,
              toolPrompts: {} as NormalizedFinding['toolPrompts'],
              blastRadiusCount: baseStatic?.blastRadiusCount ?? safeIssue.blast_radius_files.length,
              blastRadiusFiles:
                safeIssue.blast_radius_files.length > 0
                  ? safeIssue.blast_radius_files
                  : (baseStatic?.blastRadiusFiles ?? []),
              findingRiskScore: baseStatic?.findingRiskScore,
              semanticStack: baseStatic?.semanticStack,
              reachability: baseStatic?.reachability,
              entryPoints: baseStatic?.entryPoints,
              isAiSlop: baseStatic?.isAiSlop,
            };
            const builtPrompts = buildToolPromptsForFinding(candidateNorm);
            builtPrompts[params.targetTool] = {
              ...builtPrompts[params.targetTool],
              prompt: `${safeIssue.fix_prompt}\n\nVerification Check: ${safeIssue.verification_check}`,
              verificationCommand: safeIssue.verification_check,
            };
            candidateNorm.toolPrompts = builtPrompts;
            judgeKeptNormalized.push(candidateNorm);
          }
        }
      } catch (err) {
        for (const sf of pkt.verified_static_findings) {
          if (typeof sf.fingerprint === 'string') reviewedOrDismissedPacketFps.delete(sf.fingerprint);
        }
        const msg = scrubSecrets(err instanceof Error ? err.message : 'Pass B/C failed');
        params.telemetry.notes.push(`Pass B/C packet ${pkt.packet_id} fell back (${msg.slice(0, 120)}).`);
      }
    }
  } catch (err) {
    const msg = scrubSecrets(err instanceof Error ? err.message : 'Hybrid LLM pipeline failed');
    if (params.telemetry.llmStatus !== 'live') params.telemetry.llmStatus = 'fallback_error';
    params.telemetry.notes.push(`Layer 2 AI pipeline fell back to Layer 1 findings (${msg.slice(0, 120)}).`);
  }

  // Merge: keep Pass C verified issues PLUS any un-reviewed overflow Layer 1 findings outside reviewed/dismissed packets
  const seenIds = new Set<string>();
  const reviewedFingerprints = new Set<string>();
  const combined: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> = [];
  for (const item of judgeKeptNormalized) {
    if (seenIds.has(item.id)) continue;
    seenIds.add(item.id);
    reviewedFingerprints.add(item.fingerprint);
    combined.push(item);
  }
  const handledFps = new Set([...reviewedFingerprints]);
  // If Layer 2 actually produced judged output, respect dismissals within reviewed packets; otherwise keep Layer 1 fallback
  const layer2Succeeded = judgeKeptNormalized.length > 0 || promptVersions.pass_c_model !== null;
  for (const cand of params.layer1Candidates) {
    if (handledFps.has(cand.fingerprint)) continue;
    if (layer2Succeeded && reviewedOrDismissedPacketFps.has(cand.fingerprint)) continue;
    if (seenIds.has(cand.id)) continue;
    seenIds.add(cand.id);
    combined.push(cand);
  }

  // Re-sort strictly by severity (CRITICAL -> LOW) then confidence descending
  judgedFinalIssues.sort((a, b) => {
    const sev = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sev !== 0) return sev;
    return b.confidence - a.confidence;
  });
  const rankedStage3: Stage3FinalReviewedIssue[] = judgedFinalIssues.map((iss, idx) => ({
    ...iss,
    id: `iss_${String(idx + 1).padStart(3, '0')}`,
    rank: idx + 1,
    status: 'UNRESOLVED',
  }));

  if (promptVersions.failover_events.length > 0) {
    params.telemetry.notes.push(...promptVersions.failover_events.slice(0, 3));
  }

  return {
    stage1Findings,
    stage3Issues: rankedStage3,
    findings: combined,
    promptVersions,
  };
}
