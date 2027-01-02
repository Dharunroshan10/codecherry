import crypto from 'node:crypto';
import { isAdminUser } from '../billing/razorpayService.ts';
import { defaultWalletStore } from '../billing/walletStore.ts';
import { searchHybrid } from '../stage2/indexStore.ts';
import {
  callRoutedLlmWithFailover,
  detectLlmConfig,
  resolveAllLlmProviders,
  type RoutedChatTurn,
} from '../stage4/llmRouter.ts';
import {
  DailyBudgetCircuitOpenError,
  InsufficientCreditsError,
  isMasterGeminiConfigured,
  PrepayExhaustedError,
  RateLimitExceededError,
  runMeteredChatStream,
} from '../../src/lib/ai/metered-gateway.ts';
import type { AuditDatabase } from '../storage/database.ts';
import type { AuditReport, ChatCitation, ChatResponse, CodeChunk } from '../types.ts';

export interface ChatHistoryTurn {
  role: 'user' | 'assistant';
  content: string;
}

function extractMentionedFilePaths(question: string): string[] {
  const re =
    /(?:^|[\s"'`(])((?:[a-zA-Z0-9_.-]+\/)+[a-zA-Z0-9_.-]+\.[a-zA-Z0-9]{1,8}|[a-zA-Z0-9_-]+\.(?:ts|tsx|js|jsx|py|sql|env|json|yaml|yml|go|php))\b/g;
  const matches = new Set<string>();
  let m: RegExpExecArray | null;
  while ((m = re.exec(question)) !== null) {
    matches.add(m[1].replace(/\\/g, '/'));
  }
  return [...matches];
}

const CHAT_STOP_WORDS = new Set([
  'the', 'and', 'for', 'are', 'but', 'not', 'you', 'all', 'can', 'had', 'her', 'was', 'one',
  'our', 'out', 'has', 'his', 'how', 'man', 'new', 'now', 'old', 'see', 'two', 'way', 'who',
  'did', 'get', 'let', 'put', 'say', 'she', 'too', 'use', 'why', 'what', 'when', 'where',
  'which', 'will', 'with', 'this', 'that', 'from', 'have', 'been', 'does', 'into', 'just',
  'like', 'more', 'some', 'than', 'them', 'then', 'they', 'very', 'about', 'after', 'could',
  'should', 'would', 'there', 'their', 'these', 'those', 'happen', 'happens', 'happened',
  'explain', 'show', 'tell', 'give', 'make', 'please', 'fix', 'first', 'still', 'also',
  'your', 'code', 'issue', 'issues', 'error', 'errors', 'finding', 'findings',
]);

function scoreChunksInMemory(
  chunks: CodeChunk[],
  question: string,
  topK = 6,
): Array<{ chunk: CodeChunk; score: number }> {
  if (chunks.length === 0) return [];
  const terms = [
    ...new Set(
      question
        .toLowerCase()
        .split(/[^a-z0-9_.-]+/)
        .filter((t) => t.length >= 3 && !CHAT_STOP_WORDS.has(t)),
    ),
  ];
  if (terms.length === 0) {
    return [];
  }

  const scored = chunks.map((chunk) => {
    const hay = `${chunk.file} ${chunk.symbolName ?? ''} ${chunk.content}`.toLowerCase();
    let score = 0;
    for (const term of terms) {
      if (chunk.file.toLowerCase().includes(term)) score += 3;
      if ((chunk.symbolName ?? '').toLowerCase().includes(term)) score += 2.5;
      if (hay.includes(term)) score += 1;
    }
    return { chunk, score };
  });

  scored.sort((a, b) => b.score - a.score);
  return scored.filter((s) => s.score >= 2).slice(0, topK);
}

function normalizeConversationTurns(
  history: ChatHistoryTurn[] | undefined,
  question: string,
): RoutedChatTurn[] {
  const cleanQuestion = question.trim();
  const prior: RoutedChatTurn[] = [];

  for (const item of (history ?? []).slice(-12)) {
    const text = (item.content ?? '').trim();
    if (!text) continue;
    const role: 'user' | 'assistant' = item.role === 'assistant' ? 'assistant' : 'user';
    prior.push({ role, content: text.slice(0, 2600) });
  }

  // Drop duplicate trailing user turn if frontend already appended the current question
  if (
    prior.length > 0 &&
    prior[prior.length - 1].role === 'user' &&
    prior[prior.length - 1].content === cleanQuestion
  ) {
    prior.pop();
  }

  // Gemini multi-turn requires first turn to be 'user' and consecutive same-role turns merged
  const normalized: RoutedChatTurn[] = [];
  for (const turn of [...prior, { role: 'user' as const, content: cleanQuestion }]) {
    if (normalized.length === 0 && turn.role !== 'user') continue;
    const prev = normalized[normalized.length - 1];
    if (prev && prev.role === turn.role) {
      prev.content = `${prev.content}\n\n${turn.content}`;
    } else {
      normalized.push({ ...turn });
    }
  }

  return normalized.length > 0 ? normalized : [{ role: 'user', content: cleanQuestion }];
}

function buildGeneralSystemPrompt(): string {
  return [
    'You are CodeCherry — a senior software architect and application security engineer.',
    '',
    'STYLE & STRUCTURE:',
    '1. Answer directly and concisely. Never use filler openers ("Ah, let\'s break down...", "As a principal engineer...") or mention any other brand name.',
    '2. Keep responses clean and scannable: lead with a 1-sentence direct answer, use concise `###` headings and short bullet points, avoid horizontal rules (`---`) unless genuinely separating major sections, and put code snippets inside fenced blocks with a language tag.',
    '3. Generalize naturally across any topic: security, architecture, debugging, code writing, deployment, or performance.',
    '4. Strictly match the user’s language: if they write in English, reply strictly in English (zero unsolicited Tamil/Tanglish phrases). If they write in Tamil or Tanglish, reply in natural Tamil/Tanglish while keeping code and file paths exact.',
    '5. No codebase is attached yet — after answering their question, briefly mention they can attach a folder, GitHub repo, or URL if they want a live audit.',
  ].join('\n');
}

function buildAuditSystemPrompt(params: {
  report: AuditReport;
  hits: Array<{ chunk: CodeChunk; score: number }>;
  unseenFilesRefused: string[];
}): string {
  const { report, hits, unseenFilesRefused } = params;
  const overview = report.architectureOverview;

  const findingsContext = report.findings.slice(0, 14).map((f) => {
    const codeLines =
      f.codeContext && f.codeContext.length > 0
        ? f.codeContext.map((c) => `${c.line}${c.highlight ? '>' : ':'} ${c.text}`).join('\n')
        : `${f.line}> ${f.snippet || f.evidence}`;
    return [
      `### Finding #${f.rank} [${f.severity}] — ${f.title}`,
      `- File: ${f.file}:${f.line} | Rule: ${f.ruleId} | Category: ${f.category} | Est. fix: $${f.fixEstimateUsd}`,
      `- Summary: ${f.summary}`,
      f.blastRadiusCount ? `- Downstream Blast Radius (${f.blastRadiusCount} files): ${(f.blastRadiusFiles ?? []).slice(0, 6).join(', ')}` : null,
      `- Code excerpt:\n${codeLines}`,
      f.vaccinePatch?.unifiedDiff
        ? `- Verified Vaccine Patch (${f.vaccinePatch.vaccineStatus}):\n${f.vaccinePatch.unifiedDiff.slice(0, 500)}`
        : null,
      `- Base Fix Prompt:\n${f.fixPrompt.slice(0, 550)}`,
    ]
      .filter(Boolean)
      .join('\n');
  });

  const chunksContext = hits.slice(0, 6).map(
    (h) =>
      `### ${h.chunk.file}:${h.chunk.startLine}-${h.chunk.endLine}${h.chunk.symbolName ? ` (${h.chunk.symbolName})` : ''}\n${h.chunk.content.slice(0, 1100)}`,
  );

  const chainsContext = (report.attackChains ?? [])
    .slice(0, 4)
    .map(
      (c) =>
        `- [${c.severity} · Exploitability ${c.exploitabilityScore}/100] ${c.title}: ${c.hops.map((h) => h.label).join(' -> ')}`,
    );

  return [
    'You are CodeCherry — a senior application security engineer and software architect.',
    '',
    'HOW TO RESPOND (STRICT):',
    '1. Start straight with the answer — zero filler intros ("Ah, let\'s break down...", "As a principal security engineer..."), zero robotic menus, and never call yourself Coderabbit or any other brand.',
    '2. Format for effortless reading: concise `###` headings, short crisp bullets (1–2 lines each), fenced code blocks with language tags (```ts, ```sql, ```bash), and avoid horizontal rules (`---`).',
    '3. REASON IN CONTEXT:',
    '   - Inspect the real code snippets, file paths, and project structure below.',
    '   - Clearly separate real production risks from test fixtures or low-risk static patterns.',
    '   - When asked for a fix or combined prompt, return a minimal, conflict-free patch or ready-to-paste AI builder prompt citing exact `file:line` references.',
    '4. LANGUAGE MATCH: Strictly reply in the exact language the user used. English input -> English only (no unsolicited Tamil/Tanglish catchphrases). Tamil/Tanglish input -> natural Tamil/Tanglish while keeping code/paths exact.',
    '5. GROUNDING HONESTY: Cite exact `file:line` references whenever discussing this project’s code. Never invent contents for files not shown in the file tree or chunks.',
    unseenFilesRefused.length > 0
      ? `6. UNINDEXED FILE NOTICE: The user mentioned ${unseenFilesRefused.join(', ')}, which is NOT present in this indexed scan. Explicitly state "I haven't seen ${unseenFilesRefused.join(', ')} in this indexed audit" so you never guess its contents, then still helpfully answer any general engineering part of their question.`
      : null,
    '',
    '=== AUDITED PROJECT CONTEXT ===',
    `Project: ${report.sourceLabel}`,
    `Safety Score: ${report.score}/100 | Merge Risk: ${report.mergeRiskScore ?? 0}/100 | Files Scanned: ${report.filesScanned} (${report.linesScanned} lines)`,
    `Severity Counts: ${report.counts.CRITICAL} Critical, ${report.counts.HIGH} High, ${report.counts.MEDIUM} Medium, ${report.counts.LOW} Low | Est. Total Fix: $${report.totalFixUsd}`,
    overview?.projectSummary ? `Overview: ${overview.projectSummary}` : null,
    overview?.techStack?.length ? `Tech Stack: ${overview.techStack.join(', ')}` : null,
    overview?.fileTree?.length
      ? `Indexed File Tree (${overview.fileTree.length} paths): ${overview.fileTree.slice(0, 90).join(', ')}`
      : null,
    chainsContext.length > 0 ? `\n=== MULTI-HOP ATTACK CHAINS ===\n${chainsContext.join('\n')}` : null,
    findingsContext.length > 0
      ? `\n=== RANKED FINDINGS (${report.findings.length} total) ===\n${findingsContext.join('\n\n')}`
      : '\n=== RANKED FINDINGS ===\n0 security findings flagged.',
    chunksContext.length > 0
      ? `\n=== RELEVANT SOURCE CODE CHUNKS ===\n${chunksContext.join('\n\n')}`
      : null,
  ]
    .filter(Boolean)
    .join('\n');
}

async function runLiveGeneralizedLlmChat(params: {
  userId?: string;
  auditId: string | null;
  idempotencyKey?: string;
  systemPrompt: string;
  turns: RoutedChatTurn[];
  question: string;
  onChunk?: (chunk: string) => void | Promise<void>;
  signal?: AbortSignal;
  _meteredChatRunner?: typeof runMeteredChatStream;
}): Promise<{
  text: string;
  llmStatus: 'live' | 'fallback_no_key' | 'fallback_error';
  model: string | null;
  provider: ChatResponse['provider'];
} | null> {
  const providers = resolveAllLlmProviders();
  const backupProviders = providers.filter(
    (p) => p.provider !== 'gemini' && p.provider !== 'vertex_express',
  );
  const hasGeminiMaster = isMasterGeminiConfigured();
  const adminBypass = params.userId ? isAdminUser(params.userId) : false;
  const shouldMeter = Boolean(
    params._meteredChatRunner ||
      (params.userId && !adminBypass && defaultWalletStore.isReady() && hasGeminiMaster),
  );

  let meteredFailure: unknown = null;
  if (shouldMeter && (params.userId || params._meteredChatRunner)) {
    try {
      const meteredRunner = params._meteredChatRunner ?? runMeteredChatStream;
      const metered = await meteredRunner({
        userId: params.userId || 'test-user',
        auditId: params.auditId,
        idempotencyKey: params.idempotencyKey || `chat:${crypto.randomUUID()}`,
        systemPrompt: params.systemPrompt,
        modelTier: 'reasoning',
        messages: params.turns,
        maxOutputTokens: 2048,
        signal: params.signal,
        onChunk: params.onChunk ?? (() => undefined),
      });
      if (metered.text.trim().length > 0) {
        return {
          text: metered.text.trim(),
          llmStatus: 'live',
          model: metered.model,
          provider: 'gemini',
        };
      }
    } catch (err) {
      // Insufficient user wallet balance or rate-limit guardrails must always block immediately
      if (err instanceof InsufficientCreditsError || err instanceof RateLimitExceededError) {
        throw err;
      }
      if (
        (err instanceof PrepayExhaustedError || err instanceof DailyBudgetCircuitOpenError) &&
        backupProviders.length === 0
      ) {
        throw err;
      }
      meteredFailure = err;
      // Reservation is already released at 0 charge; fail over to NVIDIA / secondary provider!
    }
  }

  const failoverCandidates = meteredFailure && backupProviders.length > 0 ? backupProviders : providers;
  if (failoverCandidates.length > 0) {
    try {
      const { result } = await callRoutedLlmWithFailover({
        tier: 'reasoning',
        providers: failoverCandidates,
        maxTokens: 2048,
        timeoutMs: 28_000,
        temperature: 0.35,
        system: params.systemPrompt,
        prompt: params.question,
        messages: params.turns,
      });
      if (result.text.trim().length > 0) {
        if (params.onChunk) {
          await params.onChunk(result.text.trim());
        }
        return {
          text: result.text.trim(),
          llmStatus: 'live',
          model: result.model,
          provider: result.provider,
        };
      }
    } catch {
      if (meteredFailure instanceof PrepayExhaustedError || meteredFailure instanceof DailyBudgetCircuitOpenError) {
        throw meteredFailure;
      }
      return {
        text: '',
        llmStatus: 'fallback_error',
        model: null,
        provider: null,
      };
    }
  }

  if (meteredFailure instanceof PrepayExhaustedError || meteredFailure instanceof DailyBudgetCircuitOpenError) {
    throw meteredFailure;
  }

  return null;
}

/**
 * Shared grounded & generalized AI chat usable in BOTH Vercel Serverless and local Express.
 * Uses Gemini 2.5 Flash reasoning (with automatic 3.5-flash-lite & NVIDIA failover) + full multi-turn memory.
 */
export async function answerGroundedChatFromReport(params: {
  report: AuditReport | null;
  chunks: CodeChunk[];
  question: string;
  history?: ChatHistoryTurn[];
  userId?: string;
  idempotencyKey?: string;
  onChunk?: (chunk: string) => void | Promise<void>;
  signal?: AbortSignal;
  _meteredChatRunner?: typeof runMeteredChatStream;
}): Promise<ChatResponse> {
  const { report, chunks, question } = params;
  const turns = normalizeConversationTurns(params.history, question);

  if (!report) {
    const systemPrompt = buildGeneralSystemPrompt();
    const live = await runLiveGeneralizedLlmChat({
      userId: params.userId,
      auditId: null,
      idempotencyKey: params.idempotencyKey,
      systemPrompt,
      turns,
      question,
      onChunk: params.onChunk,
      signal: params.signal,
      _meteredChatRunner: params._meteredChatRunner,
    });

    if (live && live.text) {
      return {
        answer: live.text,
        citations: [],
        grounded: true,
        unseenFilesRefused: [],
        llmStatus: 'live',
        model: live.model,
        provider: live.provider,
      };
    }

    return {
      answer:
        'Upload a code folder, attach files, paste a public GitHub repo URL (like `https://github.com/owner/repo`), or paste a web link first — I’ll analyze the file structure, rank every issue, and answer questions grounded in your code.',
      citations: [],
      grounded: false,
      unseenFilesRefused: [],
      llmStatus: live?.llmStatus ?? 'fallback_no_key',
    };
  }

  const knownFiles = new Set<string>();
  for (const p of report.architectureOverview?.fileTree ?? []) knownFiles.add(p);
  for (const c of chunks) knownFiles.add(c.file);
  for (const f of report.findings) knownFiles.add(f.file);

  const mentioned = extractMentionedFilePaths(question);
  const unseenFilesRefused = mentioned.filter((p) => {
    if (knownFiles.size === 0) return false;
    if (knownFiles.has(p)) return false;
    const lower = p.toLowerCase();
    for (const known of knownFiles) {
      if (known.toLowerCase().endsWith(lower)) return false;
    }
    return true;
  });

  // When offline / zero LLM keys configured (unit-test & air-gapped deterministic mode), return exact unseen refusal
  const llmConfigured = isMasterGeminiConfigured() || resolveAllLlmProviders().length > 0;
  if (unseenFilesRefused.length > 0 && !llmConfigured) {
    return {
      answer: `I haven't seen **${unseenFilesRefused.join(', ')}** in this indexed audit (${report.sourceLabel} · ${report.filesScanned} files scanned), so I won't guess what's inside it. Ask about an indexed file or re-run the scan with that file included.`,
      citations: [],
      grounded: true,
      unseenFilesRefused,
      llmStatus: detectLlmConfig().provider === 'none' ? 'fallback_no_key' : 'live',
    };
  }

  const hits = scoreChunksInMemory(chunks, question, 6);
  const citations: ChatCitation[] =
    unseenFilesRefused.length > 0
      ? []
      : hits.map((h) => ({
          file: h.chunk.file,
          startLine: h.chunk.startLine,
          endLine: h.chunk.endLine,
          symbolName: h.chunk.symbolName,
          score: h.score,
        }));

  const systemPrompt = buildAuditSystemPrompt({
    report,
    hits,
    unseenFilesRefused,
  });

  const live = await runLiveGeneralizedLlmChat({
    userId: params.userId,
    auditId: report.id ?? null,
    idempotencyKey: params.idempotencyKey,
    systemPrompt,
    turns,
    question,
    onChunk: params.onChunk,
    signal: params.signal,
    _meteredChatRunner: params._meteredChatRunner,
  });

  if (live && live.text) {
    const finalAnswer =
      unseenFilesRefused.length > 0 && !live.text.toLowerCase().includes("haven't seen")
        ? `*(Note: I haven't seen **${unseenFilesRefused.join(', ')}** in this indexed audit of ${report.sourceLabel}.)*\n\n${live.text}`
        : live.text;

    return {
      answer: finalAnswer,
      citations,
      grounded: true,
      unseenFilesRefused,
      llmStatus: 'live',
      model: live.model,
      provider: live.provider,
    };
  }

  if (unseenFilesRefused.length > 0) {
    return {
      answer: `I haven't seen **${unseenFilesRefused.join(', ')}** in this indexed audit (${report.sourceLabel} · ${report.filesScanned} files scanned), so I won't guess what's inside it. Ask about an indexed file or re-run the scan with that file included.`,
      citations: [],
      grounded: true,
      unseenFilesRefused,
      llmStatus: live?.llmStatus ?? 'fallback_no_key',
    };
  }

  // Deterministic offline fallback (only when NO LLM API key is configured)
  const relevantFindings = report.findings.slice(0, 5);
  const lines: string[] = [];
  if (report.architectureOverview?.projectSummary) {
    lines.push(report.architectureOverview.projectSummary);
  }
  if (relevantFindings.length > 0) {
    lines.push(
      `Based on **${report.sourceLabel}** (score **${report.score}/100**, ${report.filesScanned} files scanned):`,
    );
    for (const f of relevantFindings) {
      lines.push(
        `- **#${f.rank} [${f.severity}] ${f.title}** — \`${f.file}:${f.line}\` (${f.verificationStatus})\n  ${f.summary}`,
      );
    }
  } else {
    lines.push(
      `No flagged security issues matched your question in **${report.sourceLabel}** (${report.filesScanned} files scanned, score **${report.score}/100**).`,
    );
  }

  if (citations.length > 0) {
    lines.push('');
    lines.push('**Grounded code references:**');
    for (const c of citations.slice(0, 4)) {
      lines.push(
        `- \`${c.file}:${c.startLine}-${c.endLine}\`${c.symbolName ? ` (${c.symbolName})` : ''}`,
      );
    }
  }

  return {
    answer: lines.join('\n\n'),
    citations,
    grounded: true,
    unseenFilesRefused: [],
    llmStatus: live?.llmStatus ?? 'fallback_no_key',
  };
}

export async function answerGroundedQuestion(params: {
  db: AuditDatabase;
  auditId: string;
  question: string;
  history?: ChatHistoryTurn[];
}): Promise<ChatResponse> {
  const report = params.db.getReport(params.auditId);
  if (!report) {
    return answerGroundedChatFromReport({
      report: null,
      chunks: [],
      question: params.question,
      history: params.history,
    });
  }

  const hits = searchHybrid(params.db, report.repoId, report.commitSha, params.question, 6);
  const chunks = hits.map((h) => h.chunk);
  return answerGroundedChatFromReport({
    report,
    chunks,
    question: params.question,
    history: params.history,
  });
}
