import crypto from 'node:crypto';
import { defaultWalletStore } from '../billing/walletStore.ts';
import { searchHybrid } from '../stage2/indexStore.ts';
import {
  callRoutedLlmWithFailover,
  detectLlmConfig,
  resolveAllLlmProviders,
} from '../stage4/llmRouter.ts';
import {
  isMasterGeminiConfigured,
  runMeteredChatStream,
} from '../../src/lib/ai/metered-gateway.ts';
import type { AuditDatabase } from '../storage/database.ts';
import type { AuditReport, ChatCitation, ChatResponse, CodeChunk } from '../types.ts';

function extractMentionedFilePaths(question: string): string[] {
  const re = /(?:^|[\s"'`(])((?:[a-zA-Z0-9_.-]+\/)+[a-zA-Z0-9_.-]+\.[a-zA-Z0-9]{1,8}|[a-zA-Z0-9_-]+\.(?:ts|tsx|js|jsx|py|sql|env|json|yaml|yml|go|php))\b/g;
  const matches = new Set<string>();
  let m: RegExpExecArray | null;
  while ((m = re.exec(question)) !== null) {
    matches.add(m[1].replace(/\\/g, '/'));
  }
  return [...matches];
}

function scoreChunksInMemory(
  chunks: CodeChunk[],
  question: string,
  topK = 6,
): Array<{ chunk: CodeChunk; score: number }> {
  if (chunks.length === 0) return [];
  const terms = [...new Set(question.toLowerCase().split(/[^a-z0-9_.-]+/).filter((t) => t.length >= 2))];
  if (terms.length === 0) {
    return chunks.slice(0, topK).map((chunk) => ({ chunk, score: 0.5 }));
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
  return scored.filter((s) => s.score > 0).slice(0, topK);
}

/**
 * Shared grounded AI chat usable in BOTH Vercel Serverless (Postgres chunks) and local Express (SQLite index).
 * Always uses Gemini primary -> NVIDIA failover and grounds every claim in the real fileTree, findings, and code chunks.
 */
export async function answerGroundedChatFromReport(params: {
  report: AuditReport | null;
  chunks: CodeChunk[];
  question: string;
  userId?: string;
  idempotencyKey?: string;
  onChunk?: (chunk: string) => void | Promise<void>;
  signal?: AbortSignal;
}): Promise<ChatResponse> {
  const { report, chunks, question } = params;
  const shouldMeter = Boolean(
    params.userId && defaultWalletStore.isReady() && isMasterGeminiConfigured(),
  );

  if (!report) {
    if (shouldMeter && params.userId) {
      const metered = await runMeteredChatStream({
        userId: params.userId,
        auditId: null,
        idempotencyKey: params.idempotencyKey || `chat:${crypto.randomUUID()}`,
        systemPrompt:
          'You are CodeCherry, a crisp, helpful application security assistant for founders and developers. Answer general security questions clearly in plain English and invite the user to paste a GitHub repo URL, web link, or upload a code folder for a file-by-file audit.',
        messages: [{ role: 'user', content: question }],
        maxOutputTokens: 600,
        signal: params.signal,
        onChunk: params.onChunk ?? (() => undefined),
      });
      return {
        answer: metered.text.trim(),
        citations: [],
        grounded: true,
        unseenFilesRefused: [],
        llmStatus: 'live',
        model: metered.model,
        provider: 'gemini',
      };
    }

    const providers = resolveAllLlmProviders();
    if (providers.length > 0) {
      try {
        const { result } = await callRoutedLlmWithFailover({
          tier: 'fast',
          providers,
          maxTokens: 600,
          timeoutMs: 14_000,
          temperature: 0.2,
          system:
            'You are CodeCherry, a crisp, helpful application security assistant for founders and developers. Answer general security questions clearly in plain English and invite the user to paste a GitHub repo URL, web link, or upload a code folder for a file-by-file audit.',
          prompt: question,
        });
        return {
          answer: result.text.trim(),
          citations: [],
          grounded: true,
          unseenFilesRefused: [],
          llmStatus: 'live',
          model: result.model,
          provider: result.provider,
        };
      } catch {
        // Fall through to static hint
      }
    }
    return {
      answer:
        'Upload a code folder, attach files, paste a public GitHub repo URL (like `https://github.com/owner/repo`), or paste a web link first — I’ll analyze the file structure, rank every issue, and answer questions grounded in your code.',
      citations: [],
      grounded: false,
      unseenFilesRefused: [],
      llmStatus: providers.length === 0 ? 'fallback_no_key' : 'fallback_error',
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

  if (unseenFilesRefused.length > 0) {
    return {
      answer: `I haven't seen **${unseenFilesRefused.join(', ')}** in this indexed audit (${report.sourceLabel} · ${report.filesScanned} files scanned), so I won't guess what's inside it. Ask about an indexed file or re-run the scan with that file included.`,
      citations: [],
      grounded: true,
      unseenFilesRefused,
      llmStatus: detectLlmConfig().provider === 'none' ? 'fallback_no_key' : 'live',
    };
  }

  const hits = scoreChunksInMemory(chunks, question, 6);
  const citations: ChatCitation[] = hits.map((h) => ({
    file: h.chunk.file,
    startLine: h.chunk.startLine,
    endLine: h.chunk.endLine,
    symbolName: h.chunk.symbolName,
    score: h.score,
  }));

  const qLower = question.toLowerCase();
  const matchedFindings = report.findings.filter((f) => {
    const rankMatch = qLower.match(/#(\d+)/);
    if (rankMatch && f.rank === Number(rankMatch[1])) return true;
    return (
      f.file.toLowerCase().includes(qLower.trim()) ||
      qLower.includes(f.category.toLowerCase()) ||
      qLower.includes(f.ruleId.toLowerCase())
    );
  });

  const relevantFindings =
    matchedFindings.length > 0 ? matchedFindings.slice(0, 5) : report.findings.slice(0, 5);

  const systemPrompt =
    'You are CodeCherry, a grounded AI application security engineer and code architect. Answer the user question thoroughly and directly using the provided architecture overview, file tree, ranked findings, and code chunks. Cite exact `file:line` paths whenever referencing code. If a user asks about something not present in the context, state clearly what is visible and do not fabricate unseen files.';

  const groundedPrompt = JSON.stringify({
    question,
    repo: report.sourceLabel,
    score: report.score,
    mergeRiskScore: report.mergeRiskScore,
    filesScanned: report.filesScanned,
    architectureOverview: report.architectureOverview ?? null,
    findings: relevantFindings.map((f) => ({
      rank: f.rank,
      severity: f.severity,
      title: f.title,
      file: f.file,
      line: f.line,
      summary: f.summary,
      evidence: f.evidence,
      fixEstimateUsd: f.fixEstimateUsd,
      fixPrompt: f.fixPrompt.slice(0, 600),
    })),
    codeChunks: hits.slice(0, 5).map((h) => ({
      file: h.chunk.file,
      lines: `${h.chunk.startLine}-${h.chunk.endLine}`,
      symbol: h.chunk.symbolName,
      content: h.chunk.content.slice(0, 950),
    })),
  });

  if (shouldMeter && params.userId) {
    const metered = await runMeteredChatStream({
      userId: params.userId,
      auditId: report.id ?? null,
      idempotencyKey: params.idempotencyKey || `chat:${crypto.randomUUID()}`,
      systemPrompt,
      messages: [{ role: 'user', content: groundedPrompt }],
      maxOutputTokens: 900,
      signal: params.signal,
      onChunk: params.onChunk ?? (() => undefined),
    });

    return {
      answer: metered.text.trim(),
      citations,
      grounded: true,
      unseenFilesRefused: [],
      llmStatus: 'live',
      model: metered.model,
      provider: 'gemini',
    };
  }

  const providers = resolveAllLlmProviders();
  if (providers.length > 0) {
    try {
      const { result } = await callRoutedLlmWithFailover({
        tier: 'fast',
        providers,
        maxTokens: 900,
        timeoutMs: 18_000,
        temperature: 0.15,
        system: systemPrompt,
        prompt: groundedPrompt,
      });

      return {
        answer: result.text.trim(),
        citations,
        grounded: true,
        unseenFilesRefused: [],
        llmStatus: 'live',
        model: result.model,
        provider: result.provider,
      };
    } catch {
      // Fall through to deterministic grounded answer
    }
  }

  // Deterministic grounded reply with mandatory file:line citations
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
    llmStatus: providers.length === 0 ? 'fallback_no_key' : 'fallback_error',
  };
}

export async function answerGroundedQuestion(params: {
  db: AuditDatabase;
  auditId: string;
  question: string;
}): Promise<ChatResponse> {
  const report = params.db.getReport(params.auditId);
  if (!report) {
    return answerGroundedChatFromReport({ report: null, chunks: [], question: params.question });
  }

  const hits = searchHybrid(params.db, report.repoId, report.commitSha, params.question, 6);
  const chunks = hits.map((h) => h.chunk);
  return answerGroundedChatFromReport({
    report,
    chunks,
    question: params.question,
  });
}
