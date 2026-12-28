import { searchHybrid } from '../stage2/indexStore.ts';
import { callRoutedLlm, detectLlmConfig } from '../stage4/llmRouter.ts';
import type { AuditDatabase } from '../storage/database.ts';
import type { ChatCitation, ChatResponse } from '../types.ts';

function extractMentionedFilePaths(question: string): string[] {
  const re = /(?:^|[\s"'`(])((?:[a-zA-Z0-9_.-]+\/)+[a-zA-Z0-9_.-]+\.[a-zA-Z0-9]{1,8}|[a-zA-Z0-9_-]+\.(?:ts|tsx|js|jsx|py|sql|env|json|yaml|yml|go|php))\b/g;
  const matches = new Set<string>();
  let m: RegExpExecArray | null;
  while ((m = re.exec(question)) !== null) {
    matches.add(m[1].replace(/\\/g, '/'));
  }
  return [...matches];
}

export async function answerGroundedQuestion(params: {
  db: AuditDatabase;
  auditId: string;
  question: string;
}): Promise<ChatResponse> {
  const report = params.db.getReport(params.auditId);
  if (!report) {
    return {
      answer: 'I could not find that audit run in storage. Start a scan first so I can cite real files and findings.',
      citations: [],
      grounded: false,
      unseenFilesRefused: [],
      llmStatus: 'fallback_no_key',
    };
  }

  const indexedFiles = params.db.getIndexedFiles(report.repoId, report.commitSha);
  const mentioned = extractMentionedFilePaths(params.question);
  const unseenFilesRefused = mentioned.filter((path) => {
    if (indexedFiles.size === 0) return false;
    if (indexedFiles.has(path)) return false;
    const lower = path.toLowerCase();
    for (const known of indexedFiles) {
      if (known.toLowerCase().endsWith(lower)) return false;
    }
    return true;
  });

  // Strict grounding: refuse ungrounded claims about unseen files
  if (unseenFilesRefused.length > 0) {
    return {
      answer: `I haven't seen **${unseenFilesRefused.join(', ')}** in this indexed audit (${report.sourceLabel} · ${report.filesScanned} files scanned), so I won't guess what's inside it. Ask about an indexed file or re-run the scan with that file included.`,
      citations: [],
      grounded: true,
      unseenFilesRefused,
      llmStatus: detectLlmConfig().provider === 'none' ? 'fallback_no_key' : 'live',
    };
  }

  const hits = searchHybrid(params.db, report.repoId, report.commitSha, params.question, 6);
  const citations: ChatCitation[] = hits.map((h) => ({
    file: h.chunk.file,
    startLine: h.chunk.startLine,
    endLine: h.chunk.endLine,
    symbolName: h.chunk.symbolName,
    score: h.score,
  }));

  const qLower = params.question.toLowerCase();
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
    matchedFindings.length > 0 ? matchedFindings.slice(0, 4) : report.findings.slice(0, 4);

  const llmConfig = detectLlmConfig();
  if (llmConfig.provider !== 'none') {
    try {
      const res = await callRoutedLlm({
        tier: 'fast',
        config: llmConfig,
        maxTokens: 750,
        timeoutMs: 12_000,
        system:
          'You are Secondread, a grounded application security assistant for non-technical founders. Answer strictly using the provided findings and AST code chunks. Every factual claim must cite exact `file:line`. If the answer is not in the provided context, say so clearly and refuse to guess.',
        prompt: JSON.stringify({
          question: params.question,
          repo: report.sourceLabel,
          score: report.score,
          findings: relevantFindings.map((f) => ({
            rank: f.rank,
            severity: f.severity,
            title: f.title,
            file: f.file,
            line: f.line,
            summary: f.summary,
            evidence: f.evidence,
            verificationStatus: f.verificationStatus,
          })),
          codeChunks: hits.slice(0, 5).map((h) => ({
            file: h.chunk.file,
            lines: `${h.chunk.startLine}-${h.chunk.endLine}`,
            symbol: h.chunk.symbolName,
            content: h.chunk.content.slice(0, 900),
          })),
        }),
      });

      return {
        answer: res.text.trim(),
        citations,
        grounded: true,
        unseenFilesRefused: [],
        llmStatus: 'live',
      };
    } catch {
      // fall through to deterministic grounded answer
    }
  }

  // Deterministic grounded reply with mandatory file:line citations
  const lines: string[] = [];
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
    llmStatus: llmConfig.provider === 'none' ? 'fallback_no_key' : 'fallback_error',
  };
}
