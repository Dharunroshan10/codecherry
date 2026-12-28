import { buildAllPromptsText } from './scanner';
import type { ChatMessage, ScanSummary, SecurityFinding } from '../types/audit';

export function buildScanAssistantMessage(scan: ScanSummary): ChatMessage {
  const issueCount = scan.findings.length;
  const parts: string[] = [];

  if (scan.architectureOverview?.projectSummary) {
    parts.push(scan.architectureOverview.projectSummary);
  }

  if (issueCount === 0) {
    parts.push(
      `I scanned **${scan.sourceLabel}** (${scan.filesScanned} file${scan.filesScanned === 1 ? '' : 's'}, ${scan.linesScanned.toLocaleString()} lines) and didn't flag any common exposures. Baseline score: **${scan.score}/100**.`,
    );
  } else {
    const top = scan.findings[0];
    parts.push(
      `Ranked **${issueCount} issue${issueCount === 1 ? '' : 's'}** across **${scan.filesScanned} file${scan.filesScanned === 1 ? '' : 's'}** (${scan.linesScanned.toLocaleString()} lines). Start with **#${top.rank}: ${top.title}** in \`${top.file}\` — every card below includes a copy-ready fix prompt.`,
    );
  }

  if (scan.llmTelemetry?.llmStatus === 'live') {
    parts.push(
      `*Analyzed live by \`${scan.llmTelemetry.reasoningModel || scan.llmTelemetry.provider}\` + AST dependency graph & static scanners.*`,
    );
  }

  return {
    id: `m-ai-${Date.now()}`,
    role: 'assistant',
    createdAt: new Date().toISOString(),
    content: parts.join('\n\n'),
    scan,
  };
}

export function buildFollowUpReply(
  question: string,
  scan: ScanSummary | null,
): ChatMessage {
  const q = question.toLowerCase().trim();
  const makeMsg = (content: string, focusedFindingId?: string): ChatMessage => ({
    id: `m-ai-${Date.now()}`,
    role: 'assistant',
    createdAt: new Date().toISOString(),
    content,
    focusedFindingId,
  });

  if (!scan) {
    return makeMsg(
      'Upload a code folder, attach files, paste a public GitHub repo URL (like `https://github.com/owner/repo`), or paste a web link first — I’ll rank every issue and generate copy-ready fix prompts for you.',
    );
  }

  if (scan.findings.length === 0) {
    return makeMsg(
      `No issues were flagged in **${scan.sourceLabel}** (${scan.score}/100). If you want to check backend SQL migrations or payment webhooks that weren't in that upload, drag those files in too.`,
    );
  }

  const rankMatch = q.match(/(?:#|issue\s*|number\s*|rank\s*|finding\s*)(\d+)/);
  if (rankMatch) {
    const rankNum = parseInt(rankMatch[1], 10);
    const target: SecurityFinding | undefined = scan.findings.find(
      (f) => f.rank === rankNum,
    );
    if (target) {
      return makeMsg(
        `**#${target.rank} — ${target.title}** (${target.severity})\n\n${target.summary}\n\nFile: \`${target.file}:${target.line}\` · Estimated fair fix price: **$${target.fixEstimateUsd}**.\n\nCopy-ready prompt to paste into your AI builder:\n\n\`\`\`text\n${target.fixPrompt}\n\`\`\``,
        target.id,
      );
    }
  }

  if (/(all\s+prompt|every\s+prompt|full\s+plan|fix\s+all|copy\s+all)/.test(q)) {
    return makeMsg(
      `Here is the full ranked fix plan with prompts for all **${scan.findings.length}** issues in **${scan.sourceLabel}**:\n\n\`\`\`text\n${buildAllPromptsText(scan)}\n\`\`\``,
    );
  }

  if (/(cost|price|charge|quote|budget|developer|contractor|how\s+much)/.test(q)) {
    const breakdown = scan.findings
      .map((f) => `- **#${f.rank} ${f.title}**: ~$${f.fixEstimateUsd} (\`${f.file}\`)`)
      .join('\n');
    return makeMsg(
      `Estimated fair fix total for **${scan.sourceLabel}** is **$${scan.totalFixUsd}** (roughly what a focused freelancer should charge, well below a typical $1,500–$2,500 generic agency audit):\n\n${breakdown}\n\nIf someone quotes far higher, ask which specific file above requires extra scope.`,
    );
  }

  if (/(first|priority|order|start|urgent|critical|most\s+important)/.test(q)) {
    const topTwo = scan.findings.slice(0, 2);
    const list = topTwo
      .map((f) => `- **#${f.rank} [${f.severity}]** ${f.title} — \`${f.file}:${f.line}\` (~$${f.fixEstimateUsd})`)
      .join('\n');
    return makeMsg(
      `Fix these first in exact rank order:\n\n${list}\n\nWant the copy-ready prompt for **#${topTwo[0].rank}** alone, or switch to the **Report** tab at the top to copy every prompt in one pass?`,
      topTwo[0].id,
    );
  }

  if (/(explain|simple|plain|eli5|non-technical|what\s+is)/.test(q)) {
    const top = scan.findings[0];
    return makeMsg(
      `In plain English, the biggest risk in **${scan.sourceLabel}** is **#${top.rank}: ${top.title}**.\n\n${top.summary}\n\nThink of it like leaving a back door unlocked on your shop: the app still works fine for customers, so nothing looks broken, until someone checks that exact file (\`${top.file}\`). Fix **#${top.rank}** first, then work down the list.`,
      top.id,
    );
  }

  return makeMsg(
    `For **${scan.sourceLabel}** (**${scan.score}/100**, **${scan.findings.length}** ranked issues, est. **$${scan.totalFixUsd}** total):\n\n- Ask **"explain #1"** for a plain-English breakdown\n- Ask **"prompt for #2"** for a single copy-ready fix prompt\n- Ask **"fix all"** for the combined prompt plan\n- Ask **"how much should a developer charge?"** for the price breakdown\n\nOr drop another folder / paste a public GitHub URL to start a new scan.`,
  );
}
