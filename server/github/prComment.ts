import type { NormalizedFinding, SemanticStackName, SeverityLevel } from '../types.ts';

export const PR_SUMMARY_MARKER = '<!-- secondread:pr-summary -->';
const MAX_COMMENT_CHARS = 60_000;
const MAX_DETAILED_FINDINGS = 25;

const STACK_ORDER: SemanticStackName[] = [
  '1. Data Layer & Schema',
  '2. Auth, Billing & Security',
  '3. API Routes & Backend',
  '4. Frontend UI & Components',
  '5. Supply Chain & Runtime Config',
];

const SEV_ICON: Record<SeverityLevel, string> = {
  CRITICAL: '🔴',
  HIGH: '🟠',
  MEDIUM: '🟡',
  LOW: '🔵',
};

export type CheckConclusion = 'success' | 'neutral' | 'action_required';

export function riskLabel(score: number): 'Critical' | 'High' | 'Moderate' | 'Low' {
  if (score >= 75) return 'Critical';
  if (score >= 48) return 'High';
  if (score >= 22) return 'Moderate';
  return 'Low';
}

/** action_required when critical/high reachable findings exist (or risk >= 48); neutral if any findings; else success. */
export function conclusionForRun(
  findings: Array<Pick<NormalizedFinding, 'severity' | 'reachability'>>,
  riskScore: number,
): CheckConclusion {
  const blocking = findings.some(
    (f) => (f.severity === 'CRITICAL' || f.severity === 'HIGH') && f.reachability !== 'UNREACHABLE_DEAD_CODE',
  );
  if (blocking || riskScore >= 48) return 'action_required';
  if (findings.length > 0) return 'neutral';
  return 'success';
}

/** New-file (right side) line numbers of every added line in a unified-diff patch. */
export function parsePatchAddedLines(patch: string | undefined): Set<number> {
  const added = new Set<number>();
  if (!patch) return added;
  let newLine = 0;
  for (const line of patch.split('\n')) {
    const hunk = line.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunk) {
      newLine = Number(hunk[1]);
      continue;
    }
    if (newLine === 0) continue;
    if (line.startsWith('+') && !line.startsWith('+++')) {
      added.add(newLine);
      newLine++;
    } else if (line.startsWith('-') && !line.startsWith('---')) {
      // removed line: does not advance the new-file counter
    } else if (line.startsWith('\\')) {
      // "\ No newline at end of file"
    } else {
      newLine++;
    }
  }
  return added;
}

function promptFor(f: NormalizedFinding): string {
  return (
    f.toolPrompts?.antigravity?.prompt ||
    f.toolPrompts?.cursor?.prompt ||
    f.fixPrompt ||
    ''
  );
}

export interface PrSummaryInput {
  repoFullName: string;
  prNumber: number;
  headSha: string;
  riskScore: number;
  blastRadiusFiles: string[];
  findings: NormalizedFinding[];
  scannedFiles: number;
  skippedNote?: string;
  rulesLoaded: string[];
  suppressedCount: number;
  unreachableFiltered: number;
  mermaid?: string;
  llmStatus?: string;
}

export function buildPrSummaryMarkdown(input: PrSummaryInput): string {
  const label = riskLabel(input.riskScore);
  const color = input.riskScore >= 75 ? 'critical' : input.riskScore >= 48 ? 'red' : input.riskScore >= 22 ? 'orange' : 'brightgreen';
  const badge = `![Merge Risk ${input.riskScore}/100](https://img.shields.io/badge/Merge%20Risk-${input.riskScore}%2F100-${color})`;
  const conclusion = conclusionForRun(input.findings, input.riskScore);

  const lines: string[] = [];
  lines.push(PR_SUMMARY_MARKER);
  lines.push('## Secondread Security Audit');
  lines.push('');
  lines.push(`${badge} **Merge Risk Score: ${input.riskScore}/100 (${label})** · **Blast Radius: ${input.blastRadiusFiles.length} downstream file${input.blastRadiusFiles.length === 1 ? '' : 's'}**`);
  lines.push('');
  lines.push(
    `Scanned **${input.scannedFiles}** changed file${input.scannedFiles === 1 ? '' : 's'} at \`${input.headSha.slice(0, 7)}\` · ${input.findings.length} confirmed finding${input.findings.length === 1 ? '' : 's'} · Check: \`${conclusion}\``,
  );

  const counts: Record<SeverityLevel, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of input.findings) counts[f.severity]++;
  if (input.findings.length > 0) {
    lines.push('');
    lines.push(`${SEV_ICON.CRITICAL} ${counts.CRITICAL} Critical · ${SEV_ICON.HIGH} ${counts.HIGH} High · ${SEV_ICON.MEDIUM} ${counts.MEDIUM} Medium · ${SEV_ICON.LOW} ${counts.LOW} Low`);
  }

  if (input.blastRadiusFiles.length > 0) {
    lines.push('');
    lines.push('<details>');
    lines.push(`<summary>Blast Radius — ${input.blastRadiusFiles.length} affected downstream file${input.blastRadiusFiles.length === 1 ? '' : 's'}</summary>`);
    lines.push('');
    for (const f of input.blastRadiusFiles.slice(0, 40)) lines.push(`- \`${f}\``);
    if (input.blastRadiusFiles.length > 40) lines.push(`- …and ${input.blastRadiusFiles.length - 40} more`);
    lines.push('');
    lines.push('</details>');
  }

  if (input.mermaid && input.mermaid.length < 6000) {
    lines.push('');
    lines.push('<details>');
    lines.push('<summary>Architecture walkthrough (Mermaid)</summary>');
    lines.push('');
    lines.push('```mermaid');
    lines.push(input.mermaid);
    lines.push('```');
    lines.push('');
    lines.push('</details>');
  }

  if (input.findings.length === 0) {
    lines.push('');
    lines.push('No reachable security issues were found in the lines changed by this PR.');
  } else {
    const grouped = new Map<SemanticStackName, NormalizedFinding[]>();
    for (const st of STACK_ORDER) grouped.set(st, []);
    for (const f of input.findings.slice(0, MAX_DETAILED_FINDINGS)) {
      const key = f.semanticStack ?? '3. API Routes & Backend';
      grouped.get(key)!.push(f);
    }

    for (const stack of STACK_ORDER) {
      const items = grouped.get(stack) ?? [];
      if (items.length === 0) continue;
      lines.push('');
      lines.push(`### ${stack}`);
      for (const f of items) {
        const prompt = promptFor(f);
        lines.push('');
        lines.push('<details>');
        lines.push(
          `<summary>${SEV_ICON[f.severity]} <b>${f.severity}</b> · ${escapeHtml(f.title)} — <code>${f.file}:${f.line}</code> · Blast Radius ${f.blastRadiusCount ?? 0} · Risk ${f.findingRiskScore ?? 0}/100</summary>`,
        );
        lines.push('');
        lines.push(f.summary);
        lines.push('');
        lines.push(`**Evidence:** ${f.evidence}`);
        if ((f.blastRadiusFiles?.length ?? 0) > 0) {
          lines.push('');
          lines.push(`**Verify downstream:** ${f.blastRadiusFiles!.slice(0, 6).map((b) => `\`${b}\``).join(', ')}`);
        }
        lines.push('');
        lines.push('**Prompt for AI Agents**');
        lines.push('');
        lines.push('````text');
        lines.push(prompt);
        lines.push('````');
        lines.push('');
        lines.push('</details>');
      }
    }
    if (input.findings.length > MAX_DETAILED_FINDINGS) {
      lines.push('');
      lines.push(`_${input.findings.length - MAX_DETAILED_FINDINGS} lower-ranked finding(s) omitted to fit GitHub's comment size limit._`);
    }
  }

  const meta: string[] = [];
  if (input.rulesLoaded.length > 0) meta.push(`Repo rules: ${input.rulesLoaded.join(', ')}`);
  if (input.suppressedCount > 0) meta.push(`${input.suppressedCount} suppressed via Dismiss & Learn / repo rules`);
  if (input.unreachableFiltered > 0) meta.push(`${input.unreachableFiltered} unreachable finding(s) filtered`);
  if (input.skippedNote) meta.push(input.skippedNote);
  if (input.llmStatus) meta.push(`LLM: ${input.llmStatus}`);
  lines.push('');
  lines.push('---');
  lines.push(`<sub>${meta.length > 0 ? meta.join(' · ') + ' · ' : ''}This comment is updated in place on every push.</sub>`);

  let out = lines.join('\n');
  if (out.length > MAX_COMMENT_CHARS) {
    out = `${out.slice(0, MAX_COMMENT_CHARS)}\n\n_…truncated to fit GitHub's comment size limit._`;
  }
  return out;
}

export function buildInlineCommentBody(f: NormalizedFinding): string {
  return [
    `${SEV_ICON[f.severity]} **${f.severity}** · ${f.title}`,
    '',
    f.summary,
    '',
    `Blast Radius: ${f.blastRadiusCount ?? 0} file(s) · Risk ${f.findingRiskScore ?? 0}/100`,
    '',
    '<details><summary>Prompt for AI Agents</summary>',
    '',
    '````text',
    promptFor(f),
    '````',
    '',
    '</details>',
  ].join('\n');
}

function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
