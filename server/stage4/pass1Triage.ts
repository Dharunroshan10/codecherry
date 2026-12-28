import { z } from 'zod';
import { computeFindingFingerprint } from '../storage/diffEngine.ts';
import type { ContextPacket, LlmTelemetry, NormalizedFinding } from '../types.ts';
import { callRoutedLlm, extractJsonFromText, type LlmProviderConfig } from './llmRouter.ts';

const TriageSchema = z.object({
  assessments: z
    .array(
      z.object({
        ruleId: z.string(),
        line: z.number().optional(),
        isFalsePositive: z.boolean().default(false),
        confidence: z.number().min(0).max(1).default(0.8),
        reason: z.string().optional(),
      }),
    )
    .default([]),
  additionalIssues: z
    .array(
      z.object({
        title: z.string().min(4),
        severity: z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']),
        category: z.string().default('Logic'),
        line: z.number().default(1),
        summary: z.string().min(8),
        evidence: z.string().default('Identified in Pass 1 context-packet review.'),
        confidence: z.number().min(0).max(1).default(0.75),
      }),
    )
    .default([]),
});

export interface Pass1Result {
  falsePositiveKeys: Set<string>;
  newFindings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>;
  confidenceOverrides: Map<string, number>;
}

export async function runPass1Triage(params: {
  packets: ContextPacket[];
  llmConfig: LlmProviderConfig;
  telemetry: LlmTelemetry;
}): Promise<Pass1Result> {
  const { packets, llmConfig, telemetry } = params;
  const falsePositiveKeys = new Set<string>();
  const newFindings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> = [];
  const confidenceOverrides = new Map<string, number>();

  if (llmConfig.provider === 'none' || packets.length === 0) {
    return { falsePositiveKeys, newFindings, confidenceOverrides };
  }

  // Only send top 8 highest-priority packets to keep latency & token cost bounded
  const prioritized = [...packets]
    .sort((a, b) => b.priorityScore - a.priorityScore)
    .slice(0, 8);

  const concurrency = 4;
  for (let i = 0; i < prioritized.length; i += concurrency) {
    const batch = prioritized.slice(i, i + concurrency);
    await Promise.all(
      batch.map(async (pkt) => {
        try {
          const res = await callRoutedLlm({
            tier: 'fast',
            config: llmConfig,
            maxTokens: 900,
            timeoutMs: 12_000,
            system:
              'You are a strict application security reviewer. Respond ONLY with valid JSON matching {"assessments":[{"ruleId":string,"line":number,"isFalsePositive":boolean,"confidence":number,"reason":string}],"additionalIssues":[{"title":string,"severity":"CRITICAL"|"HIGH"|"MEDIUM"|"LOW","category":string,"line":number,"summary":string,"evidence":string,"confidence":number}]}. Never invent issues outside the provided code.',
            prompt: JSON.stringify({
              file: pkt.targetFile,
              range: `${pkt.startLine}-${pkt.endLine}`,
              deterministicFindings: pkt.deterministicFindings,
              callers: pkt.callers.slice(0, 4),
              callees: pkt.callees.slice(0, 4),
              authDefinitions: pkt.authDefinitions.slice(0, 3),
              code: pkt.targetCode,
            }),
          });

          telemetry.pass1Calls++;
          telemetry.promptTokens += res.promptTokens;
          telemetry.completionTokens += res.completionTokens;
          telemetry.llmStatus = 'live';

          const parsed = TriageSchema.safeParse(extractJsonFromText(res.text));
          if (!parsed.success) return;

          for (const a of parsed.data.assessments) {
            const key = `${a.ruleId}:${pkt.targetFile}`;
            confidenceOverrides.set(key, a.confidence);
            if (a.isFalsePositive && a.confidence >= 0.78) {
              falsePositiveKeys.add(key);
            }
          }

          for (const extra of parsed.data.additionalIssues.slice(0, 2)) {
            const fp = computeFindingFingerprint({
              ruleId: 'ai-triage-logic',
              file: pkt.targetFile,
              symbol: pkt.symbolName,
              snippet: extra.title,
            });
            newFindings.push({
              id: `s4a-${fp}`,
              fingerprint: fp,
              ruleId: 'ai-triage-logic',
              severity: extra.severity,
              confidence: extra.confidence,
              category: extra.category,
              title: extra.title,
              summary: extra.summary,
              file: pkt.targetFile,
              line: Math.max(1, extra.line),
              symbol: pkt.symbolName,
              snippet: `${pkt.targetFile}:${extra.line}`,
              evidence: extra.evidence,
              codeContext: [],
              sourceStage: 'stage4_ai_triage',
              fixEstimateUsd: extra.severity === 'CRITICAL' ? 120 : extra.severity === 'HIGH' ? 85 : 55,
              fixPrompt: '',
              toolPrompts: {} as NormalizedFinding['toolPrompts'],
            });
          }
        } catch (err) {
          if (telemetry.llmStatus !== 'live') {
            telemetry.llmStatus = 'fallback_error';
          }
          const msg = err instanceof Error ? err.message : 'LLM triage error';
          if (telemetry.notes.length < 3) {
            telemetry.notes.push(`Pass 1 LLM call skipped (${msg.slice(0, 120)}).`);
          }
        }
      }),
    );
  }

  return { falsePositiveKeys, newFindings, confidenceOverrides };
}
