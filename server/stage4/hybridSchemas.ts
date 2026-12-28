import { z } from 'zod';

export const PASS_A_VERSION = 'pass-a-2026-12-v1';
export const PASS_B_VERSION = 'pass-b-2026-12-v1';
export const PASS_C_VERSION = 'pass-c-2026-12-v1';

export const TARGET_TOOL_ENUM = z.enum(['cursor', 'lovable', 'bolt', 'replit']);
export const SEVERITY_ENUM = z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
export const VERDICT_ENUM = z.enum(['KEEP', 'DOWNGRADE', 'DROP']);

export const Stage1NoApiFindingSchema = z
  .object({
    fingerprint: z.string(),
    rule_id: z.string(),
    severity: SEVERITY_ENUM,
    category: z.string(),
    title: z.string(),
    file_path: z.string(),
    line: z.number().int().min(1),
    end_line: z.number().int().min(1),
    symbol: z.string().optional(),
    evidence: z.string(),
    verified_by: z.enum(['deterministic_probe', 'static_rule']),
    ast_blast_radius: z
      .object({
        callers: z.array(z.string()),
        imports: z.array(z.string()),
      })
      .strict(),
    code_slice: z.string(),
  })
  .strict();

export const Stage2CodeSliceSchema = z
  .object({
    file_path: z.string().min(1),
    lines: z.string().min(1),
    code: z.string(),
  })
  .strict();

export const Stage2PacketSchema = z
  .object({
    packet_id: z.string().min(1),
    root_cause_label: z.string().min(1),
    priority_tier: z.union([z.literal(1), z.literal(2), z.literal(3)]),
    token_budget: z.number().int().positive().max(3500),
    target_tool: TARGET_TOOL_ENUM,
    verified_static_findings: z.array(z.record(z.string(), z.unknown())),
    code_slices: z.array(Stage2CodeSliceSchema),
    repo_patterns: z.array(z.string()),
  })
  .strict();

export const PassAOutputSchema = z
  .object({
    triage_summary: z
      .object({
        raw_finding_count: z.number().int().min(0),
        clustered_packet_count: z.number().int().min(0),
        dropped_noise_fingerprints: z.array(
          z
            .object({
              fingerprint: z.string(),
              reason: z.string(),
            })
            .strict(),
        ),
      })
      .strict(),
    packets: z.array(Stage2PacketSchema),
  })
  .strict();

export const PassBCandidateIssueSchema = z
  .object({
    id: z.string().min(1),
    source_fingerprints: z.array(z.string()),
    analysis_reasoning: z.string().min(10),
    severity: SEVERITY_ENUM,
    verified_by: z.enum(['deterministic_probe', 'static_rule', 'llm_logic']),
    title: z.string().min(4),
    plain_english_risk: z.string().min(8),
    location: z.string().min(3),
    blast_radius_files: z.array(z.string()),
    evidence_proof: z.string().min(3),
    fix_prompt: z.string().min(15),
    verification_check: z.string().min(6),
  })
  .strict();

export const PassBOutputSchema = z
  .object({
    packet_id: z.string().min(1),
    dismissed_static_findings: z.array(
      z
        .object({
          fingerprint: z.string(),
          reason: z.string(),
        })
        .strict(),
    ),
    candidate_issues: z.array(PassBCandidateIssueSchema),
  })
  .strict();

export const PassCJudgmentSchema = z
  .object({
    candidate_id: z.string().min(1),
    judge_reasoning: z.string().min(8),
    checks: z
      .object({
        citation_exact: z.boolean(),
        evidence_grounded: z.boolean(),
        severity_calibrated: z.boolean(),
        fix_prompt_safe: z.boolean(),
        non_duplicate: z.boolean(),
      })
      .strict(),
    confidence: z.number().min(0).max(1),
    verdict: VERDICT_ENUM,
    adjusted_severity: SEVERITY_ENUM.nullable(),
  })
  .strict();

export const Stage3FinalReviewedIssueSchema = z
  .object({
    id: z.string().min(1),
    rank: z.number().int().min(1),
    severity: SEVERITY_ENUM,
    confidence: z.number().min(0).max(1),
    verified_by: z.enum(['deterministic_probe', 'static_rule', 'llm_judge']),
    title: z.string().min(4),
    plain_english_risk: z.string().min(8),
    location: z.string().min(3),
    blast_radius_files: z.array(z.string()),
    evidence_proof: z.string().min(3),
    fix_prompt: z.string().min(15),
    verification_check: z.string().min(6),
    status: z.literal('UNRESOLVED'),
  })
  .strict();

export const PassCOutputSchema = z
  .object({
    judgments: z.array(PassCJudgmentSchema),
    stage_3_final_reviewed_issues: z.array(Stage3FinalReviewedIssueSchema),
  })
  .strict();

export type PassAOutput = z.infer<typeof PassAOutputSchema>;
export type PassBOutput = z.infer<typeof PassBOutputSchema>;
export type PassCOutput = z.infer<typeof PassCOutputSchema>;

export function estimateTokens(input: unknown): number {
  const s = typeof input === 'string' ? input : JSON.stringify(input);
  return Math.ceil(s.length / 3.8);
}

/** Parses `file_path:start-end` or `file_path:line` safely (including `https://...` URLs). */
export function parseIssueLocation(location: string): {
  filePath: string;
  startLine: number;
  endLine: number;
} | null {
  const trimmed = location.trim();
  // Match optional `:start` or `:start-end` at the very end
  const m = trimmed.match(/^(.*?):(\d+)(?:-(\d+))?$/);
  if (!m) {
    // Allow URL probe locations without line numbers (e.g. `https://example.com/api`)
    if (/^https?:\/\//i.test(trimmed)) {
      return { filePath: trimmed, startLine: 1, endLine: 1 };
    }
    return null;
  }
  const filePath = m[1].trim();
  const startLine = Number(m[2]);
  const endLine = m[3] ? Number(m[3]) : startLine;
  if (!filePath || !Number.isFinite(startLine) || startLine < 1) return null;
  return {
    filePath,
    startLine,
    endLine: Math.max(startLine, Number.isFinite(endLine) ? endLine : startLine),
  };
}
