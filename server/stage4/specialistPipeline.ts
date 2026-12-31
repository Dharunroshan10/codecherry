import { z } from 'zod';
import type { MeteredCallInput, MeteredCallResult } from '../../src/lib/ai/metered-gateway.ts';
import { scrubSecrets } from '../security/logScrubber.ts';
import type {
  CodeSymbol,
  CollectedFile,
  NormalizedFinding,
  SpecialistDomain,
  VerifierVerdict,
} from '../types.ts';

type CandidateFinding = Omit<NormalizedFinding, 'rank' | 'verificationStatus'>;

export function classifySpecialistDomain(
  finding: Pick<NormalizedFinding, 'ruleId' | 'category' | 'sourceStage' | 'file'>,
): SpecialistDomain {
  const rule = finding.ruleId.toLowerCase();
  const cat = finding.category.toLowerCase();
  const file = finding.file.toLowerCase();

  if (finding.sourceStage === 'stage3_dast' || rule.startsWith('dast-')) {
    return 'dast_runtime';
  }
  if (
    rule.includes('dep-') ||
    cat === 'supply chain' ||
    /(package\.json|requirements\.txt|pyproject\.toml)$/i.test(file)
  ) {
    return 'supply_chain';
  }
  if (
    rule.includes('rls') ||
    cat === 'database' ||
    file.endsWith('.sql')
  ) {
    return 'database_rls';
  }
  if (
    rule.includes('webhook') ||
    rule.includes('price') ||
    rule.includes('billing') ||
    cat === 'payments'
  ) {
    return 'billing_webhook';
  }
  if (
    rule.includes('auth') ||
    rule.includes('idor') ||
    rule.includes('jwt') ||
    rule.includes('login') ||
    cat === 'auth'
  ) {
    return 'auth_idor';
  }
  return 'injection_ssrf_xss';
}

interface NegativeControlCheck {
  test: (ruleId: string, fileContent: string, windowText: string) => boolean;
  refutedReason: string;
}

const NEGATIVE_CONTROLS: NegativeControlCheck[] = [
  {
    test: (ruleId, _content, win) =>
      ruleId === 'sql-injection' &&
      /(\$[1-9]\b|\?\s*,|\bprepare\s*\(|\bprisma\.|\bdrizzle)/i.test(win) &&
      !/\$\{[^}]+\}/.test(win),
    refutedReason: 'Query uses parameterized placeholders or an ORM in the immediate window.',
  },
  {
    test: (ruleId, content) =>
      ruleId === 'xss-dom-sink' &&
      /(DOMPurify\.sanitize|sanitizeHtml|escapeHtml)/i.test(content),
    refutedReason: 'File sanitizes HTML via DOMPurify / escapeHtml before rendering.',
  },
  {
    test: (ruleId, content) =>
      ruleId === 'ssrf-unvalidated-fetch' &&
      /(assertSafeExternalUrl|assertSafePublicUrl|safeFetch|isBlockedIp|allowedHosts)/i.test(content),
    refutedReason: 'Outbound fetch is guarded by an SSRF allowlist / IP-pinning helper.',
  },
  {
    test: (ruleId, content) =>
      ruleId === 'unverified-webhook' &&
      /(constructEvent|timingSafeEqual|verifyRazorpayWebhookSignature|verifyBillingHmac|verifyWebhook)/i.test(
        content,
      ),
    refutedReason: 'Webhook handler verifies cryptographic HMAC signature with timing-safe comparison.',
  },
  {
    test: (ruleId, content) =>
      ruleId === 'idor-unscoped-lookup' &&
      /(requireAuditOwner|auth\.uid\s*\(\)|\.eq\s*\(\s*['"`](?:user_id|owner_id|tenant_id)['"`]|assertOwner)/i.test(
        content,
      ),
    refutedReason: 'Lookup enforces caller ownership scoping (user_id / auth.uid / requireAuditOwner).',
  },
  {
    test: (ruleId, content) =>
      ruleId === 'jwt-none-or-decode-only' &&
      /(jwt\.verify\s*\(|jwtVerify\s*\(|verifyJwt\s*\()/i.test(content) &&
      !/algorithms\s*:\s*\[[^\]]*['"`]none['"`]/i.test(content),
    refutedReason: 'File performs cryptographic JWT signature verification.',
  },
  {
    test: (ruleId, content) =>
      ruleId === 'client-trusted-price' &&
      /(BILLING_PLANS|PLAN_CATALOG|getBillingPlan|PRICE_MAP|products\.retrieve)/i.test(content),
    refutedReason: 'Pricing is resolved from a server-side plan catalog, not caller input.',
  },
  {
    test: (ruleId, content) =>
      ruleId === 'mass-assignment-spread' &&
      /(\.safeParse\s*\(|\.parse\s*\(|pickAllowedFields|ALLOWED_FIELDS)/i.test(content),
    refutedReason: 'Request payload is validated or allowlisted with Zod/schema before DB mutation.',
  },
  {
    test: (ruleId, content) =>
      ruleId === 'open-redirect' &&
      /(safeRedirect|isSafeRelativePath|startsWith\s*\(\s*['"]\/['"]\)|ALLOWED_ORIGINS)/i.test(content),
    refutedReason: 'Redirect target is constrained by relative-path or origin allowlist check.',
  },
  {
    test: (ruleId, content) =>
      ruleId === 'prototype-pollution' &&
      /(__proto__|Object\.create\s*\(\s*null\s*\)|new\s+Map)/i.test(content),
    refutedReason: 'Dynamic key assignment guards against __proto__ or uses Map/null-prototype object.',
  },
];

function extractWindow(content: string, lineOneBased: number, radius = 25): string {
  const lines = content.split(/\r?\n/);
  const start = Math.max(0, lineOneBased - 1 - radius);
  const end = Math.min(lines.length, lineOneBased + radius);
  return lines.slice(start, end).join('\n');
}

/**
 * Independent Deterministic Negative-Control Verifier ($0 AI cost).
 *
 * Inspired by Decepticon's `finding_verifier`: checks every candidate finding
 * against concrete negative controls in the real source file and counts
 * corroborating signals before allowing a finding into the final report.
 */
export function runDeterministicNegativeControlVerifier(params: {
  files: CollectedFile[];
  symbols: CodeSymbol[];
  findings: CandidateFinding[];
}): {
  verifiedFindings: CandidateFinding[];
  refutedFindings: CandidateFinding[];
} {
  const fileMap = new Map(params.files.map((f) => [f.path, f]));
  const symbolsByFile = new Map<string, CodeSymbol[]>();
  for (const s of params.symbols) {
    const arr = symbolsByFile.get(s.file) ?? [];
    arr.push(s);
    symbolsByFile.set(s.file, arr);
  }

  const verifiedFindings: CandidateFinding[] = [];
  const refutedFindings: CandidateFinding[] = [];

  for (const finding of params.findings) {
    const domain = finding.specialistDomain ?? classifySpecialistDomain(finding);
    const file = fileMap.get(finding.file);
    const fileContent = file?.content ?? '';
    const windowText = file ? extractWindow(fileContent, finding.line, 25) : finding.snippet;

    // Run negative-control checks (only for source-backed findings)
    let refutedReason: string | null = null;
    if (file) {
      for (const control of NEGATIVE_CONTROLS) {
        if (control.test(finding.ruleId, fileContent, windowText)) {
          refutedReason = control.refutedReason;
          break;
        }
      }
    }

    if (refutedReason) {
      const verdict: VerifierVerdict = {
        verified: false,
        method: 'negative_control_passed',
        negativeControlNotes: refutedReason,
        corroboratingSignals: 0,
        refutedReason,
      };
      refutedFindings.push({
        ...finding,
        specialistDomain: domain,
        falsePositive: true,
        verifierVerdict: verdict,
      });
      continue;
    }

    // Count independent corroborating signals
    let signals = 1; // Signal 1: deterministic rule / probe hit
    const notes: string[] = ['Deterministic rule matched with no mitigating negative control found.'];

    const fileSyms = symbolsByFile.get(finding.file) ?? [];
    const hasPublicRoute =
      finding.sourceStage === 'stage3_dast' ||
      finding.reachability === 'PUBLIC_ENTRYPOINT' ||
      fileSyms.some((s) => s.isRoute);
    if (hasPublicRoute) {
      signals += 1;
      notes.push('Reachable from a public route or live endpoint.');
    }

    const hasEvidence = Boolean(
      finding.evidence &&
        (/taint/i.test(finding.evidence) ||
          /HTTP\s+\d+/i.test(finding.evidence) ||
          /secret|entropy|exposed/i.test(finding.evidence)),
    );
    if (hasEvidence) {
      signals += 1;
      notes.push('Corroborated by taint trace, secret pattern, or live HTTP evidence.');
    }

    const hasAuthGuard = fileSyms.some((s) => s.isAuthMiddleware);
    if (!hasAuthGuard && (domain === 'auth_idor' || domain === 'billing_webhook')) {
      signals += 1;
      notes.push('No auth middleware symbol detected in target file.');
    }

    const method: VerifierVerdict['method'] =
      finding.sourceStage === 'stage3_dast' || signals >= 2
        ? 'dual_deterministic_and_code'
        : 'negative_control_passed';

    const boostedConfidence = Math.min(
      0.99,
      Number((finding.confidence + (signals >= 3 ? 0.04 : signals === 2 ? 0.02 : 0)).toFixed(2)),
    );

    verifiedFindings.push({
      ...finding,
      confidence: boostedConfidence,
      specialistDomain: domain,
      verifierVerdict: {
        verified: true,
        method,
        negativeControlNotes: notes.join(' '),
        corroboratingSignals: signals,
        refutedReason: null,
      },
    });
  }

  return { verifiedFindings, refutedFindings };
}

const SpecialistAdversarialVerdictSchema = z.object({
  verdicts: z
    .array(
      z.object({
        id: z.string(),
        verified: z.boolean(),
        reasoning: z.string().max(320),
        confidence: z.number().min(0).max(1),
      }),
    )
    .max(20),
});

const DOMAIN_SYSTEM_PROMPT: Record<SpecialistDomain, string> = {
  auth_idor:
    'You are the CodeCherry Auth & IDOR Specialist. With a fresh context window, verify strictly from the supplied snippets whether each candidate allows authentication bypass, unsigned JWT abuse, or cross-user record access (IDOR). Return strict JSON only.',
  billing_webhook:
    'You are the CodeCherry Billing & Webhook Specialist. Verify strictly from the supplied snippets whether each candidate allows forged webhook events, double-crediting on retry, or client-controlled pricing/amounts. Return strict JSON only.',
  database_rls:
    'You are the CodeCherry Database & Supabase RLS Specialist. Verify strictly from the supplied SQL snippets whether anon/authenticated callers can read or write rows belonging to other users. Return strict JSON only.',
  injection_ssrf_xss:
    'You are the CodeCherry Injection, SSRF & XSS Specialist. Verify strictly from the supplied snippets whether untrusted input reaches SQL, shell, HTML, redirect, or outbound fetch sinks without escaping, parameterization, or allowlisting. Return strict JSON only.',
  dast_runtime:
    'You are the CodeCherry Live Runtime DAST Verifier. Verify strictly from the HTTP evidence whether each exposure is real and actionable. Return strict JSON only.',
  supply_chain:
    'You are the CodeCherry Supply Chain Specialist. Verify dependency exposure strictly from the manifest evidence. Return strict JSON only.',
};

/**
 * Fresh-Context Domain Specialist Pipeline:
 * Each domain receives an isolated, minimal context packet (<= 3,500 tokens).
 * When `meteredCall` is omitted (Free tier / CLI / Benchmark), returns deterministic
 * negative-control verified findings at $0 AI cost.
 */
export async function runFreshContextSpecialistReview(params: {
  files: CollectedFile[];
  symbols: CodeSymbol[];
  findings: CandidateFinding[];
  meteredCall?: (call: MeteredCallInput) => Promise<MeteredCallResult>;
}): Promise<{
  findings: CandidateFinding[];
  refutedFindings: CandidateFinding[];
  specialistPacketsRun: number;
}> {
  const { verifiedFindings, refutedFindings } = runDeterministicNegativeControlVerifier({
    files: params.files,
    symbols: params.symbols,
    findings: params.findings,
  });

  if (!params.meteredCall || verifiedFindings.length === 0) {
    return {
      findings: verifiedFindings,
      refutedFindings,
      specialistPacketsRun: 0,
    };
  }

  const fileMap = new Map(params.files.map((f) => [f.path, f]));
  const byDomain = new Map<SpecialistDomain, CandidateFinding[]>();
  for (const f of verifiedFindings) {
    if (f.severity !== 'CRITICAL' && f.severity !== 'HIGH') continue;
    const dom = f.specialistDomain ?? classifySpecialistDomain(f);
    const list = byDomain.get(dom) ?? [];
    list.push(f);
    byDomain.set(dom, list);
  }

  const verdictOverrides = new Map<string, { verified: boolean; reasoning: string; confidence: number }>();
  let packetsRun = 0;

  for (const [domain, items] of byDomain.entries()) {
    // Isolate each specialist with a fresh <=3,500-token context packet
    const compactItems = items.slice(0, 6).map((f) => {
      const file = fileMap.get(f.file);
      const snippet = file
        ? extractWindow(file.content, f.line, 12)
        : f.snippet;
      return {
        id: f.id,
        ruleId: f.ruleId,
        severity: f.severity,
        file: f.file,
        line: f.line,
        evidence: f.evidence,
        codeWindow: scrubSecrets(snippet).slice(0, 1200),
      };
    });

    const prompt = JSON.stringify({
      domain,
      candidates: compactItems,
      instruction:
        'Return JSON: { "verdicts": [ { "id": string, "verified": boolean, "reasoning": string, "confidence": number } ] }',
    });

    if (prompt.length > 13_500) continue; // enforce strict token budget

    try {
      const call = await params.meteredCall({
        featureTag: 'pass_c_judge',
        modelTier: 'fast',
        systemPrompt: DOMAIN_SYSTEM_PROMPT[domain],
        prompt,
        maxOutputTokens: 700,
        temperature: 0,
        jsonMode: true,
      });
      if (call.haltedForBudget) break;
      packetsRun += 1;
      const raw = JSON.parse(call.text.replace(/```(?:json)?|```/gi, '').trim()) as unknown;
      const parsed = SpecialistAdversarialVerdictSchema.safeParse(raw);
      if (parsed.success) {
        for (const v of parsed.data.verdicts) {
          verdictOverrides.set(v.id, v);
        }
      }
    } catch {
      // Fall back cleanly to deterministic negative-control verdict on parse/transient error
    }
  }

  const finalKept: CandidateFinding[] = [];
  const finalRefuted: CandidateFinding[] = [...refutedFindings];

  for (const f of verifiedFindings) {
    const ov = verdictOverrides.get(f.id);
    if (!ov) {
      finalKept.push(f);
      continue;
    }
    if (!ov.verified && ov.confidence >= 0.8) {
      finalRefuted.push({
        ...f,
        falsePositive: true,
        verifierVerdict: {
          verified: false,
          method: 'adversarial_llm_verified',
          negativeControlNotes: ov.reasoning,
          corroboratingSignals: 0,
          refutedReason: ov.reasoning,
        },
      });
      continue;
    }
    finalKept.push({
      ...f,
      confidence: Math.max(f.confidence, Number(ov.confidence.toFixed(2))),
      verifierVerdict: {
        verified: true,
        method: 'adversarial_llm_verified',
        negativeControlNotes: `${f.verifierVerdict?.negativeControlNotes ?? ''} Adversarial check: ${ov.reasoning}`.trim(),
        corroboratingSignals: (f.verifierVerdict?.corroboratingSignals ?? 1) + 1,
        refutedReason: null,
      },
    });
  }

  return {
    findings: finalKept,
    refutedFindings: finalRefuted,
    specialistPacketsRun: packetsRun,
  };
}
