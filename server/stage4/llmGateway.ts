import type { z } from 'zod';
import type { HybridRpmTpmLimiter } from '../queue/redisLimiter.ts';
import { safeLog, scrubSecrets } from '../security/logScrubber.ts';
import type { ProductionLedger } from '../storage/productionLedger.ts';
import {
  callRoutedLlm,
  extractJsonFromText,
  isTruncatedFinishReason,
  resolveAllLlmProviders,
  type LlmProviderConfig,
  type ModelTier,
} from './llmRouter.ts';

export interface GatewayRequest<T = unknown> {
  tier: 'triage' | 'synthesis' | 'fix_prompt' | 'judge' | 'chat';
  system: string;
  prompt: string;
  auditId: string;
  userId?: string;
  schema?: z.ZodType<T>;
  maxTokens?: number;
  maxAttempts?: number;
  temperature?: number;
  jsonMode?: boolean;
  /** Prefer a different provider/model family from Pass B to avoid self-enhancement bias. */
  avoidProvider?: string | null;
}

export interface GatewayResponse<T = unknown> {
  text: string;
  parsed: T | null;
  provider: string;
  model: string;
  finishReason: string | null;
  truncated: boolean;
  promptTokens: number;
  completionTokens: number;
  usedFallbackProvider: boolean;
  failoverEvents: string[];
  attempts: number;
}

export class BudgetExceededError extends Error {
  public readonly statusCode = 429;
  constructor(message: string) {
    super(message);
    this.name = 'BudgetExceededError';
  }
}

export class TruncatedOutputError extends Error {
  constructor(
    public readonly finishReason: string,
    public readonly provider: string,
    public readonly model: string,
  ) {
    super(`Truncated LLM output (${finishReason}) from ${provider}/${model}`);
    this.name = 'TruncatedOutputError';
  }
}

function isQuotaOrFailoverError(msg: string): boolean {
  return /\b429\b|\b402\b|\b403\b|\b404\b|\b5\d{2}\b|quota|credit|billing|exhausted|rate.?limit|overloaded|timeout|abort|fetch failed/i.test(
    msg,
  );
}

export class LlmGateway {
  private readonly perAuditTokenCap: number;
  private readonly perUserDailyTokenCap: number;
  private readonly auditTokens = new Map<string, number>();

  constructor(
    private readonly limiter: HybridRpmTpmLimiter,
    private readonly ledger: ProductionLedger,
  ) {
    this.perAuditTokenCap = Number(process.env.MAX_TOKENS_PER_AUDIT || 80_000);
    this.perUserDailyTokenCap = Number(process.env.MAX_DAILY_TOKENS_PER_USER || 300_000);
  }

  public resolveProviders(preferCrossFamilyFrom?: string | null): LlmProviderConfig[] {
    const chain = resolveAllLlmProviders();
    if (!preferCrossFamilyFrom || chain.length <= 1) return chain;
    const cross = chain.filter((p) => p.provider !== preferCrossFamilyFrom);
    const same = chain.filter((p) => p.provider === preferCrossFamilyFrom);
    return [...cross, ...same];
  }

  async complete<T = unknown>(req: GatewayRequest<T>): Promise<GatewayResponse<T>> {
    const providers = this.resolveProviders(req.avoidProvider);
    if (providers.length === 0) {
      throw new Error('NO_LLM_KEY');
    }

    // 1. Per-audit token cap circuit breaker
    const usedForAudit = this.auditTokens.get(req.auditId) ?? 0;
    if (usedForAudit >= this.perAuditTokenCap) {
      throw new BudgetExceededError(
        `Per-audit AI token cap reached (${this.perAuditTokenCap} tokens).`,
      );
    }

    // 2. Per-user daily token cap circuit breaker
    if (req.userId) {
      const account = this.ledger.ensureUserAccount(req.userId);
      if (account.dailyAiTokensUsed >= this.perUserDailyTokenCap) {
        throw new BudgetExceededError(
          `Daily AI token limit reached for user (${this.perUserDailyTokenCap} tokens).`,
        );
      }
    }

    const estimatedTokens =
      Math.ceil((req.system.length + req.prompt.length) / 4) + (req.maxTokens ?? 1400);
    const modelTier: ModelTier =
      req.tier === 'judge'
        ? 'judge'
        : req.tier === 'triage' || req.tier === 'chat'
          ? 'fast'
          : 'reasoning';
    const maxAttempts = Math.max(1, Math.min(3, req.maxAttempts ?? 2));

    let lastErr: Error | null = null;
    let totalAttempts = 0;
    const failoverEvents: string[] = [];

    for (let pIdx = 0; pIdx < providers.length; pIdx++) {
      const providerCfg = providers[pIdx];

      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        totalAttempts++;

        const permit = await this.limiter.acquire(estimatedTokens);
        if (!permit.allowed) {
          if (permit.reason === 'daily_budget_exhausted') {
            throw new BudgetExceededError('Global daily AI request ceiling reached.');
          }
          const waitMs = Math.min(1800, permit.retryAfterMs + Math.floor(Math.random() * 150));
          if (attempt < maxAttempts) {
            await new Promise((r) => setTimeout(r, waitMs));
            continue;
          }
          throw new BudgetExceededError(`AI rate limiter saturated (${permit.reason}).`);
        }

        try {
          const result = await callRoutedLlm({
            tier: modelTier,
            system: req.system,
            prompt: req.prompt,
            maxTokens: req.maxTokens ?? 1800,
            timeoutMs: 25_000,
            temperature: req.temperature,
            jsonMode: req.jsonMode ?? Boolean(req.schema),
            config: providerCfg,
          });

          const totalToks = result.promptTokens + result.completionTokens;
          this.auditTokens.set(req.auditId, (this.auditTokens.get(req.auditId) ?? 0) + totalToks);
          if (req.userId) {
            this.ledger.addAiTokens(req.userId, req.auditId, totalToks);
          }

          const truncated = isTruncatedFinishReason(result.finishReason);
          if (truncated) {
            throw new TruncatedOutputError(
              result.finishReason || 'MAX_TOKENS',
              result.provider,
              result.model,
            );
          }

          let parsed: T | null = null;
          if (req.schema) {
            const rawJson = extractJsonFromText(result.text);
            const checked = req.schema.safeParse(rawJson);
            if (checked.success) parsed = checked.data;
          }

          return {
            text: result.text,
            parsed,
            provider: result.provider,
            model: result.model,
            finishReason: result.finishReason,
            truncated: false,
            promptTokens: result.promptTokens,
            completionTokens: result.completionTokens,
            usedFallbackProvider: pIdx > 0,
            failoverEvents,
            attempts: totalAttempts,
          };
        } catch (err) {
          if (err instanceof TruncatedOutputError) {
            // Guardrail 1: never retry/repair truncated output with same payload — let caller split packet!
            throw err;
          }

          const msg = err instanceof Error ? err.message : 'LLM error';
          lastErr = new Error(scrubSecrets(msg));
          const is429 = /\b429\b|rate.?limit|quota|credit|billing/i.test(msg);
          const is5xx = /\b5\d{2}\b|timeout|abort/i.test(msg);

          if (is429) this.limiter.record429();

          // On quota/credit exhaustion, immediately route to secondary provider (e.g., NVIDIA NIM) without burning backoff delays!
          const nextProvider = providers[pIdx + 1];
          if (isQuotaOrFailoverError(msg) && nextProvider) {
            const note = `${providerCfg.provider} -> ${nextProvider.provider} failover (${lastErr.message.slice(0, 90)})`;
            failoverEvents.push(note);
            safeLog('warn', `Failover triggered: ${note}`, { tier: req.tier, auditId: req.auditId });
            break;
          }

          if ((is429 || is5xx) && attempt < maxAttempts) {
            const retryAfterMatch = msg.match(/retry[-_ ]?after[:\s]+(\d+)/i);
            const baseBackoff = retryAfterMatch
              ? Number(retryAfterMatch[1]) * 1000
              : Math.min(2500, 350 * Math.pow(2, attempt - 1));
            await new Promise((r) => setTimeout(r, Math.min(3000, baseBackoff + Math.floor(Math.random() * 150))));
            continue;
          }

          break;
        }
      }
    }

    throw lastErr ?? new Error('All LLM providers failed.');
  }
}
