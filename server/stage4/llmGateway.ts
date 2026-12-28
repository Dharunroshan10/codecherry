import type { z } from 'zod';
import type { HybridRpmTpmLimiter } from '../queue/redisLimiter.ts';
import { safeLog, scrubSecrets } from '../security/logScrubber.ts';
import type { ProductionLedger } from '../storage/productionLedger.ts';
import { callRoutedLlm, detectLlmConfig, extractJsonFromText, type LlmProviderConfig, type ModelTier } from './llmRouter.ts';

export interface GatewayRequest<T = unknown> {
  tier: 'triage' | 'synthesis' | 'fix_prompt' | 'chat';
  system: string;
  prompt: string;
  auditId: string;
  userId?: string;
  schema?: z.ZodType<T>;
  maxTokens?: number;
  maxAttempts?: number;
}

export interface GatewayResponse<T = unknown> {
  text: string;
  parsed: T | null;
  provider: string;
  model: string;
  promptTokens: number;
  completionTokens: number;
  usedFallbackProvider: boolean;
  attempts: number;
}

export class BudgetExceededError extends Error {
  public readonly statusCode = 429;
  constructor(message: string) {
    super(message);
    this.name = 'BudgetExceededError';
  }
}

export class LlmGateway {
  private readonly perAuditTokenCap: number;
  private readonly perUserDailyTokenCap: number;
  private readonly auditTokens = new Map<string, number>();

  constructor(
    private readonly limiter: HybridRpmTpmLimiter,
    private readonly ledger: ProductionLedger,
  ) {
    this.perAuditTokenCap = Number(process.env.MAX_TOKENS_PER_AUDIT || 60_000);
    this.perUserDailyTokenCap = Number(process.env.MAX_DAILY_TOKENS_PER_USER || 250_000);
  }

  private resolveProviders(): LlmProviderConfig[] {
    const primary = detectLlmConfig();
    const providers: LlmProviderConfig[] = [];
    if (primary.provider !== 'none') providers.push(primary);

    // Secondary failover provider when multiple keys are configured
    if (primary.provider !== 'gemini' && process.env.GOOGLE_API_KEY?.trim()) {
      providers.push({
        provider: 'gemini',
        fastModel: 'gemini-2.0-flash',
        reasoningModel: 'gemini-2.5-pro-preview-03-25',
        apiKey: process.env.GOOGLE_API_KEY.trim(),
        baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
      });
    }
    if (primary.provider !== 'openai' && process.env.OPENAI_API_KEY?.trim()) {
      providers.push({
        provider: 'openai',
        fastModel: 'gpt-4o-mini',
        reasoningModel: 'o3-mini',
        apiKey: process.env.OPENAI_API_KEY.trim(),
        baseUrl: (process.env.OPENAI_BASE_URL?.trim() || 'https://api.openai.com/v1').replace(/\/+$/, ''),
      });
    }
    if (primary.provider !== 'anthropic' && process.env.ANTHROPIC_API_KEY?.trim()) {
      providers.push({
        provider: 'anthropic',
        fastModel: 'claude-3-5-haiku-20241022',
        reasoningModel: process.env.ANTHROPIC_MODEL?.trim() || 'claude-3-5-sonnet-20241022',
        apiKey: process.env.ANTHROPIC_API_KEY.trim(),
        baseUrl: (process.env.ANTHROPIC_BASE_URL?.trim() || 'https://api.anthropic.com').replace(/\/+$/, ''),
      });
    }

    return providers;
  }

  async complete<T = unknown>(req: GatewayRequest<T>): Promise<GatewayResponse<T>> {
    const providers = this.resolveProviders();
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

    const estimatedTokens = Math.ceil((req.system.length + req.prompt.length) / 4) + (req.maxTokens ?? 900);
    const modelTier: ModelTier = req.tier === 'triage' || req.tier === 'chat' ? 'fast' : 'reasoning';
    const maxAttempts = Math.max(1, Math.min(4, req.maxAttempts ?? 4));

    let lastErr: Error | null = null;
    let totalAttempts = 0;

    for (let pIdx = 0; pIdx < providers.length; pIdx++) {
      const providerCfg = providers[pIdx];

      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        totalAttempts++;

        // 3. Acquire RPM/TPM/Daily permits via Redis Lua script (or local sliding window fallback)
        const permit = await this.limiter.acquire(estimatedTokens);
        if (!permit.allowed) {
          if (permit.reason === 'daily_budget_exhausted') {
            throw new BudgetExceededError('Global daily AI request ceiling reached.');
          }
          const jitter = Math.floor(Math.random() * 250);
          const waitMs = Math.min(2500, permit.retryAfterMs + jitter);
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
            maxTokens: req.maxTokens ?? 1100,
            timeoutMs: 14_000,
            config: providerCfg,
          });

          const totalToks = result.promptTokens + result.completionTokens;
          this.auditTokens.set(req.auditId, (this.auditTokens.get(req.auditId) ?? 0) + totalToks);
          if (req.userId) {
            this.ledger.addAiTokens(req.userId, req.auditId, totalToks);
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
            promptTokens: result.promptTokens,
            completionTokens: result.completionTokens,
            usedFallbackProvider: pIdx > 0,
            attempts: totalAttempts,
          };
        } catch (err) {
          const msg = err instanceof Error ? err.message : 'LLM error';
          lastErr = new Error(scrubSecrets(msg));
          const is429 = /\b429\b|rate.?limit|quota/i.test(msg);
          const is5xx = /\b5\d{2}\b|timeout|abort/i.test(msg);

          if (is429) this.limiter.record429();

          if ((is429 || is5xx) && attempt < maxAttempts) {
            const retryAfterMatch = msg.match(/retry[-_ ]?after[:\s]+(\d+)/i);
            const baseBackoff = retryAfterMatch
              ? Number(retryAfterMatch[1]) * 1000
              : Math.min(4000, 400 * Math.pow(2, attempt - 1));
            const jitter = Math.floor(Math.random() * 250);
            await new Promise((r) => setTimeout(r, Math.min(5000, baseBackoff + jitter)));
            continue;
          }

          safeLog('warn', `LLM provider ${providerCfg.provider} attempt ${attempt} failed`, {
            tier: req.tier,
            auditId: req.auditId,
            error: lastErr.message.slice(0, 140),
          });
          break; // Fail over to next provider
        }
      }
    }

    throw lastErr ?? new Error('All LLM providers failed.');
  }
}
