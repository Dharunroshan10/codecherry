/**
 * Versioned AI Provider Rate Card in integer INR paise per 1,000,000 tokens.
 *
 * Pricing basis: conservative INR/USD rate + 15% FX & GST safety buffer (~₹100 / $1 USD = 10,000 paise / $1).
 * ALL calculations use BigInt ceiling division so:
 *   1. Zero floating-point drift ever occurs.
 *   2. Sub-paise non-zero token usage never rounds down to 0 paise.
 */

export const CURRENT_RATE_CARD_VERSION = '2026-12-v1' as const;

export type MeteredModelTier = 'fast' | 'reasoning';

export interface ModelRatePaisePer1M {
  model: string;
  tier: MeteredModelTier;
  /** Uncached input tokens cost in integer INR paise per 1,000,000 tokens. */
  inputPaisePer1M: number;
  /** Cached context input tokens cost in integer INR paise per 1,000,000 tokens. */
  cachedInputPaisePer1M: number;
  /** Output / candidate tokens cost in integer INR paise per 1,000,000 tokens. */
  outputPaisePer1M: number;
}

export const MODEL_RATE_CARD: Record<string, ModelRatePaisePer1M> = {
  // Fast triage tier (Pass A & high-speed fallback)
  'gemini-3.5-flash-lite': {
    model: 'gemini-3.5-flash-lite',
    tier: 'fast',
    inputPaisePer1M: 1_000, // ₹10 / 1M input tokens
    cachedInputPaisePer1M: 250, // ₹2.50 / 1M cached input tokens
    outputPaisePer1M: 4_000, // ₹40 / 1M output tokens
  },
  'gemini-2.5-flash-lite': {
    model: 'gemini-2.5-flash-lite',
    tier: 'fast',
    inputPaisePer1M: 1_000, // ₹10 / 1M input tokens
    cachedInputPaisePer1M: 250, // ₹2.50 / 1M cached input tokens
    outputPaisePer1M: 4_000, // ₹40 / 1M output tokens
  },
  'gemini-flash-lite-latest': {
    model: 'gemini-flash-lite-latest',
    tier: 'fast',
    inputPaisePer1M: 1_000,
    cachedInputPaisePer1M: 250,
    outputPaisePer1M: 4_000,
  },
  'gemini-2.0-flash-lite': {
    model: 'gemini-2.0-flash-lite',
    tier: 'fast',
    inputPaisePer1M: 800,
    cachedInputPaisePer1M: 200,
    outputPaisePer1M: 3_200,
  },
  // Balanced / Reasoning tier (Pass B review, Pass C judge, fix prompts)
  'gemini-2.5-flash': {
    model: 'gemini-2.5-flash',
    tier: 'reasoning',
    inputPaisePer1M: 3_000, // ₹30 / 1M input tokens
    cachedInputPaisePer1M: 750, // ₹7.50 / 1M cached input tokens
    outputPaisePer1M: 25_000, // ₹250 / 1M output tokens
  },
  'gemini-2.5-pro': {
    model: 'gemini-2.5-pro',
    tier: 'reasoning',
    inputPaisePer1M: 12_500, // ₹125 / 1M input tokens
    cachedInputPaisePer1M: 3_125, // ₹31.25 / 1M cached input tokens
    outputPaisePer1M: 100_000, // ₹1,000 / 1M output tokens
  },
};

/** Conservative fallback rate (gemini-2.5-pro) if an unrecognized model string is supplied. */
export const FALLBACK_CONSERVATIVE_RATE: ModelRatePaisePer1M = MODEL_RATE_CARD['gemini-2.5-pro'];

export function resolveModelRate(model: string): ModelRatePaisePer1M {
  const normalized = model.trim().toLowerCase().replace(/^models\//, '');
  if (normalized in MODEL_RATE_CARD) {
    return MODEL_RATE_CARD[normalized];
  }
  if (normalized.includes('flash-lite')) {
    return MODEL_RATE_CARD['gemini-2.5-flash-lite'];
  }
  if (normalized.includes('flash')) {
    return MODEL_RATE_CARD['gemini-2.5-flash'];
  }
  if (normalized.includes('pro')) {
    return MODEL_RATE_CARD['gemini-2.5-pro'];
  }
  return FALLBACK_CONSERVATIVE_RATE;
}

export interface CalculateCostPaiseInput {
  model: string;
  /** Uncached (standard) input tokens. */
  inputTokens: number;
  /** Context-cached input tokens (billed at reduced cached rate). */
  cachedInputTokens?: number;
  /** Generated output tokens (including thinking tokens if reported in candidatesTokenCount). */
  outputTokens: number;
}

const ONE_MILLION = 1_000_000n;

/**
 * Pure integer INR paise cost calculator using BigInt ceiling division.
 * Guarantees Math.ceil semantics without floating-point precision loss.
 */
export function calculateCostPaise(input: CalculateCostPaiseInput): number {
  const rate = resolveModelRate(input.model);

  const safeInput = Math.max(0, Math.trunc(Number.isFinite(input.inputTokens) ? input.inputTokens : 0));
  const safeCached = Math.max(
    0,
    Math.trunc(Number.isFinite(input.cachedInputTokens ?? 0) ? (input.cachedInputTokens ?? 0) : 0),
  );
  const safeOutput = Math.max(
    0,
    Math.trunc(Number.isFinite(input.outputTokens) ? input.outputTokens : 0),
  );

  const numerator =
    BigInt(safeInput) * BigInt(rate.inputPaisePer1M) +
    BigInt(safeCached) * BigInt(rate.cachedInputPaisePer1M) +
    BigInt(safeOutput) * BigInt(rate.outputPaisePer1M);

  if (numerator === 0n) return 0;

  const ceilPaise = (numerator + ONE_MILLION - 1n) / ONE_MILLION;
  return Number(ceilPaise);
}

/**
 * Normalizes Google GenAI `usageMetadata` into non-overlapping uncached input,
 * cached input, and output token counts.
 * (In Gemini responses, `promptTokenCount` includes `cachedContentTokenCount`.)
 */
export function normalizeGeminiUsageMetadata(usage?: {
  promptTokenCount?: number | null;
  candidatesTokenCount?: number | null;
  cachedContentTokenCount?: number | null;
  thoughtsTokenCount?: number | null;
}): {
  inputTokens: number;
  cachedInputTokens: number;
  outputTokens: number;
} {
  const totalPrompt = Math.max(0, Math.trunc(usage?.promptTokenCount ?? 0));
  const cached = Math.min(totalPrompt, Math.max(0, Math.trunc(usage?.cachedContentTokenCount ?? 0)));
  const uncachedInput = Math.max(0, totalPrompt - cached);
  const candidates = Math.max(0, Math.trunc(usage?.candidatesTokenCount ?? 0));
  const thoughts = Math.max(0, Math.trunc(usage?.thoughtsTokenCount ?? 0));
  return {
    inputTokens: uncachedInput,
    cachedInputTokens: cached,
    outputTokens: candidates + thoughts,
  };
}

/**
 * Fallback character-based token estimate used ONLY when a client aborts a stream
 * before Gemini emits its final usageMetadata chunk (`was_estimated: true`).
 */
export function estimateTokensFromText(text: string): number {
  if (!text) return 0;
  return Math.max(1, Math.ceil(text.length / 4));
}
