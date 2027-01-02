/**
 * CodeCherry Master Metered Gemini Gateway
 *
 * SINGLE ENTRY POINT for every AI call in the codebase (Pass A, Pass B, Pass C,
 * Fix Prompt Unlock, and Streaming Chat). Direct `@google/genai` imports are
 * strictly forbidden anywhere outside this module.
 *
 * Guarantees:
 * - Two-phase hold-and-settle metering backed by PostgreSQL FOR UPDATE RPCs.
 * - Strict maxOutputTokens caps + per-session budget ceiling (graceful partial halt).
 * - IST daily global spend circuit breaker + per-user RPM/TPM sliding window.
 * - Zero-credit-loss release on provider outage or Google Prepay depletion (HTTP 503 + urgent admin alert).
 * - Guaranteed `try / finally` settlement on streaming chat even if the client disconnects mid-stream.
 */

import { GoogleGenAI } from '@google/genai';
import {
  defaultAdminAlertDispatcher,
  defaultSpendGuard,
  type AdminAlertDispatcher,
  type SpendAndRateGuard,
} from '../../../server/billing/spendGuard.ts';
import {
  createRequestId,
  defaultWalletStore,
  type UsageFeatureTag,
  type WalletStoreInterface,
} from '../../../server/billing/walletStore.ts';
import { safeLog, scrubSecrets } from '../../../server/security/logScrubber.ts';
import {
  CURRENT_RATE_CARD_VERSION,
  calculateCostPaise,
  estimateTokensFromText,
  normalizeGeminiUsageMetadata,
  type MeteredModelTier,
} from './rate-card.ts';

export const DEFAULT_AUDIT_BUDGET_HOLD_PAISE = 3_500; // ₹35 max hold per full AI scan
export const DEFAULT_CHAT_BUDGET_HOLD_PAISE = 300; // ₹3 max hold per streaming chat reply
export const DEFAULT_FIX_UNLOCK_BUDGET_HOLD_PAISE = 500; // ₹5 max hold per fix prompt unlock

export class InsufficientCreditsError extends Error {
  public readonly statusCode = 402;
  public readonly code = 'INSUFFICIENT_CREDITS';
  public readonly upgradeUrl = '/billing';
  public readonly reason: string;

  constructor(reason: string, message?: string) {
    super(
      message ||
        (reason === 'insufficient_ai_budget'
          ? 'Your plan AI budget ceiling has been reached. Upgrade or add a Top-Up Pack to continue.'
          : 'Insufficient credits for this AI operation. Upgrade or add credits to continue.'),
    );
    this.name = 'InsufficientCreditsError';
    this.reason = reason;
  }

  public toHttpPayload() {
    return {
      code: this.code,
      error: this.message,
      reason: this.reason,
      upgradeUrl: this.upgradeUrl,
    };
  }
}

export class PrepayExhaustedError extends Error {
  public readonly statusCode = 503;
  public readonly code = 'SERVICE_TEMPORARILY_BUSY';

  constructor(
    message = 'CodeCherry AI service is temporarily busy. Your credits were not charged — please retry shortly.',
  ) {
    super(message);
    this.name = 'PrepayExhaustedError';
  }
}

export class RateLimitExceededError extends Error {
  public readonly statusCode = 429;
  public readonly code = 'RATE_LIMIT_EXCEEDED';
  public readonly retryAfterMs: number;

  constructor(message: string, retryAfterMs: number) {
    super(message);
    this.name = 'RateLimitExceededError';
    this.retryAfterMs = retryAfterMs;
  }
}

export class DailyBudgetCircuitOpenError extends Error {
  public readonly statusCode = 503;
  public readonly code = 'DAILY_AI_BUDGET_CAP_REACHED';

  constructor(message = 'CodeCherry daily AI safety ceiling reached. Your credits were not charged.') {
    super(message);
    this.name = 'DailyBudgetCircuitOpenError';
  }
}

export interface GeminiUsageMetadataLike {
  promptTokenCount?: number | null;
  candidatesTokenCount?: number | null;
  cachedContentTokenCount?: number | null;
  thoughtsTokenCount?: number | null;
}

export interface GeminiGenerateResultLike {
  text?: string;
  usageMetadata?: GeminiUsageMetadataLike;
  candidates?: Array<{ finishReason?: string }>;
}

export interface GeminiStreamChunkLike {
  text?: string;
  usageMetadata?: GeminiUsageMetadataLike;
}

export interface GeminiClientAdapter {
  generateContent(params: {
    model: string;
    contents: string;
    systemInstruction?: string;
    maxOutputTokens: number;
    temperature?: number;
    jsonSchema?: Record<string, unknown>;
    jsonMode?: boolean;
  }): Promise<GeminiGenerateResultLike>;

  generateContentStream(params: {
    model: string;
    contents: Array<{ role: 'user' | 'model'; parts: Array<{ text: string }> }>;
    systemInstruction?: string;
    maxOutputTokens: number;
    temperature?: number;
  }): Promise<AsyncIterable<GeminiStreamChunkLike>>;
}

function getMasterGeminiApiKey(): string {
  const key = (process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY || '').trim();
  return key;
}

export function isMasterGeminiConfigured(): boolean {
  return getMasterGeminiApiKey().length > 0;
}

const DEPRECATED_GEMINI_MODELS = new Set([
  'gemini-2.5-flash-lite',
  'gemini-2.0-flash-lite',
  'gemini-2.0-flash',
  'gemini-flash-lite-latest',
  'gemini-flash-latest',
  'gemini-2.5-pro',
  'gemini-1.5-flash',
  'gemini-1.5-pro',
]);

export function sanitizeGeminiModelName(rawModel: string | undefined | null, tier: MeteredModelTier): string {
  const fallback = tier === 'fast' ? 'gemini-3.5-flash-lite' : 'gemini-2.5-flash';
  const cleaned = (rawModel ?? '').trim().replace(/^models\//i, '');
  if (!cleaned || DEPRECATED_GEMINI_MODELS.has(cleaned.toLowerCase())) {
    return fallback;
  }
  return cleaned;
}

export function resolveModelForTier(tier: MeteredModelTier): string {
  if (tier === 'fast') {
    return sanitizeGeminiModelName(
      process.env.GOOGLE_FAST_MODEL || process.env.GEMINI_FAST_MODEL,
      'fast',
    );
  }
  return sanitizeGeminiModelName(
    process.env.GOOGLE_REASONING_MODEL || process.env.GEMINI_REASONING_MODEL,
    'reasoning',
  );
}

function isModelNotFoundOrUnavailableError(err: unknown): boolean {
  const obj = (err && typeof err === 'object' ? err : {}) as {
    status?: number;
    statusCode?: number;
    code?: string | number;
    message?: string;
  };
  const status = Number(obj.status ?? obj.statusCode ?? 0);
  const text = `${obj.code ?? ''} ${obj.message ?? String(err ?? '')}`;
  return (
    status === 404 ||
    /\b404\b|not.?found|no longer available|not supported for generateContent/i.test(text)
  );
}

function buildFallbackModelOrder(primaryModel: string): string[] {
  const order = [primaryModel, 'gemini-2.5-flash', 'gemini-3.5-flash-lite'];
  return [...new Set(order.filter(Boolean))];
}

let cachedAiStudioClient: GoogleGenAI | null = null;
let cachedAiStudioKey = '';
let cachedVertexClient: GoogleGenAI | null = null;
let cachedVertexKey = '';

function getSdkForMode(apiKey: string, useVertex: boolean): GoogleGenAI {
  if (useVertex) {
    if (!cachedVertexClient || cachedVertexKey !== apiKey) {
      cachedVertexClient = new GoogleGenAI({ vertexai: true, apiKey });
      cachedVertexKey = apiKey;
    }
    return cachedVertexClient;
  }
  if (!cachedAiStudioClient || cachedAiStudioKey !== apiKey) {
    cachedAiStudioClient = new GoogleGenAI({ apiKey });
    cachedAiStudioKey = apiKey;
  }
  return cachedAiStudioClient;
}

function isEndpointAuthMismatchError(err: unknown): boolean {
  const obj = (err && typeof err === 'object' ? err : {}) as {
    status?: number;
    statusCode?: number;
    message?: string;
  };
  const status = Number(obj.status ?? obj.statusCode ?? 0);
  const msg = String(obj.message ?? err ?? '');
  return (
    status === 401 ||
    status === 403 ||
    /aiplatform\.googleapis\.com|Agent Platform API|API_KEY_INVALID|PERMISSION_DENIED/i.test(msg)
  );
}

function getLiveGeminiAdapter(): GeminiClientAdapter {
  const apiKey = getMasterGeminiApiKey();
  if (!apiKey) {
    throw new Error('GEMINI_API_KEY is not configured on the server.');
  }
  // Google now issues `AQ.` keys for Google AI Studio too — default to AI Studio unless explicitly opted into Vertex Express,
  // and automatically try the alternate endpoint on 401/403 for `AQ.` keys so both key types work seamlessly.
  const preferVertex = process.env.GOOGLE_USE_VERTEX_EXPRESS === 'true';
  const modeOrder = apiKey.startsWith('AQ.') ? [preferVertex, !preferVertex] : [preferVertex];

  return {
    async generateContent(params) {
      const config: Record<string, unknown> = {
        maxOutputTokens: params.maxOutputTokens,
        temperature: params.temperature ?? 0.1,
      };
      if (params.systemInstruction) {
        config.systemInstruction = params.systemInstruction;
      }
      if (params.jsonSchema) {
        config.responseMimeType = 'application/json';
        config.responseSchema = params.jsonSchema;
      } else if (params.jsonMode) {
        config.responseMimeType = 'application/json';
      }

      const candidatesToTry = buildFallbackModelOrder(params.model);
      let lastErr: unknown = null;
      for (const useVertex of modeOrder) {
        const sdk = getSdkForMode(apiKey, useVertex);
        let shouldTryAlternateEndpoint = false;
        for (const candidateModel of candidatesToTry) {
          try {
            const response = await sdk.models.generateContent({
              model: candidateModel,
              contents: params.contents,
              config,
            });

            return {
              text: response.text ?? '',
              usageMetadata: response.usageMetadata,
              candidates: response.candidates?.map((c) => ({
                finishReason: typeof c.finishReason === 'string' ? c.finishReason : undefined,
              })),
            };
          } catch (err) {
            lastErr = err;
            if (isModelNotFoundOrUnavailableError(err)) {
              continue;
            }
            if (isEndpointAuthMismatchError(err) && modeOrder.length > 1) {
              shouldTryAlternateEndpoint = true;
              break;
            }
            throw err;
          }
        }
        if (!shouldTryAlternateEndpoint) break;
      }
      throw lastErr;
    },

    async generateContentStream(params) {
      const config: Record<string, unknown> = {
        maxOutputTokens: params.maxOutputTokens,
        temperature: params.temperature ?? 0.35,
      };
      if (params.systemInstruction) {
        config.systemInstruction = params.systemInstruction;
      }

      const candidatesToTry = buildFallbackModelOrder(params.model);
      let lastErr: unknown = null;
      for (const useVertex of modeOrder) {
        const sdk = getSdkForMode(apiKey, useVertex);
        let shouldTryAlternateEndpoint = false;
        for (const candidateModel of candidatesToTry) {
          try {
            const stream = await sdk.models.generateContentStream({
              model: candidateModel,
              contents: params.contents,
              config,
            });
            return stream as AsyncIterable<GeminiStreamChunkLike>;
          } catch (err) {
            lastErr = err;
            if (isModelNotFoundOrUnavailableError(err)) {
              continue;
            }
            if (isEndpointAuthMismatchError(err) && modeOrder.length > 1) {
              shouldTryAlternateEndpoint = true;
              break;
            }
            throw err;
          }
        }
        if (!shouldTryAlternateEndpoint) break;
      }
      throw lastErr;
    },
  };
}

/**
 * Detects Google Prepay depletion / billing / quota exhaustion errors.
 */
export function isPrepayOrQuotaDepletedError(err: unknown): boolean {
  if (!err || typeof err !== 'object') {
    const str = String(err ?? '');
    return /\b402\b|\b403\b|billing|prepay|quota.?exceeded|resource_exhausted|insufficient.?balance|credit.?exhausted/i.test(
      str,
    );
  }
  const obj = err as { status?: number; statusCode?: number; code?: string | number; message?: string };
  const status = Number(obj.status ?? obj.statusCode ?? 0);
  const msg = String(obj.message ?? '');
  const code = String(obj.code ?? '');

  if (status === 402 || status === 403) return true;
  if (status === 429 && /quota|resource_exhausted|billing|prepay|daily|limit/i.test(`${code} ${msg}`)) {
    return true;
  }
  return /\b402\b|billing.?disabled|prepay|quota.?exceeded|resource_exhausted|insufficient.?funds|payment.?required/i.test(
    `${code} ${msg}`,
  );
}

export interface MeteredCallInput {
  featureTag: UsageFeatureTag;
  modelTier: MeteredModelTier;
  modelOverride?: string;
  prompt: string;
  systemPrompt?: string;
  jsonSchema?: Record<string, unknown>;
  jsonMode?: boolean;
  maxOutputTokens: number;
  temperature?: number;
}

export interface MeteredCallResult {
  haltedForBudget: boolean;
  text: string;
  model: string;
  inputTokens: number;
  cachedInputTokens: number;
  outputTokens: number;
  costPaise: number;
  requestId: string;
  finishReason: string | null;
}

export interface MeteredGatewayDeps {
  walletStore?: WalletStoreInterface;
  spendGuard?: SpendAndRateGuard;
  geminiClient?: GeminiClientAdapter;
  alertDispatcher?: AdminAlertDispatcher;
}

async function maybeDispatchLowBalanceWarning(
  walletStore: WalletStoreInterface,
  alertDispatcher: AdminAlertDispatcher,
  remainingPaise: number,
): Promise<void> {
  try {
    const shouldAlert = await walletStore.shouldSendLowBalanceAlert(360);
    if (!shouldAlert) return;
    await walletStore.markLowBalanceAlertSent();
    await alertDispatcher.send({
      dedupKey: 'prepay_low_balance_warning',
      severity: 'WARNING',
      title: 'CodeCherry Google Prepay Balance Low',
      message: `Estimated Google Prepay balance dropped to ₹${(remainingPaise / 100).toFixed(2)} (${remainingPaise} paise). Top up Google AI Studio soon and record the manual top-up at /admin/margins.`,
      metadata: { estimatedPrepayPaiseRemaining: remainingPaise },
    });
  } catch {
    // Non-fatal alert check
  }
}

/**
 * Entry Point 1: Multi-Step Metered Audit Session (Pass A + N Pass B + N Pass C under ONE parent reservation).
 */
export async function runMeteredAuditSession<T>(params: {
  userId: string;
  auditId: string;
  idempotencyKey: string;
  creditsNeeded?: number;
  budgetPaiseHold?: number;
  runPasses: (ctx: {
    reservationId: string;
    remainingBudgetPaise: () => number;
    sessionCostPaise: () => number;
    meteredCall: (call: MeteredCallInput) => Promise<MeteredCallResult>;
  }) => Promise<T>;
  deps?: MeteredGatewayDeps;
}): Promise<{
  result: T;
  reservationId: string;
  totalCostPaise: number;
  callsMade: number;
  haltedEarlyForBudget: boolean;
}> {
  const walletStore = params.deps?.walletStore ?? defaultWalletStore;
  const spendGuard = params.deps?.spendGuard ?? defaultSpendGuard;
  const alertDispatcher = params.deps?.alertDispatcher ?? defaultAdminAlertDispatcher;
  const creditsNeeded = params.creditsNeeded ?? 1;
  const budgetPaiseHold = params.budgetPaiseHold ?? DEFAULT_AUDIT_BUDGET_HOLD_PAISE;

  // Phase 1: Atomic Pre-Flight Reserve (SELECT ... FOR UPDATE)
  const reservation = await walletStore.reserveCredits({
    userId: params.userId,
    idempotencyKey: params.idempotencyKey,
    auditId: params.auditId,
    creditType: 'scan',
    creditsNeeded,
    budgetPaiseHold,
  });

  if (!reservation.ok || !reservation.reservationId) {
    throw new InsufficientCreditsError(reservation.reason);
  }

  const reservationId = reservation.reservationId;
  let sessionCostPaise = 0;
  let callsMade = 0;
  let haltedEarlyForBudget = false;
  let settledOrReleased = false;

  const meteredCall = async (call: MeteredCallInput): Promise<MeteredCallResult> => {
    const model = call.modelOverride || resolveModelForTier(call.modelTier);
    const boundedMaxOutput = Math.max(64, Math.min(8192, Math.trunc(call.maxOutputTokens)));

    // Session budget protection: gracefully halt low-priority packets before exceeding hold
    const softStopThreshold = Math.floor(budgetPaiseHold * 0.92);
    if (sessionCostPaise >= softStopThreshold) {
      haltedEarlyForBudget = true;
      return {
        haltedForBudget: true,
        text: '',
        model,
        inputTokens: 0,
        cachedInputTokens: 0,
        outputTokens: 0,
        costPaise: 0,
        requestId: createRequestId('budget_halt'),
        finishReason: 'BUDGET_HALT',
      };
    }

    const estPromptTokens =
      estimateTokensFromText(call.prompt) + estimateTokensFromText(call.systemPrompt ?? '');
    const permit = await spendGuard.checkPermit({
      userId: params.userId,
      estimatedTokens: estPromptTokens + boundedMaxOutput,
      projectedCostPaise: Math.max(1, calculateCostPaise({
        model,
        inputTokens: estPromptTokens,
        outputTokens: Math.min(boundedMaxOutput, 512),
      })),
    });

    if (!permit.allowed) {
      if (permit.reason === 'global_daily_cap_reached') {
        throw new DailyBudgetCircuitOpenError();
      }
      throw new RateLimitExceededError(
        `AI rate limit reached (${permit.reason}). Please retry in ${Math.ceil(permit.retryAfterMs / 1000)}s.`,
        permit.retryAfterMs,
      );
    }

    const gemini = params.deps?.geminiClient ?? getLiveGeminiAdapter();
    const requestId = createRequestId(call.featureTag);

    try {
      const response = await gemini.generateContent({
        model,
        contents: call.prompt,
        systemInstruction: call.systemPrompt,
        maxOutputTokens: boundedMaxOutput,
        temperature: call.temperature,
        jsonSchema: call.jsonSchema,
        jsonMode: call.jsonMode,
      });

      const text = response.text ?? '';
      const hasUsage = Boolean(
        response.usageMetadata &&
          ((response.usageMetadata.promptTokenCount ?? 0) > 0 ||
            (response.usageMetadata.candidatesTokenCount ?? 0) > 0),
      );
      const usage = hasUsage
        ? normalizeGeminiUsageMetadata(response.usageMetadata)
        : {
            inputTokens: estPromptTokens,
            cachedInputTokens: 0,
            outputTokens: estimateTokensFromText(text),
          };

      const costPaise = calculateCostPaise({
        model,
        inputTokens: usage.inputTokens,
        cachedInputTokens: usage.cachedInputTokens,
        outputTokens: usage.outputTokens,
      });

      await walletStore.recordAiUsage({
        requestId,
        reservationId,
        userId: params.userId,
        auditId: params.auditId,
        featureTag: call.featureTag,
        modelName: model,
        rateCardVersion: CURRENT_RATE_CARD_VERSION,
        inputTokens: usage.inputTokens,
        cachedInputTokens: usage.cachedInputTokens,
        outputTokens: usage.outputTokens,
        costPaise,
        wasEstimated: !hasUsage,
      });

      await spendGuard.addGlobalDailySpendPaise(costPaise);
      sessionCostPaise += costPaise;
      callsMade += 1;

      return {
        haltedForBudget: false,
        text,
        model,
        inputTokens: usage.inputTokens,
        cachedInputTokens: usage.cachedInputTokens,
        outputTokens: usage.outputTokens,
        costPaise,
        requestId,
        finishReason: response.candidates?.[0]?.finishReason ?? null,
      };
    } catch (err) {
      if (isPrepayOrQuotaDepletedError(err)) {
        await alertDispatcher.send({
          dedupKey: 'google_prepay_exhausted',
          severity: 'URGENT',
          title: 'Google Prepay Exhausted',
          message: 'URGENT: CodeCherry Google Prepay balance exhausted — manual refill needed.',
          metadata: {
            auditId: params.auditId,
            model,
            featureTag: call.featureTag,
          },
        });
        throw new PrepayExhaustedError();
      }
      throw err;
    }
  };

  try {
    const result = await params.runPasses({
      reservationId,
      remainingBudgetPaise: () => Math.max(0, budgetPaiseHold - sessionCostPaise),
      sessionCostPaise: () => sessionCostPaise,
      meteredCall,
    });

    // Phase 3: Atomic Settle (Once)
    const settled = await walletStore.settleReservation({
      reservationId,
      actualCostPaise: sessionCostPaise,
      creditsConsumed: creditsNeeded,
    });
    settledOrReleased = true;

    if (settled.lowBalanceTriggered) {
      await maybeDispatchLowBalanceWarning(
        walletStore,
        alertDispatcher,
        settled.prepayRemainingPaise,
      );
    }

    return {
      result,
      reservationId,
      totalCostPaise: settled.actualCostPaise,
      callsMade,
      haltedEarlyForBudget,
    };
  } catch (err) {
    // Phase 4: Failure Release / Zero Credit Loss
    if (!settledOrReleased) {
      const reason =
        err instanceof PrepayExhaustedError
          ? 'prepay_exhausted'
          : err instanceof DailyBudgetCircuitOpenError
            ? 'daily_budget_cap'
            : err instanceof RateLimitExceededError
              ? 'rate_limited'
              : 'provider_or_pipeline_error';
      await walletStore.releaseReservation({ reservationId, reason }).catch((relErr) => {
        safeLog('error', `Failed to release reservation ${reservationId}: ${scrubSecrets(String(relErr))}`);
      });
    }
    throw err;
  }
}

export interface ChatMessageInput {
  role: 'user' | 'assistant' | 'model';
  content: string;
}

/**
 * Entry Point 2: Metered Streaming Chat with guaranteed `try / finally` mid-stream abort settlement.
 */
export async function runMeteredChatStream(params: {
  userId: string;
  auditId: string | null;
  idempotencyKey: string;
  messages: ChatMessageInput[];
  systemPrompt?: string;
  modelTier?: MeteredModelTier;
  maxOutputTokens?: number;
  budgetPaiseHold?: number;
  signal?: AbortSignal;
  onChunk: (chunkText: string) => void | Promise<void>;
  deps?: MeteredGatewayDeps;
}): Promise<{
  text: string;
  reservationId: string;
  costPaise: number;
  wasEstimated: boolean;
  aborted: boolean;
  model: string;
}> {
  const walletStore = params.deps?.walletStore ?? defaultWalletStore;
  const spendGuard = params.deps?.spendGuard ?? defaultSpendGuard;
  const alertDispatcher = params.deps?.alertDispatcher ?? defaultAdminAlertDispatcher;
  const budgetPaiseHold = params.budgetPaiseHold ?? DEFAULT_CHAT_BUDGET_HOLD_PAISE;
  const model = resolveModelForTier(params.modelTier ?? 'reasoning');
  const maxOutputTokens = Math.max(64, Math.min(3072, Math.trunc(params.maxOutputTokens ?? 1800)));

  // Phase 1: Atomic Pre-Flight Reserve (1 chat credit + ₹3 hold)
  const reservation = await walletStore.reserveCredits({
    userId: params.userId,
    idempotencyKey: params.idempotencyKey,
    auditId: params.auditId,
    creditType: 'chat',
    creditsNeeded: 1,
    budgetPaiseHold,
  });

  if (!reservation.ok || !reservation.reservationId) {
    throw new InsufficientCreditsError(reservation.reason);
  }

  const reservationId = reservation.reservationId;
  const promptCharText =
    (params.systemPrompt ?? '') + params.messages.map((m) => m.content).join('\n');
  const estimatedPromptTokens = estimateTokensFromText(promptCharText);

  const permit = await spendGuard.checkPermit({
    userId: params.userId,
    estimatedTokens: estimatedPromptTokens + maxOutputTokens,
    projectedCostPaise: Math.max(
      1,
      calculateCostPaise({ model, inputTokens: estimatedPromptTokens, outputTokens: 256 }),
    ),
  });

  if (!permit.allowed) {
    await walletStore.releaseReservation({ reservationId, reason: permit.reason });
    if (permit.reason === 'global_daily_cap_reached') {
      throw new DailyBudgetCircuitOpenError();
    }
    throw new RateLimitExceededError(
      `Chat rate limit exceeded (${permit.reason}).`,
      permit.retryAfterMs,
    );
  }

  let accumulatedText = '';
  let lastUsageMetadata: GeminiUsageMetadataLike | undefined;
  let aborted = false;
  let providerFailedBeforeOutput = false;
  let thrownError: unknown = null;

  try {
    const gemini = params.deps?.geminiClient ?? getLiveGeminiAdapter();
    const contents = params.messages.map((m) => ({
      role: (m.role === 'assistant' || m.role === 'model' ? 'model' : 'user') as 'user' | 'model',
      parts: [{ text: m.content }],
    }));

    const stream = await gemini.generateContentStream({
      model,
      contents,
      systemInstruction: params.systemPrompt,
      maxOutputTokens,
      temperature: 0.2,
    });

    for await (const chunk of stream) {
      if (chunk.usageMetadata) {
        lastUsageMetadata = chunk.usageMetadata;
      }
      if (params.signal?.aborted) {
        aborted = true;
        break;
      }
      const chunkText = chunk.text ?? '';
      if (chunkText) {
        accumulatedText += chunkText;
        await params.onChunk(chunkText);
      }
      if (params.signal?.aborted) {
        aborted = true;
        break;
      }
    }
  } catch (err) {
    if (params.signal?.aborted || (err instanceof Error && err.name === 'AbortError')) {
      aborted = true;
    } else if (isPrepayOrQuotaDepletedError(err)) {
      providerFailedBeforeOutput = accumulatedText.length === 0;
      await alertDispatcher.send({
        dedupKey: 'google_prepay_exhausted',
        severity: 'URGENT',
        title: 'Google Prepay Exhausted',
        message: 'URGENT: CodeCherry Google Prepay balance exhausted — manual refill needed.',
        metadata: { auditId: params.auditId, model, featureTag: 'chat' },
      });
      thrownError = new PrepayExhaustedError();
    } else {
      providerFailedBeforeOutput = accumulatedText.length === 0;
      thrownError = err;
    }
  } finally {
    // Guaranteed settlement or release: silent mid-stream disconnects NEVER drain the Master Pool for free
    if (providerFailedBeforeOutput && !aborted) {
      await walletStore
        .releaseReservation({
          reservationId,
          reason: thrownError instanceof PrepayExhaustedError ? 'prepay_exhausted' : 'chat_provider_error',
        })
        .catch(() => undefined);
    } else {
      const hasExactUsage = Boolean(
        lastUsageMetadata &&
          ((lastUsageMetadata.promptTokenCount ?? 0) > 0 ||
            (lastUsageMetadata.candidatesTokenCount ?? 0) > 0),
      );
      const wasEstimated = !hasExactUsage;
      const usage = hasExactUsage
        ? normalizeGeminiUsageMetadata(lastUsageMetadata)
        : {
            inputTokens: estimatedPromptTokens,
            cachedInputTokens: 0,
            outputTokens: estimateTokensFromText(accumulatedText),
          };

      const costPaise = calculateCostPaise({
        model,
        inputTokens: usage.inputTokens,
        cachedInputTokens: usage.cachedInputTokens,
        outputTokens: usage.outputTokens,
      });

      await walletStore
        .recordAiUsage({
          requestId: createRequestId('chat'),
          reservationId,
          userId: params.userId,
          auditId: params.auditId,
          featureTag: 'chat',
          modelName: model,
          rateCardVersion: CURRENT_RATE_CARD_VERSION,
          inputTokens: usage.inputTokens,
          cachedInputTokens: usage.cachedInputTokens,
          outputTokens: usage.outputTokens,
          costPaise,
          wasEstimated,
        })
        .catch(() => undefined);

      await spendGuard.addGlobalDailySpendPaise(costPaise).catch(() => undefined);

      const settled = await walletStore
        .settleReservation({
          reservationId,
          actualCostPaise: costPaise,
          creditsConsumed: 1,
        })
        .catch(() => null);

      if (settled?.lowBalanceTriggered) {
        await maybeDispatchLowBalanceWarning(
          walletStore,
          alertDispatcher,
          settled.prepayRemainingPaise,
        );
      }
    }
  }

  if (thrownError) {
    throw thrownError;
  }

  const hasExactUsage = Boolean(
    lastUsageMetadata &&
      ((lastUsageMetadata.promptTokenCount ?? 0) > 0 ||
        (lastUsageMetadata.candidatesTokenCount ?? 0) > 0),
  );
  const finalUsage = hasExactUsage
    ? normalizeGeminiUsageMetadata(lastUsageMetadata)
    : {
        inputTokens: estimatedPromptTokens,
        cachedInputTokens: 0,
        outputTokens: estimateTokensFromText(accumulatedText),
      };
  const finalCostPaise = calculateCostPaise({
    model,
    inputTokens: finalUsage.inputTokens,
    cachedInputTokens: finalUsage.cachedInputTokens,
    outputTokens: finalUsage.outputTokens,
  });

  return {
    text: accumulatedText,
    reservationId,
    costPaise: finalCostPaise,
    wasEstimated: !hasExactUsage,
    aborted,
    model,
  };
}

/**
 * Entry Point 3: Metered Fix Prompt Unlock (1 fix_unlock credit + ₹5 hold).
 */
export async function runMeteredFixUnlock(params: {
  userId: string;
  auditId: string;
  idempotencyKey: string;
  prompt: string;
  systemPrompt?: string;
  maxOutputTokens?: number;
  deps?: MeteredGatewayDeps;
}): Promise<{
  text: string;
  reservationId: string;
  costPaise: number;
  model: string;
}> {
  const walletStore = params.deps?.walletStore ?? defaultWalletStore;
  const spendGuard = params.deps?.spendGuard ?? defaultSpendGuard;
  const alertDispatcher = params.deps?.alertDispatcher ?? defaultAdminAlertDispatcher;
  const model = resolveModelForTier('reasoning');
  const maxOutputTokens = Math.max(128, Math.min(2048, Math.trunc(params.maxOutputTokens ?? 1200)));

  const reservation = await walletStore.reserveCredits({
    userId: params.userId,
    idempotencyKey: params.idempotencyKey,
    auditId: params.auditId,
    creditType: 'fix_unlock',
    creditsNeeded: 1,
    budgetPaiseHold: DEFAULT_FIX_UNLOCK_BUDGET_HOLD_PAISE,
  });

  if (!reservation.ok || !reservation.reservationId) {
    throw new InsufficientCreditsError(reservation.reason);
  }

  const reservationId = reservation.reservationId;
  const estPrompt = estimateTokensFromText(params.prompt) + estimateTokensFromText(params.systemPrompt ?? '');

  try {
    const permit = await spendGuard.checkPermit({
      userId: params.userId,
      estimatedTokens: estPrompt + maxOutputTokens,
      projectedCostPaise: calculateCostPaise({ model, inputTokens: estPrompt, outputTokens: 512 }),
    });
    if (!permit.allowed) {
      throw permit.reason === 'global_daily_cap_reached'
        ? new DailyBudgetCircuitOpenError()
        : new RateLimitExceededError(`Rate limit exceeded (${permit.reason}).`, permit.retryAfterMs);
    }

    const gemini = params.deps?.geminiClient ?? getLiveGeminiAdapter();
    const response = await gemini.generateContent({
      model,
      contents: params.prompt,
      systemInstruction: params.systemPrompt,
      maxOutputTokens,
      temperature: 0.1,
    });

    const text = response.text ?? '';
    const hasUsage = Boolean(response.usageMetadata);
    const usage = hasUsage
      ? normalizeGeminiUsageMetadata(response.usageMetadata)
      : { inputTokens: estPrompt, cachedInputTokens: 0, outputTokens: estimateTokensFromText(text) };
    const costPaise = calculateCostPaise({
      model,
      inputTokens: usage.inputTokens,
      cachedInputTokens: usage.cachedInputTokens,
      outputTokens: usage.outputTokens,
    });

    await walletStore.recordAiUsage({
      requestId: createRequestId('fix_unlock'),
      reservationId,
      userId: params.userId,
      auditId: params.auditId,
      featureTag: 'fix_unlock',
      modelName: model,
      rateCardVersion: CURRENT_RATE_CARD_VERSION,
      inputTokens: usage.inputTokens,
      cachedInputTokens: usage.cachedInputTokens,
      outputTokens: usage.outputTokens,
      costPaise,
      wasEstimated: !hasUsage,
    });
    await spendGuard.addGlobalDailySpendPaise(costPaise);

    const settled = await walletStore.settleReservation({
      reservationId,
      actualCostPaise: costPaise,
      creditsConsumed: 1,
    });
    if (settled.lowBalanceTriggered) {
      await maybeDispatchLowBalanceWarning(walletStore, alertDispatcher, settled.prepayRemainingPaise);
    }

    return { text, reservationId, costPaise: settled.actualCostPaise, model };
  } catch (err) {
    if (isPrepayOrQuotaDepletedError(err)) {
      await alertDispatcher.send({
        dedupKey: 'google_prepay_exhausted',
        severity: 'URGENT',
        title: 'Google Prepay Exhausted',
        message: 'URGENT: CodeCherry Google Prepay balance exhausted — manual refill needed.',
        metadata: { auditId: params.auditId, model, featureTag: 'fix_unlock' },
      });
      await walletStore.releaseReservation({ reservationId, reason: 'prepay_exhausted' });
      throw new PrepayExhaustedError();
    }
    await walletStore.releaseReservation({ reservationId, reason: 'fix_unlock_error' }).catch(() => undefined);
    throw err;
  }
}
