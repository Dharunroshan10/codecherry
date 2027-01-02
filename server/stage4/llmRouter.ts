import { scrubSecrets } from '../security/logScrubber.ts';
import type { LlmTelemetry } from '../types.ts';

export type ModelTier = 'fast' | 'reasoning' | 'judge';

export interface LlmProviderConfig {
  provider: LlmTelemetry['provider'];
  fastModel: string | null;
  reasoningModel: string | null;
  judgeModel?: string | null;
  apiKey: string | null;
  baseUrl: string | null;
}

const DEPRECATED_GOOGLE_MODELS = new Set([
  'gemini-2.5-flash-lite',
  'gemini-2.0-flash-lite',
  'gemini-2.0-flash',
  'gemini-flash-lite-latest',
  'gemini-flash-latest',
  'gemini-2.5-pro',
  'gemini-1.5-flash',
  'gemini-1.5-pro',
]);

function normalizeGoogleModel(raw: string | undefined | null, fallback: string): string {
  const cleaned = (raw ?? '').trim().replace(/^models\//i, '');
  if (!cleaned || DEPRECATED_GOOGLE_MODELS.has(cleaned.toLowerCase())) {
    return fallback;
  }
  return cleaned;
}

export function buildGoogleProviderConfig(apiKey: string): LlmProviderConfig {
  // Google now issues `AQ.` keys for Google AI Studio as well as Vertex Express.
  // Default to AI Studio (`generativelanguage.googleapis.com`) unless explicitly opted into Vertex Express.
  const useVertex = process.env.GOOGLE_USE_VERTEX_EXPRESS === 'true';
  return {
    provider: useVertex ? 'vertex_express' : 'gemini',
    fastModel: normalizeGoogleModel(
      process.env.GOOGLE_FAST_MODEL || process.env.AUDIT_FAST_MODEL,
      'gemini-3.5-flash-lite',
    ),
    reasoningModel: normalizeGoogleModel(
      process.env.GOOGLE_REASONING_MODEL || process.env.AUDIT_REASONING_MODEL,
      'gemini-2.5-flash',
    ),
    judgeModel: normalizeGoogleModel(
      process.env.GOOGLE_JUDGE_MODEL || process.env.AUDIT_JUDGE_MODEL,
      'gemini-2.5-flash',
    ),
    apiKey,
    baseUrl: useVertex
      ? 'https://aiplatform.googleapis.com/v1/publishers/google'
      : 'https://generativelanguage.googleapis.com/v1beta',
  };
}

export function buildNvidiaProviderConfig(apiKey: string): LlmProviderConfig {
  return {
    provider: 'nvidia',
    fastModel:
      process.env.NVIDIA_FAST_MODEL?.trim() ||
      'nvidia/nemotron-3.5-lightning-30b-a3b',
    reasoningModel:
      process.env.NVIDIA_REASONING_MODEL?.trim() ||
      'qwen/qwen4-35b-a3b',
    judgeModel:
      process.env.NVIDIA_JUDGE_MODEL?.trim() ||
      'nvidia/nemotron-3.5-lightning-30b-a3b',
    apiKey,
    baseUrl: (process.env.NVIDIA_BASE_URL?.trim() || 'https://integrate.api.nvidia.com/v1').replace(/\/+$/, ''),
  };
}

export function buildAnthropicProviderConfig(apiKey: string): LlmProviderConfig {
  const baseModel = process.env.ANTHROPIC_MODEL?.trim() || 'claude-3-5-sonnet-20241022';
  return {
    provider: 'anthropic',
    fastModel: process.env.AUDIT_FAST_MODEL?.trim() || 'claude-3-5-haiku-20241022',
    reasoningModel: process.env.AUDIT_REASONING_MODEL?.trim() || baseModel,
    judgeModel: process.env.AUDIT_JUDGE_MODEL?.trim() || baseModel,
    apiKey,
    baseUrl: (process.env.ANTHROPIC_BASE_URL?.trim() || 'https://api.anthropic.com').replace(/\/+$/, '').replace(/\/v1$/i, ''),
  };
}

export function buildOpenAiProviderConfig(apiKey: string): LlmProviderConfig {
  return {
    provider: 'openai',
    fastModel: process.env.AUDIT_FAST_MODEL?.trim() || 'gpt-4o-mini',
    reasoningModel: process.env.AUDIT_REASONING_MODEL?.trim() || 'o3-mini',
    judgeModel: process.env.AUDIT_JUDGE_MODEL?.trim() || 'gpt-4o-mini',
    apiKey,
    baseUrl: (process.env.OPENAI_BASE_URL?.trim() || 'https://api.openai.com/v1').replace(/\/+$/, ''),
  };
}

/**
 * Returns the ordered failover chain:
 * Primary Google/Anthropic/OpenAI -> Automatic NVIDIA NIM failover on credit exhaustion / 429 / 5xx.
 */
export function resolveAllLlmProviders(): LlmProviderConfig[] {
  const providers: LlmProviderConfig[] = [];
  const geminiKey = (process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY)?.trim() || null;
  const nvidiaKey = (process.env.NVIDIA_API_KEY || process.env.NVIDIA_NIM_API_KEY)?.trim() || null;
  const anthropicKey = process.env.ANTHROPIC_API_KEY?.trim() || null;
  const openaiKey = process.env.OPENAI_API_KEY?.trim() || null;

  if (geminiKey) providers.push(buildGoogleProviderConfig(geminiKey));
  if (openaiKey) providers.push(buildOpenAiProviderConfig(openaiKey));
  if (nvidiaKey) providers.push(buildNvidiaProviderConfig(nvidiaKey));
  if (anthropicKey) providers.push(buildAnthropicProviderConfig(anthropicKey));

  return providers;
}

export function detectLlmConfig(): LlmProviderConfig {
  const all = resolveAllLlmProviders();
  if (all.length > 0) return all[0];
  return {
    provider: 'none',
    fastModel: null,
    reasoningModel: null,
    judgeModel: null,
    apiKey: null,
    baseUrl: null,
  };
}

export interface LlmCallResult {
  text: string;
  promptTokens: number;
  completionTokens: number;
  model: string;
  provider: LlmTelemetry['provider'];
  finishReason: string | null;
}

export interface RoutedChatTurn {
  role: 'user' | 'assistant';
  content: string;
}

export async function callRoutedLlm(params: {
  tier: ModelTier;
  system: string;
  prompt: string;
  messages?: RoutedChatTurn[];
  maxTokens?: number;
  timeoutMs?: number;
  temperature?: number;
  jsonMode?: boolean;
  modelOverride?: string;
  config?: LlmProviderConfig;
}): Promise<LlmCallResult> {
  const cfg = params.config ?? detectLlmConfig();
  if (cfg.provider === 'none' || !cfg.apiKey) {
    throw new Error('NO_LLM_KEY');
  }

  const model =
    params.modelOverride ||
    (params.tier === 'fast'
      ? cfg.fastModel
      : params.tier === 'judge'
        ? cfg.judgeModel ?? cfg.fastModel ?? cfg.reasoningModel
        : cfg.reasoningModel) ||
    '';
  const maxTokens = params.maxTokens ?? 1800;
  const timeoutMs = params.timeoutMs ?? 25_000;
  const temperature = params.temperature ?? 0.1;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    if (cfg.provider === 'anthropic') {
      const res = await fetch(`${cfg.baseUrl}/v1/messages`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': cfg.apiKey,
          'anthropic-version': '2023-06-01',
        },
        signal: controller.signal,
        body: JSON.stringify({
          model,
          max_tokens: maxTokens,
          temperature,
          system: params.system,
          messages: [{ role: 'user', content: params.prompt }],
        }),
      });
      if (!res.ok) {
        const body = await res.text().catch(() => '');
        throw new Error(`Anthropic HTTP ${res.status}: ${scrubSecrets(body.slice(0, 180))}`);
      }
      const data = (await res.json()) as {
        stop_reason?: string;
        content?: Array<{ type: string; text?: string }>;
        usage?: { input_tokens?: number; output_tokens?: number };
      };
      const text = (data.content ?? [])
        .filter((c) => c.type === 'text' && typeof c.text === 'string')
        .map((c) => c.text)
        .join('\n');
      return {
        text,
        promptTokens: data.usage?.input_tokens ?? 0,
        completionTokens: data.usage?.output_tokens ?? 0,
        model,
        provider: 'anthropic',
        finishReason: data.stop_reason ?? null,
      };
    }

    if (cfg.provider === 'gemini' || cfg.provider === 'vertex_express') {
      const candidateModels = [...new Set([model, 'gemini-2.5-flash', 'gemini-3.5-flash-lite'].filter(Boolean))];
      const altBaseUrl =
        cfg.baseUrl?.includes('aiplatform.googleapis.com')
          ? 'https://generativelanguage.googleapis.com/v1beta'
          : 'https://aiplatform.googleapis.com/v1/publishers/google';
      const baseUrls = cfg.apiKey.trim().startsWith('AQ.')
        ? [cfg.baseUrl, altBaseUrl]
        : [cfg.baseUrl];
      const geminiContents =
        params.messages && params.messages.length > 0
          ? params.messages.map((m) => ({
              role: m.role === 'assistant' ? 'model' : 'user',
              parts: [{ text: m.content }],
            }))
          : [{ role: 'user', parts: [{ text: params.prompt }] }];

      let lastGeminiErr: Error | null = null;
      for (const baseUrl of baseUrls) {
        let tryAltEndpoint = false;
        for (const candidateModel of candidateModels) {
          const endpoint = `${baseUrl}/models/${encodeURIComponent(candidateModel)}:generateContent?key=${encodeURIComponent(cfg.apiKey)}`;
          const res = await fetch(endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            signal: controller.signal,
            body: JSON.stringify({
              systemInstruction: { parts: [{ text: params.system }] },
              contents: geminiContents,
              generationConfig: {
                maxOutputTokens: maxTokens,
                temperature,
                ...(params.jsonMode ? { responseMimeType: 'application/json' } : {}),
              },
            }),
          });
          if (!res.ok) {
            const body = await res.text().catch(() => '');
            lastGeminiErr = new Error(`Gemini HTTP ${res.status}: ${scrubSecrets(body.slice(0, 180))}`);
            if (res.status === 404) {
              continue;
            }
            if ((res.status === 401 || res.status === 403) && baseUrls.length > 1) {
              tryAltEndpoint = true;
              break;
            }
            throw lastGeminiErr;
          }
          const data = (await res.json()) as {
            candidates?: Array<{
              finishReason?: string;
              content?: { parts?: Array<{ text?: string }> };
            }>;
            usageMetadata?: { promptTokenCount?: number; candidatesTokenCount?: number };
          };
          const cand = data.candidates?.[0];
          const text = (cand?.content?.parts ?? [])
            .map((p) => p.text ?? '')
            .join('\n');
          return {
            text,
            promptTokens: data.usageMetadata?.promptTokenCount ?? 0,
            completionTokens: data.usageMetadata?.candidatesTokenCount ?? 0,
            model: candidateModel,
            provider: baseUrl?.includes('aiplatform.googleapis.com') ? 'vertex_express' : 'gemini',
            finishReason: cand?.finishReason ?? null,
          };
        }
        if (!tryAltEndpoint) break;
      }
      throw lastGeminiErr ?? new Error('Gemini request failed.');
    }

    // OpenAI-compatible & NVIDIA NIM
    const chatMessages =
      params.messages && params.messages.length > 0
        ? [{ role: 'system', content: params.system }, ...params.messages]
        : [
            { role: 'system', content: params.system },
            { role: 'user', content: params.prompt },
          ];

    const bodyPayload: Record<string, unknown> = {
      model,
      max_tokens: maxTokens,
      temperature,
      messages: chatMessages,
    };
    if (cfg.provider === 'nvidia') {
      // Keep NVIDIA Nemotron/Qwen fast & clean without leaking thinking prose into chat or JSON
      bodyPayload.chat_template_kwargs = { enable_thinking: false };
    }
    if (cfg.provider === 'openai' && params.jsonMode) {
      bodyPayload.response_format = { type: 'json_object' };
    }

    const res = await fetch(`${cfg.baseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${cfg.apiKey}`,
      },
      signal: controller.signal,
      body: JSON.stringify(bodyPayload),
    });
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      throw new Error(`${cfg.provider === 'nvidia' ? 'NVIDIA' : 'OpenAI'} HTTP ${res.status}: ${scrubSecrets(body.slice(0, 180))}`);
    }
    const data = (await res.json()) as {
      choices?: Array<{
        finish_reason?: string;
        message?: { content?: string | null; reasoning_content?: string | null };
      }>;
      usage?: { prompt_tokens?: number; completion_tokens?: number };
    };
    const choice = data.choices?.[0];
    const contentText = choice?.message?.content ?? choice?.message?.reasoning_content ?? '';
    return {
      text: contentText,
      promptTokens: data.usage?.prompt_tokens ?? 0,
      completionTokens: data.usage?.completion_tokens ?? 0,
      model,
      provider: cfg.provider,
      finishReason: choice?.finish_reason ?? null,
    };
  } finally {
    clearTimeout(timer);
  }
}

export function stripThinkingProse(text: string): string {
  return text
    .replace(/<think>[\s\S]*?<\/think>/gi, '')
    .replace(/^\s*Here's a thinking process:[\s\S]*?(?:\n\n|$)/i, '')
    .trim();
}

export async function callRoutedLlmWithFailover(params: {
  tier: ModelTier;
  system: string;
  prompt: string;
  messages?: RoutedChatTurn[];
  maxTokens?: number;
  timeoutMs?: number;
  temperature?: number;
  jsonMode?: boolean;
  providers?: LlmProviderConfig[];
}): Promise<{ result: LlmCallResult; failoverEvents: string[] }> {
  const candidates = params.providers ?? resolveAllLlmProviders();
  if (candidates.length === 0) {
    throw new Error('NO_LLM_KEY');
  }

  const failoverEvents: string[] = [];
  let lastError: unknown = null;

  for (let i = 0; i < candidates.length; i++) {
    const cfg = candidates[i];
    try {
      const rawResult = await callRoutedLlm({
        ...params,
        config: cfg,
      });
      return {
        result: {
          ...rawResult,
          text: params.jsonMode ? rawResult.text : stripThinkingProse(rawResult.text),
        },
        failoverEvents,
      };
    } catch (err) {
      lastError = err;
      const msg = scrubSecrets(err instanceof Error ? err.message : String(err));
      failoverEvents.push(`${cfg.provider} failed (${msg.slice(0, 120)})`);
    }
  }

  throw lastError instanceof Error
    ? lastError
    : new Error('All configured LLM providers failed.');
}

export function isTruncatedFinishReason(reason: string | null | undefined): boolean {
  if (!reason) return false;
  const upper = reason.toUpperCase();
  return upper === 'MAX_TOKENS' || upper === 'LENGTH' || upper === 'MAX_OUTPUT_TOKENS';
}

export function extractJsonFromText<T>(raw: string): T | null {
  const fenced = raw.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = (fenced ? fenced[1] : raw).trim();
  const startObj = candidate.indexOf('{');
  const startArr = candidate.indexOf('[');
  let slice = candidate;
  if (startObj >= 0 && (startArr < 0 || startObj < startArr)) {
    const end = candidate.lastIndexOf('}');
    if (end > startObj) slice = candidate.slice(startObj, end + 1);
  } else if (startArr >= 0) {
    const end = candidate.lastIndexOf(']');
    if (end > startArr) slice = candidate.slice(startArr, end + 1);
  }
  try {
    return JSON.parse(slice) as T;
  } catch {
    return null;
  }
}
