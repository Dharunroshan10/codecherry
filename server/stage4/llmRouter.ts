import { scrubSecrets } from '../security/logScrubber.ts';
import type { LlmTelemetry } from '../types.ts';

export type ModelTier = 'fast' | 'reasoning';

export interface LlmProviderConfig {
  provider: LlmTelemetry['provider'];
  fastModel: string | null;
  reasoningModel: string | null;
  apiKey: string | null;
  baseUrl: string | null;
}

export function detectLlmConfig(): LlmProviderConfig {
  const anthropicKey = process.env.ANTHROPIC_API_KEY?.trim() || null;
  const geminiKey = process.env.GOOGLE_API_KEY?.trim() || null;
  const openaiKey = process.env.OPENAI_API_KEY?.trim() || null;

  if (anthropicKey) {
    const baseModel = process.env.ANTHROPIC_MODEL?.trim() || 'claude-3-5-sonnet-20241022';
    return {
      provider: 'anthropic',
      fastModel: process.env.AUDIT_FAST_MODEL?.trim() || 'claude-3-5-haiku-20241022',
      reasoningModel: process.env.AUDIT_REASONING_MODEL?.trim() || baseModel,
      apiKey: anthropicKey,
      baseUrl: (process.env.ANTHROPIC_BASE_URL?.trim() || 'https://api.anthropic.com').replace(/\/+$/, ''),
    };
  }

  if (geminiKey) {
    return {
      provider: 'gemini',
      fastModel: process.env.AUDIT_FAST_MODEL?.trim() || 'gemini-2.0-flash',
      reasoningModel: process.env.AUDIT_REASONING_MODEL?.trim() || 'gemini-2.5-pro-preview-03-25',
      apiKey: geminiKey,
      baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
    };
  }

  if (openaiKey) {
    return {
      provider: 'openai',
      fastModel: process.env.AUDIT_FAST_MODEL?.trim() || 'gpt-4o-mini',
      reasoningModel: process.env.AUDIT_REASONING_MODEL?.trim() || 'o3-mini',
      apiKey: openaiKey,
      baseUrl: (process.env.OPENAI_BASE_URL?.trim() || 'https://api.openai.com/v1').replace(/\/+$/, ''),
    };
  }

  return {
    provider: 'none',
    fastModel: null,
    reasoningModel: null,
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
}

export async function callRoutedLlm(params: {
  tier: ModelTier;
  system: string;
  prompt: string;
  maxTokens?: number;
  timeoutMs?: number;
  config?: LlmProviderConfig;
}): Promise<LlmCallResult> {
  const cfg = params.config ?? detectLlmConfig();
  if (cfg.provider === 'none' || !cfg.apiKey) {
    throw new Error('NO_LLM_KEY');
  }

  const model = (params.tier === 'fast' ? cfg.fastModel : cfg.reasoningModel) ?? '';
  const maxTokens = params.maxTokens ?? 1400;
  const timeoutMs = params.timeoutMs ?? 20_000;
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
          system: params.system,
          messages: [{ role: 'user', content: params.prompt }],
        }),
      });
      if (!res.ok) {
        const body = await res.text().catch(() => '');
        throw new Error(`Anthropic HTTP ${res.status}: ${scrubSecrets(body.slice(0, 180))}`);
      }
      const data = (await res.json()) as {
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
      };
    }

    if (cfg.provider === 'gemini') {
      const endpoint = `${cfg.baseUrl}/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(cfg.apiKey)}`;
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: params.system }] },
          contents: [{ role: 'user', parts: [{ text: params.prompt }] }],
          generationConfig: { maxOutputTokens: maxTokens, temperature: 0.1 },
        }),
      });
      if (!res.ok) {
        const body = await res.text().catch(() => '');
        throw new Error(`Gemini HTTP ${res.status}: ${scrubSecrets(body.slice(0, 180))}`);
      }
      const data = (await res.json()) as {
        candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
        usageMetadata?: { promptTokenCount?: number; candidatesTokenCount?: number };
      };
      const text = (data.candidates?.[0]?.content?.parts ?? [])
        .map((p) => p.text ?? '')
        .join('\n');
      return {
        text,
        promptTokens: data.usageMetadata?.promptTokenCount ?? 0,
        completionTokens: data.usageMetadata?.candidatesTokenCount ?? 0,
        model,
        provider: 'gemini',
      };
    }

    // OpenAI-compatible
    const res = await fetch(`${cfg.baseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${cfg.apiKey}`,
      },
      signal: controller.signal,
      body: JSON.stringify({
        model,
        max_tokens: maxTokens,
        temperature: 0.1,
        messages: [
          { role: 'system', content: params.system },
          { role: 'user', content: params.prompt },
        ],
      }),
    });
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      throw new Error(`OpenAI HTTP ${res.status}: ${scrubSecrets(body.slice(0, 180))}`);
    }
    const data = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
      usage?: { prompt_tokens?: number; completion_tokens?: number };
    };
    return {
      text: data.choices?.[0]?.message?.content ?? '',
      promptTokens: data.usage?.prompt_tokens ?? 0,
      completionTokens: data.usage?.completion_tokens ?? 0,
      model,
      provider: 'openai',
    };
  } finally {
    clearTimeout(timer);
  }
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
