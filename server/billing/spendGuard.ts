import { Redis } from 'ioredis';
import { safeLog, scrubSecrets } from '../security/logScrubber.ts';
import { formatIstDateString } from './walletStore.ts';

export interface SpendGuardConfig {
  globalMaxDailyAiPaise?: number;
  userMaxRpm?: number;
  userMaxTpm?: number;
  redisUrl?: string | null;
  upstashRestUrl?: string | null;
  upstashRestToken?: string | null;
}

export interface SpendPermitResult {
  allowed: boolean;
  reason: 'ok' | 'global_daily_cap_reached' | 'user_rpm_exceeded' | 'user_tpm_exceeded';
  retryAfterMs: number;
  globalDailySpendPaise: number;
  globalDailyCapPaise: number;
}

export interface AdminAlertPayload {
  dedupKey: string;
  severity: 'URGENT' | 'WARNING' | 'INFO';
  title: string;
  message: string;
  metadata?: Record<string, unknown>;
}

export interface AdminAlertDispatcher {
  send(payload: AdminAlertPayload): Promise<boolean>;
}

/**
 * Returns the exact Redis key for global daily AI spend in IST (`Asia/Kolkata`).
 * Format: `codecherry:global_ai_paise:YYYY-MM-DD`
 */
export function buildGlobalIstSpendKey(now = new Date()): string {
  return `codecherry:global_ai_paise:${formatIstDateString(now)}`;
}

async function upstashCommand(
  restUrl: string,
  restToken: string,
  command: Array<string | number>,
): Promise<unknown> {
  const res = await fetch(restUrl.replace(/\/+$/, ''), {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${restToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(command),
  });
  if (!res.ok) {
    throw new Error(`Upstash HTTP ${res.status}`);
  }
  const data = (await res.json()) as { result?: unknown };
  return data.result;
}

export class SpendAndRateGuard {
  private readonly globalCapPaise: number;
  private readonly userMaxRpm: number;
  private readonly userMaxTpm: number;
  private readonly upstashRestUrl: string | null;
  private readonly upstashRestToken: string | null;
  private redisClient: Redis | null = null;

  // In-memory fallback stores (used cleanly when Redis/Upstash is not configured)
  private readonly memoryDailySpend = new Map<string, number>();
  private readonly userWindows = new Map<
    string,
    Array<{ ts: number; tokens: number }>
  >();

  constructor(config?: SpendGuardConfig) {
    this.globalCapPaise = Math.max(
      100,
      Math.trunc(
        config?.globalMaxDailyAiPaise ??
          Number(process.env.GLOBAL_MAX_DAILY_AI_PAISE || 50_000),
      ),
    );
    this.userMaxRpm = Math.max(
      1,
      Math.trunc(config?.userMaxRpm ?? Number(process.env.USER_MAX_AI_RPM || 24)),
    );
    this.userMaxTpm = Math.max(
      1000,
      Math.trunc(config?.userMaxTpm ?? Number(process.env.USER_MAX_AI_TPM || 80_000)),
    );

    this.upstashRestUrl =
      (config?.upstashRestUrl ?? process.env.UPSTASH_REDIS_REST_URL)?.trim() || null;
    this.upstashRestToken =
      (config?.upstashRestToken ?? process.env.UPSTASH_REDIS_REST_TOKEN)?.trim() || null;

    const redisUrl = (config?.redisUrl ?? process.env.REDIS_URL)?.trim() || null;
    if (!this.upstashRestUrl && redisUrl) {
      try {
        this.redisClient = new Redis(redisUrl, {
          maxRetriesPerRequest: 1,
          enableReadyCheck: false,
          lazyConnect: true,
        });
        this.redisClient.on('error', () => undefined);
      } catch {
        this.redisClient = null;
      }
    }
  }

  public async getGlobalDailySpendPaise(now = new Date()): Promise<number> {
    const key = buildGlobalIstSpendKey(now);

    if (this.upstashRestUrl && this.upstashRestToken) {
      try {
        const val = await upstashCommand(this.upstashRestUrl, this.upstashRestToken, ['GET', key]);
        return Math.max(0, Math.trunc(Number(val ?? 0) || 0));
      } catch {
        // Fall back to memory tracking
      }
    } else if (this.redisClient) {
      try {
        const val = await this.redisClient.get(key);
        return Math.max(0, Math.trunc(Number(val ?? 0) || 0));
      } catch {
        // Fall back to memory tracking
      }
    }

    return this.memoryDailySpend.get(key) ?? 0;
  }

  public async addGlobalDailySpendPaise(deltaPaise: number, now = new Date()): Promise<number> {
    const safeDelta = Math.max(0, Math.trunc(deltaPaise));
    const key = buildGlobalIstSpendKey(now);
    const nextMemory = (this.memoryDailySpend.get(key) ?? 0) + safeDelta;
    this.memoryDailySpend.set(key, nextMemory);

    if (safeDelta === 0) return nextMemory;

    if (this.upstashRestUrl && this.upstashRestToken) {
      try {
        const result = await upstashCommand(this.upstashRestUrl, this.upstashRestToken, [
          'INCRBY',
          key,
          safeDelta,
        ]);
        await upstashCommand(this.upstashRestUrl, this.upstashRestToken, ['EXPIRE', key, 172_800]);
        return Math.max(0, Math.trunc(Number(result ?? nextMemory) || nextMemory));
      } catch {
        return nextMemory;
      }
    }

    if (this.redisClient) {
      try {
        const result = await this.redisClient.incrby(key, safeDelta);
        await this.redisClient.expire(key, 172_800);
        return Math.max(0, Math.trunc(result));
      } catch {
        return nextMemory;
      }
    }

    return nextMemory;
  }

  public async checkPermit(params: {
    userId: string;
    estimatedTokens: number;
    projectedCostPaise?: number;
  }): Promise<SpendPermitResult> {
    const currentGlobal = await this.getGlobalDailySpendPaise();
    const projected = Math.max(0, Math.trunc(params.projectedCostPaise ?? 0));

    if (currentGlobal + projected > this.globalCapPaise) {
      return {
        allowed: false,
        reason: 'global_daily_cap_reached',
        retryAfterMs: 60_000,
        globalDailySpendPaise: currentGlobal,
        globalDailyCapPaise: this.globalCapPaise,
      };
    }

    const nowMs = Date.now();
    const windowCutoff = nowMs - 60_000;
    const prev = (this.userWindows.get(params.userId) ?? []).filter((e) => e.ts > windowCutoff);

    if (prev.length >= this.userMaxRpm) {
      const oldest = prev[0]?.ts ?? nowMs;
      return {
        allowed: false,
        reason: 'user_rpm_exceeded',
        retryAfterMs: Math.max(1000, oldest + 60_000 - nowMs),
        globalDailySpendPaise: currentGlobal,
        globalDailyCapPaise: this.globalCapPaise,
      };
    }

    const usedTokens = prev.reduce((sum, e) => sum + e.tokens, 0);
    const estTokens = Math.max(1, Math.trunc(params.estimatedTokens));
    if (usedTokens + estTokens > this.userMaxTpm) {
      const oldest = prev[0]?.ts ?? nowMs;
      return {
        allowed: false,
        reason: 'user_tpm_exceeded',
        retryAfterMs: Math.max(1000, oldest + 60_000 - nowMs),
        globalDailySpendPaise: currentGlobal,
        globalDailyCapPaise: this.globalCapPaise,
      };
    }

    prev.push({ ts: nowMs, tokens: estTokens });
    this.userWindows.set(params.userId, prev);

    return {
      allowed: true,
      reason: 'ok',
      retryAfterMs: 0,
      globalDailySpendPaise: currentGlobal,
      globalDailyCapPaise: this.globalCapPaise,
    };
  }

  public async close(): Promise<void> {
    if (this.redisClient) {
      await this.redisClient.quit().catch(() => undefined);
      this.redisClient = null;
    }
  }
}

export class WebhookAdminAlertDispatcher implements AdminAlertDispatcher {
  private readonly sentTimestamps = new Map<string, number>();
  private readonly cooldownMs: number;
  private readonly webhookUrlOverride?: string | null;
  private readonly fetchFn: typeof fetch;

  constructor(options?: {
    cooldownMs?: number;
    webhookUrl?: string | null;
    fetchFn?: typeof fetch;
  }) {
    this.cooldownMs = options?.cooldownMs ?? 15 * 60_000; // 15 min dedup window
    this.webhookUrlOverride = options?.webhookUrl;
    this.fetchFn = options?.fetchFn ?? fetch;
  }

  public async send(payload: AdminAlertPayload): Promise<boolean> {
    const now = Date.now();
    const lastSent = this.sentTimestamps.get(payload.dedupKey);
    if (lastSent && now - lastSent < this.cooldownMs) {
      return false;
    }

    const webhookUrl =
      (this.webhookUrlOverride !== undefined
        ? this.webhookUrlOverride
        : process.env.ADMIN_ALERT_WEBHOOK_URL
      )?.trim() || '';

    this.sentTimestamps.set(payload.dedupKey, now);

    safeLog(payload.severity === 'URGENT' ? 'error' : 'warn', `[ADMIN ALERT] ${payload.title}: ${payload.message}`, {
      dedupKey: payload.dedupKey,
      ...(payload.metadata ?? {}),
    });

    if (!webhookUrl) {
      return false;
    }

    try {
      // Compatible with Discord (`content`), Slack (`text`), and generic JSON webhooks
      const body = JSON.stringify({
        severity: payload.severity,
        title: payload.title,
        message: payload.message,
        text: `[${payload.severity}] ${payload.title}\n${payload.message}`,
        content: `**[${payload.severity}] ${payload.title}**\n${payload.message}`,
        metadata: payload.metadata ?? {},
        timestamp: new Date().toISOString(),
      });

      const res = await this.fetchFn(webhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
      });
      return res.ok;
    } catch (err) {
      safeLog('error', `Admin alert webhook delivery failed: ${scrubSecrets(err instanceof Error ? err.message : String(err))}`);
      return false;
    }
  }
}

export const defaultSpendGuard = new SpendAndRateGuard();
export const defaultAdminAlertDispatcher = new WebhookAdminAlertDispatcher();
