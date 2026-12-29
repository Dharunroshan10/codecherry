import type IORedis from 'ioredis';

/**
 * Atomic Redis Lua token-bucket script enforcing BOTH RPM (requests/minute)
 * and TPM (tokens/minute) plus a global daily request ceiling.
 *
 * KEYS[1] = rpm bucket key
 * KEYS[2] = tpm bucket key
 * KEYS[3] = daily global counter key
 * ARGV[1] = now_ms
 * ARGV[2] = window_ms (60000)
 * ARGV[3] = max_rpm
 * ARGV[4] = max_tpm
 * ARGV[5] = requested_tokens
 * ARGV[6] = max_daily_requests
 *
 * Returns: { allowed (0|1), retryAfterMs, remainingDaily, reason }
 */
export const RPM_TPM_LUA_SCRIPT = `
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local maxRpm = tonumber(ARGV[3])
local maxTpm = tonumber(ARGV[4])
local reqTokens = tonumber(ARGV[5])
local maxDaily = tonumber(ARGV[6])

local dailyCount = tonumber(redis.call('GET', KEYS[3]) or '0')
if dailyCount >= maxDaily then
  return { 0, 60000, 0, 'daily_budget_exhausted' }
end

local cutoff = now - window
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', cutoff)
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', cutoff)

local curRpm = redis.call('ZCARD', KEYS[1])
if curRpm >= maxRpm then
  local oldest = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
  local waitMs = 1000
  if #oldest >= 2 then
    waitMs = math.max(250, tonumber(oldest[2]) + window - now)
  end
  return { 0, waitMs, math.max(0, maxDaily - dailyCount), 'rpm_limited' }
end

local tpmEntries = redis.call('ZRANGE', KEYS[2], 0, -1)
local curTpm = 0
for i = 1, #tpmEntries do
  local parts = string.match(tpmEntries[i], ':(%d+)$')
  if parts then
    curTpm = curTpm + tonumber(parts)
  end
end

if (curTpm + reqTokens) > maxTpm then
  return { 0, 2000, math.max(0, maxDaily - dailyCount), 'tpm_limited' }
end

local member = tostring(now) .. '-' .. tostring(dailyCount) .. ':' .. tostring(reqTokens)
redis.call('ZADD', KEYS[1], now, member)
redis.call('ZADD', KEYS[2], now, member)
redis.call('PEXPIRE', KEYS[1], window + 5000)
redis.call('PEXPIRE', KEYS[2], window + 5000)
local newDaily = redis.call('INCR', KEYS[3])
if newDaily == 1 then
  redis.call('EXPIRE', KEYS[3], 86400)
end

return { 1, 0, math.max(0, maxDaily - newDaily), 'ok' }
`;

export interface RatePermitResult {
  allowed: boolean;
  retryAfterMs: number;
  remainingDaily: number;
  reason: 'ok' | 'rpm_limited' | 'tpm_limited' | 'daily_budget_exhausted';
}

export class HybridRpmTpmLimiter {
  private rpmHits: number[] = [];
  private tpmHits: Array<{ ts: number; tokens: number }> = [];
  private dailyCount = 0;
  private dailyResetMs = Date.now() + 86_400_000;
  private redisScriptSha: string | null = null;
  public count429 = 0;

  constructor(
    private readonly options: {
      maxRpm: number;
      maxTpm: number;
      maxDailyRequests: number;
      redis?: IORedis | null;
    },
  ) {}

  async acquire(requestedTokens = 800): Promise<RatePermitResult> {
    const now = Date.now();
    const windowMs = 60_000;
    const { maxRpm, maxTpm, maxDailyRequests, redis } = this.options;

    if (redis) {
      try {
        if (!this.redisScriptSha) {
          this.redisScriptSha = (await redis.script('LOAD', RPM_TPM_LUA_SCRIPT)) as string;
        }
        const dayKey = `codecherry:ai:daily:${new Date().toISOString().slice(0, 10)}`;
        const raw = (await redis.evalsha(
          this.redisScriptSha,
          3,
          'codecherry:ai:rpm',
          'codecherry:ai:tpm',
          dayKey,
          String(now),
          String(windowMs),
          String(maxRpm),
          String(maxTpm),
          String(requestedTokens),
          String(maxDailyRequests),
        )) as [number, number, number, string];

        return {
          allowed: Number(raw[0]) === 1,
          retryAfterMs: Number(raw[1]),
          remainingDaily: Number(raw[2]),
          reason: raw[3] as RatePermitResult['reason'],
        };
      } catch {
        // Fallback to local sliding window if Redis command transiently fails
      }
    }

    if (now > this.dailyResetMs) {
      this.dailyCount = 0;
      this.dailyResetMs = now + 86_400_000;
    }

    if (this.dailyCount >= maxDailyRequests) {
      return {
        allowed: false,
        retryAfterMs: 60_000,
        remainingDaily: 0,
        reason: 'daily_budget_exhausted',
      };
    }

    const cutoff = now - windowMs;
    this.rpmHits = this.rpmHits.filter((ts) => ts > cutoff);
    this.tpmHits = this.tpmHits.filter((h) => h.ts > cutoff);

    if (this.rpmHits.length >= maxRpm) {
      const waitMs = Math.max(250, this.rpmHits[0] + windowMs - now);
      return {
        allowed: false,
        retryAfterMs: waitMs,
        remainingDaily: Math.max(0, maxDailyRequests - this.dailyCount),
        reason: 'rpm_limited',
      };
    }

    const curTpm = this.tpmHits.reduce((s, h) => s + h.tokens, 0);
    if (curTpm + requestedTokens > maxTpm) {
      const waitMs = Math.max(300, (this.tpmHits[0]?.ts ?? now) + windowMs - now);
      return {
        allowed: false,
        retryAfterMs: waitMs,
        remainingDaily: Math.max(0, maxDailyRequests - this.dailyCount),
        reason: 'tpm_limited',
      };
    }

    this.rpmHits.push(now);
    this.tpmHits.push({ ts: now, tokens: requestedTokens });
    this.dailyCount++;

    return {
      allowed: true,
      retryAfterMs: 0,
      remainingDaily: Math.max(0, maxDailyRequests - this.dailyCount),
      reason: 'ok',
    };
  }

  record429(): void {
    this.count429++;
  }

  getRemainingDaily(): number {
    if (Date.now() > this.dailyResetMs) return this.options.maxDailyRequests;
    return Math.max(0, this.options.maxDailyRequests - this.dailyCount);
  }

  getSnapshot(): {
    maxRpm: number;
    maxTpm: number;
    maxDailyRequests: number;
    remainingDailyRequests: number;
    count429: number;
    limiterBackend: 'redis-lua' | 'memory-sliding-window';
  } {
    return {
      maxRpm: this.options.maxRpm,
      maxTpm: this.options.maxTpm,
      maxDailyRequests: this.options.maxDailyRequests,
      remainingDailyRequests: this.getRemainingDaily(),
      count429: this.count429,
      limiterBackend: this.options.redis ? 'redis-lua' : 'memory-sliding-window',
    };
  }
}
