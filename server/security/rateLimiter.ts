import type { Request, Response, NextFunction } from 'express';

interface WindowEntry {
  hits: number[];
}

export function createRateLimiter(options: { windowMs: number; max: number; name?: string }) {
  const store = new Map<string, WindowEntry>();
  const { windowMs, max } = options;

  // Periodic sweep to keep memory bounded
  const sweep = setInterval(() => {
    const cutoff = Date.now() - windowMs;
    for (const [key, entry] of store.entries()) {
      entry.hits = entry.hits.filter((ts) => ts > cutoff);
      if (entry.hits.length === 0) store.delete(key);
    }
  }, Math.max(30_000, windowMs));
  sweep.unref?.();

  return (req: Request, res: Response, next: NextFunction) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const cutoff = now - windowMs;
    const entry = store.get(ip) ?? { hits: [] };
    entry.hits = entry.hits.filter((ts) => ts > cutoff);

    if (entry.hits.length >= max) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.hits[0] + windowMs - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({
        error: `Rate limit exceeded. Try again in ${retryAfterSec}s.`,
      });
      return;
    }

    entry.hits.push(now);
    store.set(ip, entry);
    next();
  };
}

export class HostRateLimiter {
  private lastHit = new Map<string, number>();

  constructor(private readonly minIntervalMs: number) {}

  async wait(host: string): Promise<void> {
    const now = Date.now();
    const prev = this.lastHit.get(host) ?? 0;
    const delta = prev + this.minIntervalMs - now;
    if (delta > 0) {
      await new Promise((r) => setTimeout(r, delta));
    }
    this.lastHit.set(host, Date.now());
  }
}
