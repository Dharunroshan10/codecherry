import crypto from 'node:crypto';
import type { Request, Response } from 'express';

export function resolveAuthUser(req: Request): string {
  const headerUser = req.header('x-user-id')?.trim();
  if (headerUser && /^[a-zA-Z0-9._:@-]{2,80}$/.test(headerUser)) {
    return headerUser;
  }
  const auth = req.header('authorization')?.trim();
  if (auth?.startsWith('Bearer ') && auth.length > 10) {
    // Derive stable pseudonymous ID from bearer token hash without logging raw token
    return `usr_${crypto.createHash('sha256').update(auth.slice(7)).digest('hex').slice(0, 16)}`;
  }
  return 'demo-founder';
}

/**
 * Verifies Cloudflare Turnstile token when TURNSTILE_SECRET_KEY is configured.
 * In local development (secret unset), logs clearly and passes through unless REQUIRE_TURNSTILE=true.
 */
export async function verifyTurnstileToken(token: string | undefined, remoteIp?: string): Promise<boolean> {
  const secret = process.env.TURNSTILE_SECRET_KEY?.trim();
  if (!secret) {
    return process.env.REQUIRE_TURNSTILE !== 'true';
  }
  if (!token || token.length < 4) return false;

  try {
    const form = new URLSearchParams();
    form.set('secret', secret);
    form.set('response', token);
    if (remoteIp) form.set('remoteip', remoteIp);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
        method: 'POST',
        body: form,
        signal: controller.signal,
      });
      if (!res.ok) return false;
      const data = (await res.json()) as { success?: boolean };
      return Boolean(data.success);
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return false;
  }
}

export function verifyBillingHmac(req: Request, rawBody: string): boolean {
  const secret = process.env.BILLING_WEBHOOK_SECRET?.trim() || '';
  if (!secret) {
    // Require explicit signature secret in production
    return process.env.NODE_ENV !== 'production';
  }
  const sigHeader = req.header('x-billing-signature') || req.header('stripe-signature') || '';
  if (!sigHeader) return false;

  const expected = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  const provided = sigHeader.replace(/^sha256=/i, '').trim();
  if (provided.length !== expected.length) return false;
  return crypto.timingSafeEqual(Buffer.from(provided, 'utf8'), Buffer.from(expected, 'utf8'));
}

export function sendSseEvent(res: Response, data: unknown): void {
  res.write(`data: ${JSON.stringify(data)}\n\n`);
}
