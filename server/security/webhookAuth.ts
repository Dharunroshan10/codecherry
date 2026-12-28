import crypto from 'node:crypto';
import type { Request, Response } from 'express';
import { safeFetch } from './ssrfGuard.ts';

/**
 * Verifies Cloudflare Turnstile token when TURNSTILE_SECRET_KEY is configured.
 * Fails closed when REQUIRE_TURNSTILE=true or in production when configured.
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

    const { response: res } = await safeFetch(
      'https://challenges.cloudflare.com/turnstile/v0/siteverify',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form.toString(),
      },
      { maxRedirects: 1, timeoutMs: 5000 },
    );
    if (!res.ok) return false;
    const data = (await res.json()) as { success?: boolean };
    return Boolean(data.success);
  } catch {
    return false;
  }
}

export function verifyBillingHmac(req: Request, rawBody: string): boolean {
  const secret = process.env.BILLING_WEBHOOK_SECRET?.trim() || '';
  if (!secret) {
    return process.env.NODE_ENV !== 'production';
  }
  const sigHeader =
    req.header('x-billing-signature') ||
    req.header('stripe-signature') ||
    req.header('x-razorpay-signature') ||
    '';
  if (!sigHeader) return false;

  const expected = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  // Handle both raw hex/sha256=... and Stripe `t=...,v1=...` format
  let candidateSig = sigHeader.replace(/^sha256=/i, '').trim();
  if (candidateSig.includes('v1=')) {
    const m = candidateSig.match(/(?:^|,)v1=([a-f0-9]+)/i);
    if (m) candidateSig = m[1];
  }
  if (candidateSig.length !== expected.length) return false;
  return crypto.timingSafeEqual(Buffer.from(candidateSig, 'utf8'), Buffer.from(expected, 'utf8'));
}

export function sendSseEvent(res: Response, data: unknown): void {
  res.write(`data: ${JSON.stringify(data)}\n\n`);
}
