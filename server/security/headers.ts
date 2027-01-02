import type { NextFunction, Request, Response } from 'express';

function extractOrigin(raw: string | undefined): string | null {
  if (!raw?.trim()) return null;
  try {
    return new URL(raw.trim()).origin;
  } catch {
    return null;
  }
}

export function buildCspHeader(): string {
  const supabaseOrigin = extractOrigin(
    process.env.VITE_SUPABASE_URL || process.env.SUPABASE_URL,
  );
  const supabaseWss = supabaseOrigin ? supabaseOrigin.replace(/^https:/, 'wss:') : null;

  const posthogOrigin = extractOrigin(
    process.env.VITE_POSTHOG_HOST ||
      process.env.NEXT_PUBLIC_POSTHOG_HOST ||
      process.env.POSTHOG_HOST,
  );

  const connectSrc = [
    "'self'",
    supabaseOrigin,
    supabaseWss,
    posthogOrigin,
    'https://us.i.posthog.com',
    'https://eu.i.posthog.com',
    'https://us-assets.i.posthog.com',
    'https://eu-assets.i.posthog.com',
    'https://api.stripe.com',
    'https://api.razorpay.com',
    'https://challenges.cloudflare.com',
  ]
    .filter(Boolean)
    .join(' ');

  const scriptSrc = [
    "'self'",
    'https://us-assets.i.posthog.com',
    'https://eu-assets.i.posthog.com',
    'https://challenges.cloudflare.com',
    'https://js.stripe.com',
    'https://checkout.razorpay.com',
  ].join(' ');

  const frameSrc = [
    'https://challenges.cloudflare.com',
    'https://js.stripe.com',
    'https://checkout.razorpay.com',
  ].join(' ');

  return [
    "default-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    `connect-src ${connectSrc}`,
    `script-src ${scriptSrc}`,
    `frame-src ${frameSrc}`,
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data: https:",
  ].join('; ');
}

export function securityHeadersMiddleware(_req: Request, res: Response, next: NextFunction): void {
  res.removeHeader('X-Powered-By');
  if (process.env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  }
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Content-Security-Policy', buildCspHeader());
  next();
}
