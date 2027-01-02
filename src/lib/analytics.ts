import posthog from 'posthog-js';

let initialized = false;
let lastIdentifiedId: string | null = null;

const SENSITIVE_PROP_KEYS = new Set([
  'code',
  'code_slices',
  'source_code',
  'raw_body',
  'token',
  'access_token',
  'refresh_token',
  'password',
  'secret',
  'apikey',
  'api_key',
]);

function getPostHogConfig(): { key: string; host: string } {
  const key = (import.meta.env.VITE_POSTHOG_KEY || '').trim();
  const host = (import.meta.env.VITE_POSTHOG_HOST || 'https://us.i.posthog.com').trim();
  return { key, host };
}

function sanitizeProps(props?: Record<string, unknown>): Record<string, unknown> | undefined {
  if (!props) return undefined;
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(props)) {
    if (SENSITIVE_PROP_KEYS.has(k.toLowerCase())) continue;
    clean[k] = v;
  }
  return clean;
}

export function initAnalytics(): void {
  if (initialized || typeof window === 'undefined') return;
  const { key, host } = getPostHogConfig();
  if (!key) return;

  posthog.init(key, {
    api_host: host,
    person_profiles: 'identified_only',
    capture_pageview: false, // SPA route views are tracked explicitly via trackPageView()
    capture_pageleave: true,
    autocapture: true,
    mask_all_text: false,
    session_recording: {
      maskAllInputs: true,
      maskTextSelector:
        '.md-codeblock__pre, .msg-ai__pre, .code-block, .diff-line, .field-textarea, .prompt-box__pre',
    },
    sanitize_properties(properties) {
      return sanitizeProps(properties as Record<string, unknown>) ?? properties;
    },
  });

  initialized = true;
}

export function identifyAnalyticsUser(user: {
  id: string;
  email?: string | null;
  name?: string | null;
}): void {
  if (!initialized || !user.id || lastIdentifiedId === user.id) return;
  lastIdentifiedId = user.id;
  posthog.identify(user.id, {
    ...(user.email ? { email: user.email } : {}),
    ...(user.name ? { name: user.name } : {}),
  });
}

export function resetAnalyticsUser(): void {
  if (!initialized) return;
  lastIdentifiedId = null;
  posthog.reset();
}

export function trackPageView(routeName: string): void {
  if (!initialized || typeof window === 'undefined') return;
  posthog.capture('$pageview', {
    $current_url: window.location.href,
    route_view: routeName,
  });
}

export function trackEvent(eventName: string, props?: Record<string, unknown>): void {
  if (!initialized) return;
  posthog.capture(eventName, sanitizeProps(props));
}
