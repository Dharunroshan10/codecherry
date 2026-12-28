const SECRET_SCRUB_PATTERNS: Array<{ re: RegExp; replacement: string }> = [
  // Basic auth credentials inside URLs (e.g. https://user:token@github.com/...)
  { re: /(https?:\/\/)([^/\s:@]+):([^/\s@]+)@/gi, replacement: '$1[REDACTED]:[REDACTED]@' },
  // Bearer / Authorization headers
  { re: /(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi, replacement: '$1[REDACTED]' },
  // GitHub tokens
  { re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}\b/g, replacement: '[REDACTED_GH_TOKEN]' },
  { re: /\bgithub_pat_[A-Za-z0-9_]{16,}\b/g, replacement: '[REDACTED_GH_PAT]' },
  // OpenAI / Anthropic / Stripe / Resend / AWS / Google / NVIDIA / Slack / SendGrid
  { re: /\bsk-ant-[A-Za-z0-9\-_]{10,}\b/g, replacement: '[REDACTED_ANTHROPIC_KEY]' },
  { re: /\bsk-[A-Za-z0-9\-_]{8,}\b/g, replacement: '[REDACTED_API_KEY]' },
  { re: /\b(?:pk_live|rk_live|whsec)_[A-Za-z0-9]{10,}\b/g, replacement: '[REDACTED_STRIPE_KEY]' },
  { re: /\bAKIA[0-9A-Z]{16}\b/g, replacement: '[REDACTED_AWS_KEY]' },
  { re: /\bAIza[0-9A-Za-z\-_]{12,}\b/g, replacement: '[REDACTED_GOOGLE_KEY]' },
  { re: /\bAQ\.[A-Za-z0-9\-_.]{16,}\b/g, replacement: '[REDACTED_VERTEX_KEY]' },
  { re: /\bnvapi-[A-Za-z0-9\-_]{16,}\b/g, replacement: '[REDACTED_NVIDIA_KEY]' },
  { re: /\bxox[baprs]-[0-9A-Za-z-]{12,}\b/g, replacement: '[REDACTED_SLACK_TOKEN]' },
  { re: /\bSG\.[A-Za-z0-9\-_]{12,}\.[A-Za-z0-9\-_]{12,}\b/g, replacement: '[REDACTED_SENDGRID_KEY]' },
  { re: /\bre_[A-Za-z0-9_]{14,}\b/g, replacement: '[REDACTED_RESEND_KEY]' },
  // JWTs (3 base64url segments)
  { re: /\beyJ[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{6,}\b/g, replacement: '[REDACTED_JWT]' },
  // PEM blocks
  { re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, replacement: '[REDACTED_PRIVATE_KEY]' },
  // Postgres/MySQL/Mongo/Redis URIs with password
  { re: /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^:/\s]+):([^@\s]+)@/gi, replacement: '$1:[REDACTED]@' },
  // Secret assignments
  { re: /((?:webhook[_-]?secret|client[_-]?secret|service[_-]?role[_-]?key|api[_-]?key|private[_-]?key|password)\s*[:=]\s*['"]?)([^\s'",;}{)]{6,})/gi, replacement: '$1[REDACTED]' },
];

const REDACTED_KEYS = new Set([
  'authorization',
  'cookie',
  'set-cookie',
  'token',
  'access_token',
  'refresh_token',
  'apikey',
  'api_key',
  'password',
  'secret',
  'service_role',
  'service_role_key',
  'stripe-signature',
  'x-razorpay-signature',
  'x-billing-signature',
  'x-hub-signature-256',
  'private_key',
  'webhook_secret',
]);

const CODE_OMIT_KEYS = new Set([
  'code',
  'code_slices',
  'source_code',
  'targetcode',
  'raw_body',
  'rawbody',
]);

export function scrubSecrets(input: string): string {
  if (!input) return input;
  let out = input;
  for (const { re, replacement } of SECRET_SCRUB_PATTERNS) {
    out = out.replace(re, replacement);
  }
  return out;
}

export function redactObject<T>(value: T, depth = 0): T {
  if (depth > 8 || value === null || value === undefined) return value;
  if (typeof value === 'string') return scrubSecrets(value) as T;
  if (typeof value !== 'object') return value;
  if (Array.isArray(value)) {
    return value.map((item) => redactObject(item, depth + 1)) as T;
  }
  if (value instanceof Error) {
    return {
      name: value.name,
      message: scrubSecrets(value.message),
      ...(process.env.NODE_ENV !== 'production' && value.stack
        ? { stack: scrubSecrets(value.stack.split('\n').slice(0, 4).join('\n')) }
        : {}),
    } as T;
  }

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    const lower = k.toLowerCase();
    if (CODE_OMIT_KEYS.has(lower)) {
      continue; // Never log uploaded source code or raw webhook/code bodies
    }
    if (REDACTED_KEYS.has(lower)) {
      out[k] = '[REDACTED]';
      continue;
    }
    out[k] = redactObject(v, depth + 1);
  }
  return out as T;
}

export type LogSink = (entry: Record<string, unknown>) => void;

let customLogSink: LogSink | null = null;

export function setLoggerSink(sink: LogSink | null): void {
  customLogSink = sink;
}

export function logStructured(
  level: 'info' | 'warn' | 'error',
  message: string,
  meta?: Record<string, unknown>,
  requestId?: string,
): Record<string, unknown> {
  const entry: Record<string, unknown> = {
    timestamp: new Date().toISOString(),
    level,
    ...(requestId ? { requestId } : {}),
    message: scrubSecrets(message),
  };
  if (meta && Object.keys(meta).length > 0) {
    entry.meta = redactObject(meta);
  }

  if (customLogSink) {
    customLogSink(entry);
    return entry;
  }

  const serialized = JSON.stringify(entry) + '\n';
  if (level === 'error' || level === 'warn') {
    process.stderr.write(serialized);
  } else {
    process.stdout.write(serialized);
  }
  return entry;
}

export const logger = {
  info: (msg: string, meta?: Record<string, unknown>, requestId?: string) =>
    logStructured('info', msg, meta, requestId),
  warn: (msg: string, meta?: Record<string, unknown>, requestId?: string) =>
    logStructured('warn', msg, meta, requestId),
  error: (msg: string, meta?: Record<string, unknown>, requestId?: string) =>
    logStructured('error', msg, meta, requestId),
};
