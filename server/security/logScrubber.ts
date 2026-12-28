const SECRET_SCRUB_PATTERNS: Array<{ re: RegExp; replacement: string }> = [
  // Basic auth credentials inside URLs (e.g. https://user:token@github.com/...)
  { re: /(https?:\/\/)([^/\s:@]+):([^/\s@]+)@/gi, replacement: '$1[REDACTED]:[REDACTED]@' },
  // Bearer / Authorization headers
  { re: /(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi, replacement: '$1[REDACTED]' },
  // GitHub tokens
  { re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, replacement: '[REDACTED_GH_TOKEN]' },
  { re: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g, replacement: '[REDACTED_GH_PAT]' },
  // OpenAI / Anthropic / Stripe / Resend / AWS / Google / Slack / SendGrid
  { re: /\bsk-ant-[A-Za-z0-9\-_]{16,}\b/g, replacement: '[REDACTED_ANTHROPIC_KEY]' },
  { re: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9\-_]{16,}\b/g, replacement: '[REDACTED_API_KEY]' },
  { re: /\b(?:pk_live|rk_live|whsec)_[A-Za-z0-9]{16,}\b/g, replacement: '[REDACTED_STRIPE_KEY]' },
  { re: /\bAKIA[0-9A-Z]{16}\b/g, replacement: '[REDACTED_AWS_KEY]' },
  { re: /\bAIza[0-9A-Za-z\-_]{30,}\b/g, replacement: '[REDACTED_GOOGLE_KEY]' },
  { re: /\bAQ\.[A-Za-z0-9\-_.]{20,}\b/g, replacement: '[REDACTED_VERTEX_KEY]' },
  { re: /\bnvapi-[A-Za-z0-9\-_]{20,}\b/g, replacement: '[REDACTED_NVIDIA_KEY]' },
  { re: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g, replacement: '[REDACTED_SLACK_TOKEN]' },
  { re: /\bSG\.[A-Za-z0-9\-_]{16,}\.[A-Za-z0-9\-_]{16,}\b/g, replacement: '[REDACTED_SENDGRID_KEY]' },
  { re: /\bre_[A-Za-z0-9_]{20,}\b/g, replacement: '[REDACTED_RESEND_KEY]' },
  // JWTs (3 base64url segments)
  { re: /\beyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b/g, replacement: '[REDACTED_JWT]' },
  // PEM blocks
  { re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, replacement: '[REDACTED_PRIVATE_KEY]' },
  // Postgres/MySQL/Mongo/Redis URIs with password
  { re: /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^:/\s]+):([^@\s]+)@/gi, replacement: '$1:[REDACTED]@' },
  // Webhook secret assignments
  { re: /((?:webhook[_-]?secret|client[_-]?secret|service[_-]?role[_-]?key|api[_-]?key|private[_-]?key)\s*[:=]\s*['"]?)([^\s'",;}{)]{10,})/gi, replacement: '$1[REDACTED]' },
];

export function scrubSecrets(input: string): string {
  if (!input) return input;
  let out = input;
  for (const { re, replacement } of SECRET_SCRUB_PATTERNS) {
    out = out.replace(re, replacement);
  }
  return out;
}

export function redactSecretValue(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length <= 8) return '••••••••';
  return `${trimmed.slice(0, 4)}••••••${trimmed.slice(-2)}`;
}

export function redactLineSecrets(line: string): string {
  let out = line;
  // Redact obvious quoted secret values while preserving key prefix for readability
  out = out.replace(
    /\b(sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9\-_]{10,}|gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,}|AQ\.[A-Za-z0-9\-_.]{20,}|nvapi-[A-Za-z0-9\-_]{20,}|whsec_[A-Za-z0-9]{10,}|re_[A-Za-z0-9_]{14,}|eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{8,})\b/g,
    (m) => redactSecretValue(m),
  );
  out = out.replace(
    /((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^:/\s]+):([^@\s]+)@/gi,
    '$1:••••••@',
  );
  return out.length > 180 ? `${out.slice(0, 177)}...` : out;
}

export function safeLog(level: 'info' | 'warn' | 'error', message: string, meta?: Record<string, unknown>): void {
  const cleanMsg = scrubSecrets(message);
  const cleanMeta = meta ? scrubSecrets(JSON.stringify(meta)) : '';
  const line = `[codewhale:${level}] ${cleanMsg}${cleanMeta ? ` ${cleanMeta}` : ''}`;
  if (level === 'error') console.error(line);
  else if (level === 'warn') console.warn(line);
  else console.log(line);
}
