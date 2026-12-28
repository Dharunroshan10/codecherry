import { logStructured, scrubSecrets } from './logger.ts';

export { scrubSecrets };

export function redactSecretValue(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length <= 8) return '••••••••';
  return `${trimmed.slice(0, 4)}••••••${trimmed.slice(-2)}`;
}

export function redactLineSecrets(line: string): string {
  let out = scrubSecrets(line);
  return out.length > 180 ? `${out.slice(0, 177)}...` : out;
}

export function safeLog(
  level: 'info' | 'warn' | 'error',
  message: string,
  meta?: Record<string, unknown>,
  requestId?: string,
): void {
  logStructured(level, message, meta, requestId);
}
