import dns from 'node:dns/promises';
import net from 'node:net';

export interface SsrfGuardOptions {
  allowLoopbackForTest?: boolean;
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
  'instance-data',
]);

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  // 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10 (CGNAT), 127.0.0.0/8 (loopback),
  // 169.254.0.0/16 (link-local & cloud metadata), 172.16.0.0/12, 192.168.0.0/16,
  // 192.0.0.0/24, 192.0.2.0/24, 198.18.0.0/15, 224.0.0.0/4+, 240.0.0.0/4
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

function isLoopbackIp(ip: string): boolean {
  return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
}

function isPrivateIpv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (lower.startsWith('::ffff:')) {
    const mapped = lower.slice(7);
    if (net.isIPv4(mapped)) return isPrivateIpv4(mapped);
  }
  if (lower === '::' || lower === '::1') return true;
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // fc00::/7 ULA
  if (lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) {
    return true; // fe80::/10 link-local
  }
  if (lower.startsWith('ff')) return true; // multicast
  return false;
}

export function isBlockedIp(ip: string, options?: SsrfGuardOptions): boolean {
  if (options?.allowLoopbackForTest && isLoopbackIp(ip)) return false;
  const family = net.isIP(ip);
  if (family === 4) return isPrivateIpv4(ip);
  if (family === 6) return isPrivateIpv6(ip);
  return true;
}

export async function assertSafePublicUrl(
  rawUrl: string,
  options?: SsrfGuardOptions,
): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new SsrfError(`Invalid URL: ${rawUrl}`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new SsrfError(`Unsupported protocol "${parsed.protocol}". Only http and https are allowed.`);
  }

  if (parsed.username || parsed.password) {
    throw new SsrfError('URLs with embedded credentials are not allowed.');
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) {
    throw new SsrfError('URL hostname is empty.');
  }

  const isLocalhostHost = host === 'localhost' || host === '127.0.0.1' || host === '::1';
  if (!(options?.allowLoopbackForTest && isLocalhostHost)) {
    if (
      BLOCKED_HOSTNAMES.has(host) ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host.endsWith('.localhost')
    ) {
      throw new SsrfError(`Blocked internal/reserved hostname: ${host}`);
    }
  }

  // Literal IP check
  if (net.isIP(host) !== 0) {
    if (isBlockedIp(host, options)) {
      throw new SsrfError(`Blocked private/metadata IP address: ${host}`);
    }
    return parsed;
  }

  // Resolve DNS records before fetching to prevent DNS rebinding / private A/AAAA hits
  let records: Array<{ address: string; family: number }>;
  try {
    records = await dns.lookup(host, { all: true, verbatim: true });
  } catch {
    throw new SsrfError(`Could not resolve hostname: ${host}`);
  }

  if (records.length === 0) {
    throw new SsrfError(`Hostname resolved to no IP addresses: ${host}`);
  }

  for (const record of records) {
    if (isBlockedIp(record.address, options)) {
      throw new SsrfError(`Blocked hostname "${host}" resolving to private/metadata IP (${record.address})`);
    }
  }

  return parsed;
}

export class SsrfError extends Error {
  statusCode = 400;
  constructor(message: string) {
    super(message);
    this.name = 'SsrfError';
  }
}

export interface SafeFetchResult {
  response: Response;
  finalUrl: string;
  redirectChain: string[];
}

export async function safeFetch(
  rawUrl: string,
  init: RequestInit = {},
  options?: SsrfGuardOptions & { maxRedirects?: number; timeoutMs?: number },
): Promise<SafeFetchResult> {
  const maxRedirects = options?.maxRedirects ?? 5;
  const timeoutMs = options?.timeoutMs ?? 8000;
  const redirectChain: string[] = [];
  let currentUrl = rawUrl;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const safeUrl = await assertSafePublicUrl(currentUrl, options);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetch(safeUrl.toString(), {
        ...init,
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'SecondreadSecurityAuditor/1.0 (+defensive-posture-check)',
          ...(init.headers ?? {}),
        },
      });

      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get('location');
        if (!location) {
          return { response, finalUrl: safeUrl.toString(), redirectChain };
        }
        const nextUrl = new URL(location, safeUrl).toString();
        redirectChain.push(safeUrl.toString());
        // Validate next hop before looping
        await assertSafePublicUrl(nextUrl, options);
        currentUrl = nextUrl;
        continue;
      }

      return { response, finalUrl: safeUrl.toString(), redirectChain };
    } finally {
      clearTimeout(timer);
    }
  }

  throw new SsrfError(`Too many redirects (max ${maxRedirects}).`);
}
