import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

export interface SsrfGuardOptions {
  allowLoopbackForTest?: boolean;
  allowedPorts?: number[];
}

export const SSRF_TIMEOUT_MS = 8_000;
export const SSRF_MAX_REDIRECTS = 3;
export const SSRF_MAX_BODY_BYTES = 5 * 1024 * 1024; // 5 MB hard streaming cap

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
  'instance-data',
]);

export class SsrfError extends Error {
  public readonly statusCode = 400;
  public readonly code = 'SSRF_BLOCKED';
  constructor(message: string) {
    super(message);
    this.name = 'SsrfError';
  }
}

export function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  // 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10 (CGNAT), 127.0.0.0/8 (loopback),
  // 169.254.0.0/16 (link-local & cloud metadata), 172.16.0.0/12, 192.0.0.0/24,
  // 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4+, 240.0.0.0/4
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
  const lower = ip.toLowerCase();
  return (
    lower === '127.0.0.1' ||
    lower === '::1' ||
    lower === '0:0:0:0:0:0:0:1' ||
    lower === '::ffff:127.0.0.1' ||
    lower === '::ffff:7f00:1'
  );
}

/** Extracts IPv4 from `::ffff:a.b.c.d` or normalized hex `::ffff:XXYY:ZZWW`. */
function extractMappedIpv4(ip: string): string | null {
  const lower = ip.toLowerCase();
  if (!lower.startsWith('::ffff:')) return null;
  const rest = lower.slice(7);
  if (net.isIPv4(rest)) return rest;
  const hexMatch = rest.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hexMatch) {
    const hi = parseInt(hexMatch[1], 16);
    const lo = parseInt(hexMatch[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return null;
}

export function isPrivateIpv6(ip: string): boolean {
  const lower = ip.toLowerCase().split('%')[0]; // strip zone id
  const mappedV4 = extractMappedIpv4(lower);
  if (mappedV4) return isPrivateIpv4(mappedV4);
  if (lower === '::' || lower === '0:0:0:0:0:0:0:0' || lower === '::1' || lower === '0:0:0:0:0:0:0:1') {
    return true;
  }
  const firstHextet = parseInt(lower.split(':')[0] || '0', 16);
  if (!Number.isNaN(firstHextet)) {
    if ((firstHextet & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((firstHextet & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((firstHextet & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  }
  return false;
}

export function isBlockedIp(ip: string, options?: SsrfGuardOptions): boolean {
  if (options?.allowLoopbackForTest && isLoopbackIp(ip)) return false;
  const family = net.isIP(ip);
  if (family === 4) return isPrivateIpv4(ip);
  if (family === 6) return isPrivateIpv6(ip);
  return true;
}

export interface ValidatedExternalUrl {
  url: URL;
  pinnedIp: string;
  pinnedFamily: 4 | 6;
}

function getAllowedPorts(options?: SsrfGuardOptions): Set<number> {
  if (options?.allowedPorts?.length) return new Set(options.allowedPorts);
  const envPorts = process.env.ALLOWED_EXTERNAL_PORTS
    ?.split(',')
    .map((p) => Number(p.trim()))
    .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535);
  return envPorts && envPorts.length > 0 ? new Set([80, 443, ...envPorts]) : new Set([80, 443]);
}

export async function assertSafeExternalUrl(
  rawUrl: string,
  options?: SsrfGuardOptions,
): Promise<ValidatedExternalUrl> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new SsrfError('Invalid URL format.');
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

  const effectivePort = parsed.port
    ? Number(parsed.port)
    : parsed.protocol === 'https:'
      ? 443
      : 80;
  const isLoopbackHost = host === 'localhost' || host === '127.0.0.1' || host === '::1';

  if (!(options?.allowLoopbackForTest && isLoopbackHost)) {
    const allowedPorts = getAllowedPorts(options);
    if (!allowedPorts.has(effectivePort)) {
      throw new SsrfError(`Blocked non-standard outbound port: ${effectivePort}`);
    }
    if (
      BLOCKED_HOSTNAMES.has(host) ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host.endsWith('.localhost')
    ) {
      throw new SsrfError(`Blocked internal/reserved hostname: ${host}`);
    }
  }

  const literalFamily = net.isIP(host);
  if (literalFamily === 4 || literalFamily === 6) {
    if (isBlockedIp(host, options)) {
      throw new SsrfError(`Blocked private/metadata IP address: ${host}`);
    }
    return { url: parsed, pinnedIp: host, pinnedFamily: literalFamily };
  }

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
      throw new SsrfError(`Blocked hostname "${host}" resolving to private/metadata IP.`);
    }
  }

  // Prefer validated IPv4 when available so single-address socket pinning never stalls on NAT64/broken IPv6 routes
  const preferred = records.find((r) => r.family === 4) ?? records[0];
  return {
    url: parsed,
    pinnedIp: preferred.address,
    pinnedFamily: preferred.family === 6 ? 6 : 4,
  };
}

/** Backward-compatible alias returning the validated URL. */
export async function assertSafePublicUrl(
  rawUrl: string,
  options?: SsrfGuardOptions,
): Promise<URL> {
  const res = await assertSafeExternalUrl(rawUrl, options);
  return res.url;
}

export interface SafeFetchResult {
  response: Response;
  finalUrl: string;
  redirectChain: string[];
}

function toHeaderRecord(headers?: RequestInit['headers']): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headers) return out;
  if (typeof (headers as { forEach?: unknown }).forEach === 'function') {
    (headers as Headers).forEach((v, k) => {
      out[k] = v;
    });
  } else if (Array.isArray(headers)) {
    for (const [k, v] of headers) out[k] = v;
  } else {
    for (const [k, v] of Object.entries(headers as Record<string, string | undefined>)) {
      if (v !== undefined) out[k] = String(v);
    }
  }
  return out;
}

async function performPinnedHttpRequest(params: {
  validated: ValidatedExternalUrl;
  init: RequestInit;
  timeoutMs: number;
  maxBodyBytes: number;
}): Promise<Response> {
  const { url, pinnedIp, pinnedFamily } = params.validated;
  const isHttps = url.protocol === 'https:';

  // Pin the pre-validated IP directly on the socket lookup callback (prevents DNS rebinding)
  const pinnedLookup = (
    _hostname: string,
    optsOrCb: unknown,
    maybeCb?: (err: NodeJS.ErrnoException | null, address: unknown, family?: number) => void,
  ) => {
    const cb = typeof optsOrCb === 'function' ? (optsOrCb as typeof maybeCb)! : maybeCb!;
    const wantsAll = typeof optsOrCb === 'object' && optsOrCb !== null && (optsOrCb as { all?: boolean }).all === true;
    if (wantsAll) {
      cb(null, [{ address: pinnedIp, family: pinnedFamily }]);
    } else {
      cb(null, pinnedIp, pinnedFamily);
    }
  };

  const agent = isHttps
    ? new https.Agent({ keepAlive: false, lookup: pinnedLookup as never })
    : new http.Agent({ keepAlive: false, lookup: pinnedLookup as never });

  let bodyBuf: Buffer | undefined;
  if (typeof params.init.body === 'string') {
    bodyBuf = Buffer.from(params.init.body, 'utf8');
  } else if (Buffer.isBuffer(params.init.body)) {
    bodyBuf = params.init.body;
  } else if (params.init.body instanceof Uint8Array) {
    bodyBuf = Buffer.from(params.init.body);
  }

  const headers: Record<string, string> = {
    'User-Agent': 'CodeCherrySecurityAuditor/1.0 (+defensive-posture-check)',
    ...toHeaderRecord(params.init.headers),
  };
  if (bodyBuf && !headers['Content-Length'] && !headers['content-length']) {
    headers['Content-Length'] = String(bodyBuf.length);
  }

  return new Promise<Response>((resolve, reject) => {
    let settled = false;
    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      agent.destroy();
      reject(err);
    };

    const req = (isHttps ? https : http).request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port ? Number(url.port) : isHttps ? 443 : 80,
        path: `${url.pathname}${url.search}`,
        method: params.init.method || 'GET',
        headers,
        agent,
        servername: isHttps && net.isIP(url.hostname) === 0 ? url.hostname : undefined,
        timeout: params.timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let received = 0;

        res.on('data', (chunk: Buffer) => {
          received += chunk.length;
          if (received > params.maxBodyBytes) {
            res.destroy();
            req.destroy();
            fail(new SsrfError(`Response body exceeded ${Math.round(params.maxBodyBytes / 1024 / 1024)}MB streaming cap.`));
            return;
          }
          chunks.push(chunk);
        });

        res.on('end', () => {
          if (settled) return;
          settled = true;
          agent.destroy();
          const outHeaders = new Headers();
          for (const [k, v] of Object.entries(res.headers)) {
            if (Array.isArray(v)) {
              for (const item of v) outHeaders.append(k, item);
            } else if (v !== undefined) {
              outHeaders.set(k, v);
            }
          }
          const raw = Buffer.concat(chunks);
          const status = res.statusCode ?? 200;
          const noBodyStatus = status === 204 || status === 205 || status === 304;
          resolve(
            new Response(noBodyStatus ? null : new Uint8Array(raw), {
              status,
              statusText: res.statusMessage ?? '',
              headers: outHeaders,
            }),
          );
        });

        res.on('error', (err) => fail(err));
      },
    );

    req.on('timeout', () => {
      req.destroy();
      fail(new SsrfError(`Outbound request timed out after ${params.timeoutMs}ms.`));
    });
    req.on('error', (err) => fail(err));

    if (params.init.signal) {
      if (params.init.signal.aborted) {
        req.destroy();
        fail(new SsrfError('Outbound request aborted.'));
        return;
      }
      params.init.signal.addEventListener(
        'abort',
        () => {
          req.destroy();
          fail(new SsrfError('Outbound request aborted.'));
        },
        { once: true },
      );
    }

    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

export async function safeFetch(
  rawUrl: string,
  init: RequestInit = {},
  options?: SsrfGuardOptions & { maxRedirects?: number; timeoutMs?: number; maxBodyBytes?: number },
): Promise<SafeFetchResult> {
  const maxRedirects = Math.min(SSRF_MAX_REDIRECTS, options?.maxRedirects ?? SSRF_MAX_REDIRECTS);
  const timeoutMs = options?.timeoutMs ?? SSRF_TIMEOUT_MS;
  const maxBodyBytes = options?.maxBodyBytes ?? SSRF_MAX_BODY_BYTES;
  const redirectChain: string[] = [];
  let currentUrl = rawUrl;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const validated = await assertSafeExternalUrl(currentUrl, options);
    const response = await performPinnedHttpRequest({
      validated,
      init,
      timeoutMs,
      maxBodyBytes,
    });

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      if (!location) {
        return { response, finalUrl: validated.url.toString(), redirectChain };
      }
      if (hop === maxRedirects) {
        throw new SsrfError(`Too many redirects (max ${maxRedirects}).`);
      }
      const nextUrl = new URL(location, validated.url).toString();
      redirectChain.push(validated.url.toString());
      await assertSafeExternalUrl(nextUrl, options);
      currentUrl = nextUrl;
      continue;
    }

    return { response, finalUrl: validated.url.toString(), redirectChain };
  }

  throw new SsrfError(`Too many redirects (max ${maxRedirects}).`);
}
