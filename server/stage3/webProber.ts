import { HostRateLimiter } from '../security/rateLimiter.ts';
import { isUrlAllowedByRoe, type LoadedRoePolicy } from '../security/roePolicy.ts';
import { safeFetch, SsrfError, type SsrfGuardOptions } from '../security/ssrfGuard.ts';
import { scanFileForSecrets } from '../stage1/secretScanner.ts';
import { computeFindingFingerprint } from '../storage/diffEngine.ts';
import type { NormalizedFinding } from '../types.ts';

function isUnsignedJwtCookie(cookieValue: string): boolean {
  const parts = cookieValue.split('.');
  if (parts.length !== 3) return false;
  try {
    const headerJson = Buffer.from(parts[0], 'base64url').toString('utf8');
    const header = JSON.parse(headerJson) as { alg?: string };
    return typeof header.alg === 'string' && header.alg.toLowerCase() === 'none';
  } catch {
    return false;
  }
}

export interface Stage3Result {
  findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>;
  pagesCrawled: number;
  bundlesScanned: number;
  discoveredEndpoints: string[];
  ownershipVerified: boolean;
  notes: string[];
}

function makeDastFinding(params: {
  ruleId: string;
  severity: NormalizedFinding['severity'];
  confidence: number;
  category: string;
  title: string;
  summary: string;
  file: string;
  line?: number;
  snippet: string;
  evidence: string;
  fixEstimateUsd: number;
}): Omit<NormalizedFinding, 'rank' | 'verificationStatus'> {
  const fingerprint = computeFindingFingerprint({
    ruleId: params.ruleId,
    file: params.file,
    snippet: params.snippet,
  });
  return {
    id: `s3-${fingerprint}`,
    fingerprint,
    ruleId: params.ruleId,
    severity: params.severity,
    confidence: params.confidence,
    category: params.category,
    title: params.title,
    summary: params.summary,
    file: params.file,
    line: params.line ?? 1,
    snippet: params.snippet,
    evidence: params.evidence,
    codeContext: [{ line: params.line ?? 1, text: params.snippet, highlight: true }],
    sourceStage: 'stage3_dast',
    fixEstimateUsd: params.fixEstimateUsd,
    fixPrompt: '',
    toolPrompts: {} as NormalizedFinding['toolPrompts'],
  };
}

function extractSameOriginLinks(html: string, baseUrl: URL): string[] {
  const links = new Set<string>();
  const re = /href\s*=\s*['"]([^'"#]+)['"]/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) !== null) {
    try {
      const u = new URL(m[1], baseUrl);
      if (u.origin !== baseUrl.origin) continue;
      if (/\.(png|jpg|jpeg|svg|gif|webp|ico|css|woff2?|pdf|zip)$/i.test(u.pathname)) continue;
      u.hash = '';
      links.add(u.toString());
    } catch {
      // ignore malformed href
    }
  }
  return [...links];
}

function extractScriptUrls(html: string, baseUrl: URL): string[] {
  const scripts = new Set<string>();
  const re = /<script[^>]+src\s*=\s*['"]([^'"]+)['"]/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) !== null) {
    try {
      const u = new URL(m[1], baseUrl);
      if (u.origin === baseUrl.origin) scripts.add(u.toString());
    } catch {
      // ignore
    }
  }
  return [...scripts];
}

function extractInlineScripts(html: string): string[] {
  const blocks: string[] = [];
  const re = /<script(?![^>]*src=)[^>]*>([\s\S]*?)<\/script>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) !== null) {
    if (m[1].trim().length > 10) blocks.push(m[1]);
  }
  return blocks;
}

function extractApiEndpointsAndSupabase(text: string): { endpoints: string[]; supabaseUrl: string | null } {
  const endpoints = new Set<string>();
  const epRe = /['"`](\/api\/[A-Za-z0-9/_-]+|\/graphql|\/rest\/v1\/[A-Za-z0-9_-]+)['"`]/g;
  let m: RegExpExecArray | null;
  while ((m = epRe.exec(text)) !== null) {
    endpoints.add(m[1]);
  }
  const supaMatch = text.match(/https:\/\/[a-z0-9-]+\.supabase\.co/i);
  return { endpoints: [...endpoints], supabaseUrl: supaMatch ? supaMatch[0] : null };
}

export async function runStage3WebProber(params: {
  targetUrl: string;
  ownershipToken?: string;
  maxPages?: number;
  maxDepth?: number;
  ssrfOptions?: SsrfGuardOptions;
  roePolicy?: LoadedRoePolicy;
}): Promise<Stage3Result> {
  const maxPages = Math.min(params.maxPages ?? 10, params.roePolicy?.maxDastPages ?? 10);
  const maxDepth = params.maxDepth ?? 2;
  const limiter = new HostRateLimiter(150);
  const findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> = [];
  const seenFp = new Set<string>();
  const notes: string[] = [];
  const discoveredEndpoints = new Set<string>();
  const bundlesToScan = new Set<string>();
  let supabaseUrl: string | null = null;
  let ownershipVerified = false;
  let pagesCrawled = 0;
  let bundlesScanned = 0;

  const pushFinding = (f: Omit<NormalizedFinding, 'rank' | 'verificationStatus'>) => {
    if (seenFp.has(f.fingerprint)) return;
    seenFp.add(f.fingerprint);
    findings.push(f);
  };

  let startUrlObj: URL;
  try {
    startUrlObj = new URL(params.targetUrl.trim());
  } catch {
    throw new SsrfError(`Invalid target URL: ${params.targetUrl}`);
  }

  // Enforce Rules of Engagement allowedDomains before sending any packet
  if (params.roePolicy && !isUrlAllowedByRoe(startUrlObj.toString(), params.roePolicy)) {
    notes.push(`Blocked DAST probe for ${startUrlObj.origin}: not listed in RoE allowedDomains.`);
    return {
      findings,
      pagesCrawled: 0,
      bundlesScanned: 0,
      discoveredEndpoints: [],
      ownershipVerified: false,
      notes,
    };
  }

  // Flag plain HTTP root URL immediately
  if (startUrlObj.protocol === 'http:' && !params.ssrfOptions?.allowLoopbackForTest) {
    pushFinding(
      makeDastFinding({
        ruleId: 'dast-insecure-http',
        severity: 'HIGH',
        confidence: 0.96,
        category: 'Transport',
        title: 'Live site uses unencrypted HTTP instead of HTTPS',
        summary: 'Visitors and session cookies sent over plain http:// can be intercepted or altered on public Wi-Fi or corporate networks.',
        file: startUrlObj.origin,
        snippet: startUrlObj.toString(),
        evidence: 'Target URL protocol is http: rather than https:.',
        fixEstimateUsd: 40,
      }),
    );
  }

  const queue: Array<{ url: string; depth: number }> = [{ url: startUrlObj.toString(), depth: 0 }];
  const visited = new Set<string>();

  while (queue.length > 0 && pagesCrawled < maxPages) {
    const item = queue.shift()!;
    if (visited.has(item.url)) continue;
    visited.add(item.url);

    await limiter.wait(startUrlObj.host);

    let res: Response;
    let finalUrl: string;
    try {
      const result = await safeFetch(
        item.url,
        {
          method: 'GET',
          headers: {
            Accept: 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8',
            Origin: 'https://codecherry-cors-check.invalid',
          },
        },
        { ...params.ssrfOptions, timeoutMs: 8000 },
      );
      res = result.response;
      finalUrl = result.finalUrl;
    } catch (err) {
      if (err instanceof SsrfError) throw err;
      notes.push(`Could not fetch ${item.url}: ${err instanceof Error ? err.message : 'network error'}`);
      continue;
    }

    pagesCrawled++;

    // Ownership header check
    if (params.ownershipToken && res.headers.get('x-codecherry-verify') === params.ownershipToken) {
      ownershipVerified = true;
    }

    // Only inspect security headers once on the primary entry URL (avoid noise across routes)
    if (pagesCrawled === 1) {
      const hsts = res.headers.get('strict-transport-security');
      const csp = res.headers.get('content-security-policy');
      const xfo = res.headers.get('x-frame-options');
      const xcto = res.headers.get('x-content-type-options');
      const refPolicy = res.headers.get('referrer-policy');

      if (finalUrl.startsWith('https://') && !hsts) {
        pushFinding(
          makeDastFinding({
            ruleId: 'dast-missing-hsts',
            severity: 'MEDIUM',
            confidence: 0.9,
            category: 'Headers',
            title: 'Missing Strict-Transport-Security (HSTS) header',
            summary: 'Without HSTS, browsers can momentarily downgrade requests to unencrypted HTTP on first visit.',
            file: finalUrl,
            snippet: 'Strict-Transport-Security: <missing>',
            evidence: `HTTP ${res.status} response from ${finalUrl} omitted Strict-Transport-Security.`,
            fixEstimateUsd: 35,
          }),
        );
      }

      if (!csp) {
        pushFinding(
          makeDastFinding({
            ruleId: 'dast-missing-csp',
            severity: 'MEDIUM',
            confidence: 0.88,
            category: 'Headers',
            title: 'Missing Content-Security-Policy (CSP) header',
            summary: 'Without a CSP header, any injected script (XSS) can load external payloads and exfiltrate session data.',
            file: finalUrl,
            snippet: 'Content-Security-Policy: <missing>',
            evidence: `HTTP ${res.status} response omitted Content-Security-Policy.`,
            fixEstimateUsd: 65,
          }),
        );
      }

      if (!xfo && !(csp && /frame-ancestors/i.test(csp))) {
        pushFinding(
          makeDastFinding({
            ruleId: 'dast-missing-clickjack-protection',
            severity: 'LOW',
            confidence: 0.84,
            category: 'Headers',
            title: 'Missing clickjacking protection (X-Frame-Options / frame-ancestors)',
            summary: 'Other sites could embed your app in a hidden iframe and trick logged-in users into clicking buttons.',
            file: finalUrl,
            snippet: 'X-Frame-Options: <missing>',
            evidence: 'Neither X-Frame-Options nor CSP frame-ancestors was set.',
            fixEstimateUsd: 25,
          }),
        );
      }

      if (!xcto || xcto.toLowerCase() !== 'nosniff') {
        pushFinding(
          makeDastFinding({
            ruleId: 'dast-missing-nosniff',
            severity: 'LOW',
            confidence: 0.82,
            category: 'Headers',
            title: 'Missing X-Content-Type-Options: nosniff header',
            summary: 'Setting nosniff prevents browsers from MIME-sniffing uploaded assets into executable scripts.',
            file: finalUrl,
            snippet: `X-Content-Type-Options: ${xcto ?? '<missing>'}`,
            evidence: 'Header absent or not set to nosniff.',
            fixEstimateUsd: 20,
          }),
        );
      }

      if (!refPolicy) {
        notes.push('Referrer-Policy header is not set; consider "strict-origin-when-cross-origin".');
      }

      // CORS check
      const acao = res.headers.get('access-control-allow-origin');
      const acac = res.headers.get('access-control-allow-credentials');
      if (acao && acac?.toLowerCase() === 'true' && (acao === '*' || acao === 'https://codecherry-cors-check.invalid')) {
        pushFinding(
          makeDastFinding({
            ruleId: 'dast-cors-reflected-credentials',
            severity: 'HIGH',
            confidence: 0.94,
            category: 'CORS',
            title: 'CORS reflects untrusted Origin with Allow-Credentials: true',
            summary: 'Any third-party website can read authenticated responses from your app using a victim’s browser cookies.',
            file: finalUrl,
            snippet: `Access-Control-Allow-Origin: ${acao} | Allow-Credentials: true`,
            evidence: `Sent test Origin "https://codecherry-cors-check.invalid" and received reflected ACAO "${acao}" with credentials enabled.`,
            fixEstimateUsd: 65,
          }),
        );
      } else if (acao === '*') {
        pushFinding(
          makeDastFinding({
            ruleId: 'dast-cors-wildcard',
            severity: 'LOW',
            confidence: 0.8,
            category: 'CORS',
            title: 'Wildcard Access-Control-Allow-Origin: * header on HTML/app response',
            summary: 'Confirm this origin does not serve private user data cross-origin.',
            file: finalUrl,
            snippet: 'Access-Control-Allow-Origin: *',
            evidence: 'Server responded with Access-Control-Allow-Origin: *.',
            fixEstimateUsd: 25,
          }),
        );
      }

      // Cookie security flags
      const setCookies =
        typeof (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie === 'function'
          ? (res.headers as unknown as { getSetCookie: () => string[] }).getSetCookie()
          : res.headers.get('set-cookie')
            ? [res.headers.get('set-cookie')!]
            : [];

      for (const cookie of setCookies) {
        const pair = cookie.split(';')[0] ?? '';
        const eqIdx = pair.indexOf('=');
        const cookieName = (eqIdx > 0 ? pair.slice(0, eqIdx) : pair).trim() || 'session';
        const cookieVal = eqIdx > 0 ? pair.slice(eqIdx + 1).trim() : '';
        if (cookieVal && isUnsignedJwtCookie(cookieVal)) {
          pushFinding(
            makeDastFinding({
              ruleId: 'dast-unsigned-jwt-cookie',
              severity: 'CRITICAL',
              confidence: 0.96,
              category: 'Auth',
              title: `Auth cookie "${cookieName}" carries an unsigned JWT (alg: none)`,
              summary: 'An unsigned JWT lets any attacker modify user_id or role claims inside their cookie and impersonate admins.',
              file: finalUrl,
              snippet: `Set-Cookie: ${cookieName}=<unsigned JWT alg:none>`,
              evidence: `Decoded base64url header of cookie "${cookieName}" declared alg: "none".`,
              fixEstimateUsd: 120,
            }),
          );
        }
        const lower = cookie.toLowerCase();
        const missing: string[] = [];
        if (!lower.includes('httponly')) missing.push('HttpOnly');
        if (!lower.includes('secure') && finalUrl.startsWith('https://')) missing.push('Secure');
        if (!lower.includes('samesite=')) missing.push('SameSite');
        if (missing.length > 0 && /(sess|auth|token|jwt|sid|login|user)/i.test(cookieName)) {
          pushFinding(
            makeDastFinding({
              ruleId: 'dast-insecure-cookie',
              severity: missing.includes('HttpOnly') ? 'HIGH' : 'MEDIUM',
              confidence: 0.88,
              category: 'Cookies',
              title: `Auth cookie "${cookieName}" missing ${missing.join(', ')} flag(s)`,
              summary: `Cookies without ${missing.join(', ')} increase the risk of session theft via XSS, downgrade attacks, or CSRF.`,
              file: finalUrl,
              snippet: `Set-Cookie: ${cookieName}=••••; (missing ${missing.join(', ')})`,
              evidence: `Inspected Set-Cookie header flags on ${finalUrl}.`,
              fixEstimateUsd: 45,
            }),
          );
        }
      }
    }

    const contentType = res.headers.get('content-type') || '';
    if (!contentType.includes('text/html')) continue;

    const html = await res.text();
    const inlineScripts = extractInlineScripts(html);
    for (const inlineCode of inlineScripts) {
      for (const hit of scanFileForSecrets(`${finalUrl} (inline script)`, inlineCode)) {
        pushFinding({ ...hit, sourceStage: 'stage3_dast' });
      }
      const discovered = extractApiEndpointsAndSupabase(inlineCode);
      for (const ep of discovered.endpoints) discoveredEndpoints.add(ep);
      if (discovered.supabaseUrl) supabaseUrl = discovered.supabaseUrl;
    }

    for (const scriptUrl of extractScriptUrls(html, new URL(finalUrl))) {
      bundlesToScan.add(scriptUrl);
    }

    if (item.depth < maxDepth) {
      for (const nextLink of extractSameOriginLinks(html, new URL(finalUrl))) {
        if (!visited.has(nextLink)) {
          queue.push({ url: nextLink, depth: item.depth + 1 });
        }
      }
    }
  }

  // Scan up to 8 same-origin JS bundles for exposed client secrets & source maps
  for (const bundleUrl of [...bundlesToScan].slice(0, 8)) {
    await limiter.wait(startUrlObj.host);
    try {
      const { response } = await safeFetch(bundleUrl, { method: 'GET' }, { ...params.ssrfOptions, timeoutMs: 7000 });
      if (!response.ok) continue;
      const body = await response.text();
      if (body.length > 512 * 1024) continue;
      bundlesScanned++;

      for (const hit of scanFileForSecrets(bundleUrl, body)) {
        pushFinding({
          ...hit,
          title: `Client JS bundle exposes secret: ${hit.title}`,
          sourceStage: 'stage3_dast',
        });
      }

      const discovered = extractApiEndpointsAndSupabase(body);
      for (const ep of discovered.endpoints) discoveredEndpoints.add(ep);
      if (discovered.supabaseUrl) supabaseUrl = discovered.supabaseUrl;

      // Safe HEAD check for publicly exposed source maps
      if (body.includes('sourceMappingURL=')) {
        try {
          const { response: mapRes } = await safeFetch(`${bundleUrl}.map`, { method: 'HEAD' }, { ...params.ssrfOptions, timeoutMs: 4000 });
          if (mapRes.ok && (mapRes.headers.get('content-type') || '').includes('json')) {
            pushFinding(
              makeDastFinding({
                ruleId: 'dast-public-sourcemap',
                severity: 'LOW',
                confidence: 0.85,
                category: 'Exposure',
                title: 'Production JavaScript source map is publicly accessible',
                summary: 'Public .js.map files expose original unminified source code, file paths, and internal logic to anyone inspecting your app.',
                file: `${bundleUrl}.map`,
                snippet: `HTTP 200 ${bundleUrl}.map`,
                evidence: 'HEAD probe confirmed public JSON source map availability.',
                fixEstimateUsd: 30,
              }),
            );
          }
        } catch {
          // ignore
        }
      }
    } catch {
      // skip unreachable bundle
    }
  }

  // Ownership verification via /.well-known/codecherry-verify.txt
  if (params.ownershipToken && !ownershipVerified) {
    try {
      const verifyUrl = `${startUrlObj.origin}/.well-known/codecherry-verify.txt`;
      const { response } = await safeFetch(verifyUrl, { method: 'GET' }, { ...params.ssrfOptions, timeoutMs: 5000 });
      if (response.ok) {
        const body = (await response.text()).trim();
        if (body === params.ownershipToken.trim()) {
          ownershipVerified = true;
        }
      }
    } catch {
      // not verified
    }
  }

  // Safe, read-only SaaS exposure probes (/.env, /.git/HEAD, /openapi.json, /swagger.json)
  const sensitivePaths: Array<{
    path: string;
    ruleId: string;
    severity: NormalizedFinding['severity'];
    title: string;
    summary: string;
    matchBody: (body: string, contentType: string) => boolean;
    fixEstimateUsd: number;
  }> = [
    {
      path: '/.env',
      ruleId: 'dast-exposed-dotenv',
      severity: 'CRITICAL',
      title: 'Live site publicly exposes its .env secret file',
      summary: 'Anyone can download your environment variables (API keys, DB credentials, webhook secrets) with a single GET /.env request.',
      matchBody: (body) => /^(?:[A-Z0-9_]{3,}(?:KEY|SECRET|TOKEN|PASSWORD|URL)\s*=)/m.test(body),
      fixEstimateUsd: 120,
    },
    {
      path: '/.git/HEAD',
      ruleId: 'dast-exposed-git-head',
      severity: 'CRITICAL',
      title: 'Live site publicly exposes the .git directory',
      summary: 'Attackers can reconstruct your entire source code, commit history, and any previously committed secrets from /.git/.',
      matchBody: (body) => /^ref:\s+refs\/heads\//m.test(body.trim()),
      fixEstimateUsd: 100,
    },
    {
      path: '/openapi.json',
      ruleId: 'dast-exposed-api-schema',
      severity: 'LOW',
      title: 'Public OpenAPI schema (/openapi.json) is accessible without auth',
      summary: 'Public API specs give attackers a complete map of internal routes, parameters, and admin endpoints.',
      matchBody: (body, ct) => ct.includes('json') && /"openapi"\s*:|"paths"\s*:/i.test(body),
      fixEstimateUsd: 30,
    },
    {
      path: '/swagger.json',
      ruleId: 'dast-exposed-api-schema',
      severity: 'LOW',
      title: 'Public Swagger schema (/swagger.json) is accessible without auth',
      summary: 'Public API specs give attackers a complete map of internal routes, parameters, and admin endpoints.',
      matchBody: (body, ct) => ct.includes('json') && /"swagger"\s*:|"paths"\s*:/i.test(body),
      fixEstimateUsd: 30,
    },
  ];

  for (const probe of sensitivePaths) {
    await limiter.wait(startUrlObj.host);
    try {
      const probeUrl = `${startUrlObj.origin}${probe.path}`;
      const { response } = await safeFetch(probeUrl, { method: 'GET' }, { ...params.ssrfOptions, timeoutMs: 4000 });
      if (!response.ok) continue;
      const body = (await response.text()).slice(0, 8192);
      const ct = (response.headers.get('content-type') || '').toLowerCase();
      if (probe.matchBody(body, ct)) {
        pushFinding(
          makeDastFinding({
            ruleId: probe.ruleId,
            severity: probe.severity,
            confidence: 0.95,
            category: 'Exposure',
            title: probe.title,
            summary: probe.summary,
            file: probeUrl,
            snippet: `HTTP ${response.status} ${probeUrl}`,
            evidence: `Read-only GET probe on ${probe.path} returned HTTP ${response.status} with matching exposure signature.`,
            fixEstimateUsd: probe.fixEstimateUsd,
          }),
        );
      }
    } catch {
      // ignore unreachable probe path
    }
  }

  // Ownership-gated read-only endpoint & PostgREST metadata checks (NO PII retrieval, NO destructive methods)
  if (ownershipVerified) {
    notes.push('Domain ownership verified — ran safe, read-only metadata checks on discovered endpoints.');
    for (const ep of [...discoveredEndpoints].slice(0, 6)) {
      await limiter.wait(startUrlObj.host);
      try {
        const epUrl = new URL(ep, startUrlObj.origin).toString();
        if (ep === '/graphql' && params.roePolicy?.mode === 'authorized_deep') {
          const { response: gqlRes } = await safeFetch(
            epUrl,
            {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ query: '{ __schema { queryType { name } } }' }),
            },
            { ...params.ssrfOptions, timeoutMs: 4000 },
          );
          if (gqlRes.ok) {
            const gqlBody = await gqlRes.text();
            if (gqlBody.includes('__schema')) {
              pushFinding(
                makeDastFinding({
                  ruleId: 'dast-graphql-introspection',
                  severity: 'MEDIUM',
                  confidence: 0.92,
                  category: 'Exposure',
                  title: 'GraphQL introspection is enabled in production',
                  summary: 'Introspection lets attackers enumerate every query, mutation, and private field in your GraphQL schema.',
                  file: epUrl,
                  snippet: 'POST /graphql { __schema { queryType { name } } } -> 200',
                  evidence: 'Ownership-verified read-only introspection probe returned schema metadata.',
                  fixEstimateUsd: 45,
                }),
              );
            }
          }
          continue;
        }
        const { response } = await safeFetch(epUrl, { method: 'HEAD' }, { ...params.ssrfOptions, timeoutMs: 4000 });
        if (response.ok && !/health|public|status/i.test(ep)) {
          notes.push(`Read-only HEAD check returned HTTP ${response.status} on ${ep} (verify auth enforcement server-side).`);
        }
      } catch {
        // ignore
      }
    }
    if (supabaseUrl) {
      notes.push(`Detected Supabase project URL (${supabaseUrl}) in client bundle; confirm anon key tables enforce strict RLS policies.`);
    }
  } else if (discoveredEndpoints.size > 0 || supabaseUrl) {
    notes.push(
      `Discovered ${discoveredEndpoints.size} endpoint(s)${supabaseUrl ? ' + Supabase URL' : ''} passively. Active read-only endpoint checks require domain ownership verification (/.well-known/codecherry-verify.txt or x-codecherry-verify header).`,
    );
  }

  return {
    findings,
    pagesCrawled,
    bundlesScanned,
    discoveredEndpoints: [...discoveredEndpoints],
    ownershipVerified,
    notes,
  };
}
