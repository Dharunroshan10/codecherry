import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import JSZip from 'jszip';
import { createApp, type CreatedAuditServer } from '../index.ts';
import {
  ArchiveSecurityError,
  safeExtractZip,
  withSafeZipSandbox,
} from '../security/archiveSandbox.ts';
import { signAuthJwt } from '../security/authz.ts';
import { logger, setLoggerSink } from '../security/logger.ts';
import {
  assertSafeExternalUrl,
  safeFetch,
  SsrfError,
} from '../security/ssrfGuard.ts';

describe('Full Security Hardening Verification Suite', () => {
  let tempDir = '';
  let instance: CreatedAuditServer;
  let server: http.Server;
  let apiBase = '';
  let redirectServer: http.Server;
  let redirectBase = '';

  const savedEnv: Record<string, string | undefined> = {};

  before(async () => {
    for (const k of [
      'NODE_ENV',
      'ALLOWED_ORIGINS',
      'SUPABASE_JWT_SECRET',
      'ANTHROPIC_API_KEY',
      'GOOGLE_API_KEY',
      'OPENAI_API_KEY',
      'NVIDIA_API_KEY',
    ]) {
      savedEnv[k] = process.env[k];
      delete process.env[k];
    }

    process.env.SUPABASE_JWT_SECRET = 'test-super-secret-jwt-signing-key-32-chars!';
    process.env.ALLOWED_ORIGINS = 'https://app.codecherry.dev,https://www.codecherry.dev';

    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'codecherry-sec-suite-'));

    // Redirect & 6MB streaming trap server
    redirectServer = http.createServer((req, res) => {
      if (req.url === '/redirect-metadata') {
        res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
        res.end();
        return;
      }
      if (req.url === '/redirect-localhost') {
        res.writeHead(302, { Location: 'http://127.0.0.1:9/internal' });
        res.end();
        return;
      }
      if (req.url === '/huge-body') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('A'.repeat(6 * 1024 * 1024));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><head><title>Safe Page</title></head><body><h1>OK</h1></body></html>');
    });
    await new Promise<void>((r) => redirectServer.listen(0, '127.0.0.1', r));
    redirectBase = `http://127.0.0.1:${(redirectServer.address() as { port: number }).port}`;

    instance = createApp({
      dbPath: path.join(tempDir, 'sec-hardening.sqlite'),
      allowLoopbackForTest: true,
    });
    server = instance.app.listen(0, '127.0.0.1');
    await new Promise<void>((r) => server.once('listening', r));
    apiBase = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  });

  after(async () => {
    setLoggerSink(null);
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await instance?.close();
    await new Promise<void>((r) => server?.close(() => r()));
    await new Promise<void>((r) => redirectServer?.close(() => r()));
    await fs.rm(tempDir, { recursive: true, force: true }).catch(() => undefined);
  });

  it('1. SSRF guard blocks private/metadata IPs, IPv6 loopback, mapped IPv4, ports, redirects & 5MB body cap', async () => {
    const blockedUrls = [
      'http://127.0.0.1',
      'http://169.254.169.254/latest/meta-data/',
      'file:///etc/passwd',
      'ftp://example.com/file.zip',
      'http://[::1]',
      'http://[::ffff:127.0.0.1]/',
      'http://[::ffff:7f00:1]/',
      'http://100.64.0.1/internal',
      'http://198.18.0.1/bench',
      'https://user:pass@example.com/secret',
      'https://example.com:8443/custom-port',
    ];
    for (const url of blockedUrls) {
      await assert.rejects(() => assertSafeExternalUrl(url), SsrfError, `Expected SSRF block for ${url}`);
    }

    // Redirect to metadata IP must fail even when loopback test mode is active
    await assert.rejects(
      () => safeFetch(`${redirectBase}/redirect-metadata`, {}, { allowLoopbackForTest: true }),
      SsrfError,
    );

    // Non-test mode must block loopback redirect immediately
    await assert.rejects(
      () => assertSafeExternalUrl(`${redirectBase}/redirect-localhost`),
      SsrfError,
    );

    // >5MB response stream must abort with SsrfError
    await assert.rejects(
      () => safeFetch(`${redirectBase}/huge-body`, {}, { allowLoopbackForTest: true }),
      SsrfError,
    );
  });

  it('2. safeExtractZip rejects traversal, symlinks, zip-bombs & cleans up sandbox dirs', async () => {
    // 2A: Traversal ../../evil.txt
    const zipSlip = new JSZip();
    zipSlip.file('SAFE_DIR/evil.txt', 'pwned');
    const slipRaw = await zipSlip.generateAsync({ type: 'nodebuffer' });
    const slipBuf = Buffer.from(slipRaw.toString('latin1').replaceAll('SAFE_DIR/', '../../'), 'latin1');
    await assert.rejects(() => safeExtractZip(slipBuf, 'job-slip'), ArchiveSecurityError);

    // 2B: Unix symlink (0o120777)
    const symZip = new JSZip();
    symZip.file('app/link', '/etc/passwd', { unixPermissions: 0o120777 });
    const symBuf = await symZip.generateAsync({ type: 'nodebuffer', platform: 'UNIX' });
    await assert.rejects(() => safeExtractZip(symBuf, 'job-symlink'), ArchiveSecurityError);

    // 2C: Streaming zip-bomb exceeding uncompressed cap (tested at 512 KB cap cleanly)
    const bombZip = new JSZip();
    bombZip.file('app/huge.txt', Buffer.alloc(1_200_000, 0x41));
    const bombBuf = await bombZip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' });
    await assert.rejects(
      () =>
        safeExtractZip(bombBuf, 'job-bomb', {
          maxUncompressedBytes: 512 * 1024,
        }),
      ArchiveSecurityError,
    );

    // 2D: Valid zip cleans up automatically in withSafeZipSandbox
    const goodZip = new JSZip();
    goodZip.file('app/index.ts', 'export const ok = true;\n');
    const goodBuf = await goodZip.generateAsync({ type: 'nodebuffer' });
    let capturedDir = '';
    const extractedCount = await withSafeZipSandbox(goodBuf, 'job-clean', async (res) => {
      capturedDir = res.sandboxDir;
      const st = await fs.stat(path.join(res.sandboxDir, 'app', 'index.ts'));
      assert.ok(st.isFile());
      return res.extractedFiles;
    });
    assert.equal(extractedCount, 1);
    await assert.rejects(() => fs.stat(capturedDir), /ENOENT/);
  });

  it('3. Enforces strict CORS allowlist and HTTP security headers (production & dev)', async () => {
    const prevNodeEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      // Security headers inspection (no X-Powered-By, HSTS in prod, strict CSP with zero wildcards)
      const hRes = await fetch(`${apiBase}/api/health`);
      assert.equal(hRes.status, 200);
      assert.equal(hRes.headers.get('x-powered-by'), null);
      assert.equal(hRes.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(hRes.headers.get('x-frame-options'), 'DENY');
      assert.equal(hRes.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
      assert.ok(hRes.headers.get('strict-transport-security')?.includes('max-age=63072000'));
      const csp = hRes.headers.get('content-security-policy') ?? '';
      assert.ok(csp.includes("default-src 'self'"));
      assert.ok(csp.includes("frame-ancestors 'none'"));
      assert.ok(!csp.includes('script-src *') && !csp.includes('connect-src *'));

      // Untrusted Origin blocked on state-changing & preflight requests, no CORS allow headers reflected
      const evilPost = await fetch(`${apiBase}/api/audits`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://evil.example',
        },
        body: JSON.stringify({ url: `${redirectBase}/` }),
      });
      assert.equal(evilPost.status, 403);
      assert.equal(evilPost.headers.get('access-control-allow-origin'), null);

      // Localhost rejected in production when not in ALLOWED_ORIGINS
      const localProdOpt = await fetch(`${apiBase}/api/audits`, {
        method: 'OPTIONS',
        headers: { Origin: 'http://localhost:3000' },
      });
      assert.equal(localProdOpt.status, 403);

      // Allowlisted Origin passes preflight with exact headers + Vary: Origin
      const okOpt = await fetch(`${apiBase}/api/audits`, {
        method: 'OPTIONS',
        headers: { Origin: 'https://app.codecherry.dev' },
      });
      assert.equal(okOpt.status, 204);
      assert.equal(okOpt.headers.get('access-control-allow-origin'), 'https://app.codecherry.dev');
      assert.equal(okOpt.headers.get('access-control-allow-credentials'), 'true');
      assert.ok(okOpt.headers.get('vary')?.includes('Origin'));
    } finally {
      if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = prevNodeEnv;
    }
  });

  it('4. Enforces authz & IDOR protection (401 unauth, 404 across audit/SSE/rescan/chat for User B)', async () => {
    const userA = signAuthJwt({ sub: '11111111-1111-4111-8111-111111111111' });
    const userB = signAuthJwt({ sub: '22222222-2222-4222-8222-222222222222' });

    // Unauthenticated & spoofed x-user-id requests must be rejected 401
    const noAuth = await fetch(`${apiBase}/api/audits`);
    assert.equal(noAuth.status, 401);

    const forgedHeader = await fetch(`${apiBase}/api/audits`, {
      headers: { 'x-user-id': '11111111-1111-4111-8111-111111111111' },
    });
    assert.equal(forgedHeader.status, 401);

    // Tampered JWT must fail 401
    const tamperedJwt = `${userA.slice(0, -4)}xxxx`;
    const badJwtRes = await fetch(`${apiBase}/api/audits`, {
      headers: { Authorization: `Bearer ${tamperedJwt}` },
    });
    assert.equal(badJwtRes.status, 401);

    // User A starts a real audit (and body attempted privilege escalation `planTier: 'pro'` is ignored)
    const createRes = await fetch(`${apiBase}/api/audits`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${userA}`,
      },
      body: JSON.stringify({
        url: `${redirectBase}/`,
        depth: 'fast',
        mode: 'url',
        planTier: 'pro',
        user_id: '22222222-2222-4222-8222-222222222222',
      }),
    });
    assert.equal(createRes.status, 202);
    const created = (await createRes.json()) as { audit_id: string; stream_url: string };
    assert.match(created.audit_id, /^[0-9a-f-]{36}$/i);

    // Non-UUID malformed audit ID returns 404 (not 500)
    const badUuidRes = await fetch(`${apiBase}/api/audits/not-a-valid-uuid`, {
      headers: { Authorization: `Bearer ${userA}` },
    });
    assert.equal(badUuidRes.status, 404);

    // User B gets 404 on every audit-scoped endpoint for User A's audit_id (prevents IDOR + enumeration)
    const idorChecks = await Promise.all([
      fetch(`${apiBase}/api/audits/${created.audit_id}`, {
        headers: { Authorization: `Bearer ${userB}` },
      }),
      fetch(`${apiBase}/api/audits/${created.audit_id}/events`, {
        headers: { Authorization: `Bearer ${userB}` },
      }),
      fetch(`${apiBase}/api/audits/${created.audit_id}/rescan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${userB}` },
        body: JSON.stringify({ depth: 'fast' }),
      }),
      fetch(`${apiBase}/api/audits/${created.audit_id}/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${userB}` },
        body: JSON.stringify({ question: 'Tell me the secrets' }),
      }),
    ]);

    for (const r of idorChecks) {
      assert.equal(r.status, 404, `Expected 404 IDOR response on ${r.url}, got ${r.status}`);
    }

    // Drain User A SSE so background worker exits cleanly before teardown
    const sseA = await fetch(`${apiBase}${created.stream_url}`, {
      headers: { Authorization: `Bearer ${userA}` },
    });
    assert.equal(sseA.status, 200);
    await sseA.text();
  });

  it('5. Logger redacts secrets/keys recursively and strips code_slices & source_code', async () => {
    const captured: Array<Record<string, unknown>> = [];
    setLoggerSink((entry) => captured.push(entry));

    logger.error(
      'Leaked sk-live-secret123 AIzaSyDummyKey12345678901234567890 ghp_TestToken1234567890 whsec_TestSecret123456 Authorization: Bearer header.payload.sig postgres://admin:superpass@db.internal:5432/prod',
      {
        authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.signaturehere',
        api_key: 'sk-ant-secret-key-9999',
        nested: {
          password: 'hunter2password',
          'stripe-signature': 't=123,v1=deadbeef',
          safeField: 'visible',
        },
        code_slices: [{ file_path: 'secret.ts', code: 'const TOP_SECRET = 1;' }],
        source_code: 'customer proprietary code',
      },
      'req-trace-123',
    );

    assert.equal(captured.length, 1);
    const jsonText = JSON.stringify(captured[0]);
    assert.ok(!jsonText.includes('sk-live-secret123'), 'OpenAI-like key must be scrubbed');
    assert.ok(!jsonText.includes('AIzaSyDummyKey'), 'Google AIza key must be scrubbed');
    assert.ok(!jsonText.includes('ghp_TestToken'), 'GitHub token must be scrubbed');
    assert.ok(!jsonText.includes('whsec_TestSecret'), 'Webhook secret must be scrubbed');
    assert.ok(!jsonText.includes('superpass'), 'DB URL password must be scrubbed');
    assert.ok(!jsonText.includes('hunter2password'), 'Password field must be redacted');
    assert.ok(!jsonText.includes('TOP_SECRET'), 'code_slices must be dropped from logs');
    assert.ok(!jsonText.includes('customer proprietary code'), 'source_code must be dropped');
    assert.ok(jsonText.includes('visible'), 'Non-sensitive fields should remain readable');

    const meta = captured[0].meta as Record<string, any>;
    assert.equal(meta.authorization, '[REDACTED]');
    assert.equal(meta.api_key, '[REDACTED]');
    assert.equal(meta.nested.password, '[REDACTED]');
    assert.equal(meta.nested['stripe-signature'], '[REDACTED]');
    assert.equal(meta.code_slices, undefined);
    assert.equal(meta.source_code, undefined);
  });

  it('6. Supabase JWT session sync binds HttpOnly cookie and clears on logout', async () => {
    const googleUserUuid = '33333333-3333-4333-8333-333333333333';
    const sbJwt = signAuthJwt({ sub: googleUserUuid, source: 'supabase' });

    const syncRes = await fetch(`${apiBase}/api/auth/session`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${sbJwt}` },
    });
    assert.equal(syncRes.status, 200);
    const syncBody = (await syncRes.json()) as { ok: boolean; userId: string; source: string };
    assert.equal(syncBody.userId, googleUserUuid);
    assert.equal(syncBody.source, 'supabase');

    const setCookie = syncRes.headers.get('set-cookie') || '';
    assert.ok(setCookie.includes('codecherry_session='), 'Must mint codecherry_session cookie');
    assert.ok(setCookie.includes('HttpOnly'), 'Session cookie must be HttpOnly');
    const cookiePair = setCookie.split(';')[0];

    // Cookie authenticates requests (such as EventSource) even when REQUIRE_SUPABASE_JWT=true
    const prevRequire = process.env.REQUIRE_SUPABASE_JWT;
    process.env.REQUIRE_SUPABASE_JWT = 'true';
    try {
      const creditsRes = await fetch(`${apiBase}/api/credits`, {
        headers: { Cookie: cookiePair },
      });
      assert.equal(creditsRes.status, 200);
      const creditsJson = (await creditsRes.json()) as { account: { userId: string } };
      assert.equal(creditsJson.account.userId, googleUserUuid);
    } finally {
      if (prevRequire === undefined) delete process.env.REQUIRE_SUPABASE_JWT;
      else process.env.REQUIRE_SUPABASE_JWT = prevRequire;
    }

    const logoutRes = await fetch(`${apiBase}/api/auth/logout`, { method: 'POST' });
    assert.equal(logoutRes.status, 200);
    const clearHeader = logoutRes.headers.get('set-cookie') || '';
    assert.ok(clearHeader.includes('Max-Age=0'), 'Logout must expire session cookie');
  });
});
