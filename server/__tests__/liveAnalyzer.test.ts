import assert from 'node:assert/strict';
import http from 'node:http';
import { describe, it } from 'node:test';
import { InsufficientCreditsError, PrepayExhaustedError } from '../../src/lib/ai/metered-gateway.ts';
import { answerGroundedChatFromReport } from '../chat/groundedChat.ts';
import { createApp } from '../index.ts';
import { fetchPublicGitHubRepoViaApi } from '../ingestion/githubApiFetcher.ts';
import { runLiveAnalysisStream } from '../pipeline/liveAnalyzer.ts';
import { buildGoogleProviderConfig, callRoutedLlm } from '../stage4/llmRouter.ts';
import { signAuthJwt } from '../security/authz.ts';
import { runVerificationLoop } from '../vaccine/verifyLoop.ts';

describe('Live AI Analyzer & Serverless Engine Suite', () => {
  it('analyzes multi-file project structure, AST graph, Mermaid, and real findings (zero-LLM safe)', async () => {
    const prevGemini = process.env.GOOGLE_API_KEY;
    const prevNvidia = process.env.NVIDIA_API_KEY;
    const prevAnthropic = process.env.ANTHROPIC_API_KEY;
    const prevOpenAi = process.env.OPENAI_API_KEY;
    delete process.env.GOOGLE_API_KEY;
    delete process.env.NVIDIA_API_KEY;
    delete process.env.ANTHROPIC_API_KEY;
    delete process.env.OPENAI_API_KEY;

    const events: Array<Record<string, unknown>> = [];
    try {
      const { report, chunks } = await runLiveAnalysisStream({
        userId: '11111111-1111-4111-8111-111111111111',
        input: {
          kind: 'folder',
          sourceLabel: 'sample-saas',
          depth: 'deep',
          files: [
            {
              path: 'package.json',
              content: JSON.stringify({
                name: 'sample-saas',
                dependencies: { react: '^19.0.0', express: '^5.0.0', stripe: '^17.0.0' },
              }),
            },
            {
              path: 'supabase/migrations/0001_customers.sql',
              content:
                'CREATE TABLE customers (id uuid PRIMARY KEY, email text);\nCREATE POLICY open_all ON customers FOR SELECT USING (true);',
            },
            {
              path: 'server/webhook.ts',
              content:
                'export async function handleStripeWebhook(req: any) {\n  const event = JSON.parse(req.body);\n  return event.type;\n}\n',
            },
            {
              path: 'src/App.tsx',
              content:
                'import React from "react";\nexport function App() { return <div>Hello</div>; }\n',
            },
          ],
        },
        emit: (ev) => events.push(ev as Record<string, unknown>),
      });

      assert.equal(report.filesScanned, 4);
      assert.ok(report.architectureOverview, 'Must return architectureOverview');
      assert.ok(report.architectureOverview!.techStack.includes('React'));
      assert.ok(report.architectureOverview!.techStack.includes('Express'));
      assert.ok(report.architectureOverview!.fileTree.length === 4);
      assert.ok(report.architectureMermaid && report.architectureMermaid.includes('flowchart'));
      assert.ok(report.findings.length >= 1, 'Should detect permissive RLS / real finding');
      assert.ok(chunks.length >= 2, 'Should produce AST chunks for grounded chat');
      assert.ok(events.some((e) => e.type === 'complete'), 'Must emit complete SSE event');
    } finally {
      if (prevGemini !== undefined) process.env.GOOGLE_API_KEY = prevGemini;
      if (prevNvidia !== undefined) process.env.NVIDIA_API_KEY = prevNvidia;
      if (prevAnthropic !== undefined) process.env.ANTHROPIC_API_KEY = prevAnthropic;
      if (prevOpenAi !== undefined) process.env.OPENAI_API_KEY = prevOpenAi;
    }
  });

  it('handles clean zero-hit codebase gracefully without inventing findings', async () => {
    const prevGemini = process.env.GOOGLE_API_KEY;
    const prevNvidia = process.env.NVIDIA_API_KEY;
    const prevAnthropic = process.env.ANTHROPIC_API_KEY;
    const prevOpenAi = process.env.OPENAI_API_KEY;
    delete process.env.GOOGLE_API_KEY;
    delete process.env.NVIDIA_API_KEY;
    delete process.env.ANTHROPIC_API_KEY;
    delete process.env.OPENAI_API_KEY;

    try {
      const { report, chunks } = await runLiveAnalysisStream({
        userId: '11111111-1111-4111-8111-111111111111',
        input: {
          kind: 'snippet',
          sourceLabel: 'clean-helper',
          depth: 'deep',
          files: [
            {
              path: 'src/math.ts',
              content: 'export function addNumbers(a: number, b: number): number {\n  return a + b;\n}\n',
            },
          ],
        },
        emit: () => undefined,
      });

      assert.equal(report.filesScanned, 1);
      assert.ok(report.architectureOverview?.projectSummary.includes('clean-helper'));
      assert.equal(report.findings.filter((f) => f.severity === 'CRITICAL').length, 0);

      // Grounded chat refuses unseen file paths
      const refusal = await answerGroundedChatFromReport({
        report,
        chunks,
        question: 'What bugs are in src/secret_billing.ts?',
      });
      assert.ok(refusal.unseenFilesRefused.includes('src/secret_billing.ts'));
      assert.equal(refusal.grounded, true);
    } finally {
      if (prevGemini !== undefined) process.env.GOOGLE_API_KEY = prevGemini;
      if (prevNvidia !== undefined) process.env.NVIDIA_API_KEY = prevNvidia;
      if (prevAnthropic !== undefined) process.env.ANTHROPIC_API_KEY = prevAnthropic;
      if (prevOpenAi !== undefined) process.env.OPENAI_API_KEY = prevOpenAi;
    }
  });

  it('streams SSE events from POST /api/analyze and answers via POST /api/chat', async () => {
    const prevGemini = process.env.GOOGLE_API_KEY;
    const prevNvidia = process.env.NVIDIA_API_KEY;
    const prevAnthropic = process.env.ANTHROPIC_API_KEY;
    const prevOpenAi = process.env.OPENAI_API_KEY;
    delete process.env.GOOGLE_API_KEY;
    delete process.env.NVIDIA_API_KEY;
    delete process.env.ANTHROPIC_API_KEY;
    delete process.env.OPENAI_API_KEY;

    const { app, close } = createApp({ dbPath: ':memory:' });
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const apiBase = `http://127.0.0.1:${addr.port}`;
    const jwt = signAuthJwt({ sub: '44444444-4444-4444-8444-444444444444' });

    try {
      const analyzeRes = await fetch(`${apiBase}/api/analyze`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${jwt}`,
        },
        body: JSON.stringify({
          kind: 'snippet',
          sourceLabel: 'api-route-check',
          depth: 'deep',
          files: [
            {
              path: 'api/users.ts',
              content:
                'export async function getUser(req: any, db: any) {\n  return db.query(`SELECT * FROM users WHERE id = ${req.query.id}`);\n}\n',
            },
          ],
        }),
      });

      assert.equal(analyzeRes.status, 200);
      assert.ok((analyzeRes.headers.get('content-type') || '').includes('text/event-stream'));
      const sseText = await analyzeRes.text();
      assert.ok(sseText.includes('"type":"stage"'));
      assert.ok(sseText.includes('"type":"complete"'));

      const completeLine = sseText
        .split('\n')
        .filter((l) => l.startsWith('data:'))
        .map((l) => JSON.parse(l.slice(5).trim()) as { type: string; report?: { id: string } })
        .find((ev) => ev.type === 'complete');
      assert.ok(completeLine?.report?.id);

      const chatRes = await fetch(`${apiBase}/api/chat`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${jwt}`,
        },
        body: JSON.stringify({
          auditId: completeLine!.report!.id,
          question: 'Explain the SQL issue in api/users.ts',
        }),
      });
      assert.equal(chatRes.status, 200);
      const chatJson = (await chatRes.json()) as { answer: string; grounded: boolean };
      assert.equal(chatJson.grounded, true);
      assert.ok(chatJson.answer.includes('api/users.ts'));
    } finally {
      await close();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      if (prevGemini !== undefined) process.env.GOOGLE_API_KEY = prevGemini;
      if (prevNvidia !== undefined) process.env.NVIDIA_API_KEY = prevNvidia;
      if (prevAnthropic !== undefined) process.env.ANTHROPIC_API_KEY = prevAnthropic;
      if (prevOpenAi !== undefined) process.env.OPENAI_API_KEY = prevOpenAi;
    }
  });

  it('suppresses false positives on crypto.update(), OAuth URLs, and docs while still catching real SQLi and empty catch{}', async () => {
    const prevGemini = process.env.GOOGLE_API_KEY;
    const prevNvidia = process.env.NVIDIA_API_KEY;
    const prevAnthropic = process.env.ANTHROPIC_API_KEY;
    const prevOpenAi = process.env.OPENAI_API_KEY;
    delete process.env.GOOGLE_API_KEY;
    delete process.env.NVIDIA_API_KEY;
    delete process.env.ANTHROPIC_API_KEY;
    delete process.env.OPENAI_API_KEY;

    try {
      const { report } = await runLiveAnalysisStream({
        userId: '55555555-5555-4555-8555-555555555555',
        input: {
          kind: 'folder',
          sourceLabel: 'fp-regression',
          depth: 'deep',
          files: [
            {
              path: 'server/cryptoHelper.ts',
              content:
                "import crypto from 'node:crypto';\nexport function sign(secret: string, h: string, p: string) {\n  return crypto.createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url');\n}\n",
            },
            {
              path: 'server/github/oauthClient.ts',
              content:
                "export const authorizeUrl = new URL('https://github.com/login/oauth/authorize');\nexport const tokenUrl = 'https://github.com/login/oauth/access_token';\n",
            },
            {
              path: 'src/components/LoginForm.tsx',
              content:
                "import { LoginDotMorphCanvas } from './LoginDotMorphCanvas';\nexport function LoginForm() {\n  return <div><LoginDotMorphCanvas /><input type=\"password\" /></div>;\n}\n",
            },
            {
              path: 'README.md',
              content: 'Detects empty `catch {}` blocks automatically.\n',
            },
            {
              path: 'server/routes/realBug.ts',
              content:
                'export async function badQuery(req: any, db: any) {\n  try {\n    return db.query(`SELECT * FROM users WHERE id = ${req.query.id}`);\n  } catch {}\n}\n',
            },
          ],
        },
        emit: () => undefined,
      });

      const rules = new Set(report.findings.map((f) => `${f.file}:${f.ruleId}`));
      assert.equal(rules.has('server/cryptoHelper.ts:sql-injection'), false);
      assert.equal(rules.has('server/github/oauthClient.ts:login-no-rate-limit'), false);
      assert.equal(rules.has('src/components/LoginForm.tsx:login-no-rate-limit'), false);
      assert.equal(rules.has('README.md:slop-empty-catch'), false);
      assert.equal(rules.has('server/routes/realBug.ts:sql-injection'), true);
      assert.equal(rules.has('server/routes/realBug.ts:slop-empty-catch'), true);
    } finally {
      if (prevGemini !== undefined) process.env.GOOGLE_API_KEY = prevGemini;
      if (prevNvidia !== undefined) process.env.NVIDIA_API_KEY = prevNvidia;
      if (prevAnthropic !== undefined) process.env.ANTHROPIC_API_KEY = prevAnthropic;
      if (prevOpenAi !== undefined) process.env.OPENAI_API_KEY = prevOpenAi;
    }
  });

  it('runs closed-loop patch-and-rescan convergence via runVerificationLoop and POST /api/verify-loop', async () => {
    const stackedBugFiles = [
      {
        path: 'server/routes/multiBug.ts',
        content: [
          'export async function findAndHandle(req: any, db: any) {',
          '  try {',
          '    return db.query(`SELECT * FROM orders WHERE id = ${req.query.id}`);',
          '  } catch {}',
          '}',
        ].join('\n'),
      },
      {
        path: 'src/components/SafeRichText.tsx',
        content: [
          "import DOMPurify from 'dompurify';",
          'export function SafeRichText({ html }: { html: string }) {',
          '  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;',
          '}',
        ].join('\n'),
      },
    ];

    const loopReport = await runVerificationLoop({
      files: stackedBugFiles,
      sourceLabel: 'multi-bug-loop',
      maxIterations: 4,
    });

    assert.equal(loopReport.converged, true);
    assert.equal(loopReport.stabilityCheck.deterministic, true);
    assert.equal(loopReport.stabilityCheck.pass1Hash, loopReport.stabilityCheck.pass2Hash);
    assert.equal(loopReport.regressionsIntroduced, 0);
    assert.equal(loopReport.autoFixedAndVerifiedCount, 2);
    assert.equal(loopReport.projectedScoreAfterFixes, 100);
    assert.ok(loopReport.iterationsExecuted >= 4, 'Expected multi-pass iterations across stacked bugs in one file');

    // Verify HTTP POST /api/verify-loop enforces auth and returns identical converged report
    const { app, close } = createApp({ dbPath: ':memory:' });
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const apiBase = `http://127.0.0.1:${addr.port}`;
    const jwt = signAuthJwt({ sub: '66666666-6666-4666-8666-666666666666' });

    try {
      const unauth = await fetch(`${apiBase}/api/verify-loop`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ files: stackedBugFiles }),
      });
      assert.equal(unauth.status, 401);

      const res = await fetch(`${apiBase}/api/verify-loop`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${jwt}`,
        },
        body: JSON.stringify({ files: stackedBugFiles, sourceLabel: 'http-loop-check' }),
      });
      assert.equal(res.status, 200);
      const body = (await res.json()) as typeof loopReport;
      assert.equal(body.converged, true);
      assert.equal(body.autoFixedAndVerifiedCount, 2);
      assert.equal(body.stabilityCheck.pass1Hash, loopReport.stabilityCheck.pass1Hash);
    } finally {
      await close();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('recovers from GitHub HTTP 401 stale tokens on public repos and fails over Gemini 403 to NVIDIA', async () => {
    // 1. GitHub stale token 401 fallback to public unauthenticated fetch
    const calls: Array<{ url: string; hasAuth: boolean }> = [];
    const mockFetchFn = async (url: string, init?: RequestInit) => {
      const headers = (init?.headers ?? {}) as Record<string, string>;
      const hasAuth = Boolean(headers.Authorization);
      calls.push({ url, hasAuth });

      if (hasAuth && url.includes('api.github.com/repos/')) {
        return {
          finalUrl: url,
          response: new Response(JSON.stringify({ message: 'Bad credentials' }), { status: 401 }),
        };
      }
      if (url.endsWith('/repos/Dharunroshan10/mcp-firewall')) {
        return {
          finalUrl: url,
          response: new Response(
            JSON.stringify({ default_branch: 'main', full_name: 'Dharunroshan10/mcp-firewall', private: false }),
            { status: 200 },
          ),
        };
      }
      if (url.includes('/git/trees/main')) {
        return {
          finalUrl: url,
          response: new Response(
            JSON.stringify({
              sha: 'deadbeef1234',
              truncated: false,
              tree: [{ path: 'src/index.ts', type: 'blob', size: 42 }],
            }),
            { status: 200 },
          ),
        };
      }
      return {
        finalUrl: url,
        response: new Response('export const firewallReady = true;\n', { status: 200 }),
      };
    };

    const fetched = await fetchPublicGitHubRepoViaApi({
      repoUrl: 'https://github.com/Dharunroshan10/mcp-firewall',
      githubToken: 'gho_expired_test_token',
      fetchFn: mockFetchFn as never,
    });
    assert.equal(fetched.tokenRejected, true);
    assert.equal(fetched.files.length, 1);
    assert.equal(fetched.files[0].path, 'src/index.ts');
    assert.ok(calls.some((c) => !c.hasAuth && c.url.includes('mcp-firewall')));

    // 2. Gemini 403 failover to NVIDIA in grounded chat
    const prevGemini = process.env.GOOGLE_API_KEY;
    const prevGem2 = process.env.GEMINI_API_KEY;
    const prevNvidia = process.env.NVIDIA_API_KEY;
    const prevFetch = globalThis.fetch;
    process.env.GOOGLE_API_KEY = 'AQ.fake_disabled_key';
    delete process.env.GEMINI_API_KEY;
    process.env.NVIDIA_API_KEY = 'nvapi-fake-failover-key';

    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('googleapis.com')) {
        return new Response(JSON.stringify({ error: { code: 403, message: 'API disabled' } }), { status: 403 });
      }
      if (url.includes('nvidia.com')) {
        return new Response(
          JSON.stringify({
            choices: [{ finish_reason: 'stop', message: { content: 'NVIDIA failover answered #1 clearly.' } }],
            usage: { prompt_tokens: 40, completion_tokens: 12 },
          }),
          { status: 200 },
        );
      }
      return prevFetch(input);
    }) as typeof fetch;

    try {
      const chatRes = await answerGroundedChatFromReport({
        report: null,
        chunks: [],
        question: 'Explain #1 in plain English',
      });
      assert.equal(chatRes.llmStatus, 'live');
      assert.equal(chatRes.provider, 'nvidia');
      assert.ok(chatRes.answer.includes('NVIDIA failover answered #1 clearly.'));

      // 3. Metered wallet PrepayExhaustedError fails over cleanly to NVIDIA; InsufficientCreditsError still blocks (402)
      const meteredFailoverRes = await answerGroundedChatFromReport({
        report: null,
        chunks: [],
        question: 'Explain #1 in plain English',
        userId: '77777777-7777-4777-8777-777777777777',
        _meteredChatRunner: async () => {
          throw new PrepayExhaustedError();
        },
      });
      assert.equal(meteredFailoverRes.llmStatus, 'live');
      assert.equal(meteredFailoverRes.provider, 'nvidia');

      await assert.rejects(
        () =>
          answerGroundedChatFromReport({
            report: null,
            chunks: [],
            question: 'Explain #1 in plain English',
            userId: '77777777-7777-4777-8777-777777777777',
            _meteredChatRunner: async () => {
              throw new InsufficientCreditsError('insufficient_credits');
            },
          }),
        InsufficientCreditsError,
      );

      // 4. AQ. keys default to Google AI Studio (generativelanguage.googleapis.com) and cross-retry Vertex Express on 403
      const cfg = buildGoogleProviderConfig('AQ.test_ai_studio_key');
      assert.equal(cfg.provider, 'gemini');
      assert.ok(cfg.baseUrl?.includes('generativelanguage.googleapis.com'));

      const seenUrls: string[] = [];
      globalThis.fetch = (async (input: string | URL | Request) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        seenUrls.push(url);
        if (url.includes('generativelanguage.googleapis.com')) {
          return new Response(JSON.stringify({ error: { code: 403, message: 'try vertex' } }), { status: 403 });
        }
        return new Response(
          JSON.stringify({
            candidates: [{ finishReason: 'STOP', content: { parts: [{ text: 'Vertex OK' }] } }],
            usageMetadata: { promptTokenCount: 5, candidatesTokenCount: 2 },
          }),
          { status: 200 },
        );
      }) as typeof fetch;

      const altRes = await callRoutedLlm({
        tier: 'reasoning',
        system: 'Be brief',
        prompt: 'Hi',
        config: cfg,
      });
      assert.equal(altRes.provider, 'vertex_express');
      assert.equal(altRes.text, 'Vertex OK');
      assert.ok(seenUrls.some((u) => u.includes('generativelanguage.googleapis.com')));
      assert.ok(seenUrls.some((u) => u.includes('aiplatform.googleapis.com')));
    } finally {
      globalThis.fetch = prevFetch;
      if (prevGemini === undefined) delete process.env.GOOGLE_API_KEY;
      else process.env.GOOGLE_API_KEY = prevGemini;
      if (prevGem2 !== undefined) process.env.GEMINI_API_KEY = prevGem2;
      if (prevNvidia === undefined) delete process.env.NVIDIA_API_KEY;
      else process.env.NVIDIA_API_KEY = prevNvidia;
    }
  });
});
