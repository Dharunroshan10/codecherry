import crypto from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { fromNodeHeaders } from 'better-auth/node';
import { z } from 'zod';
import { getBetterAuthInstance, isBetterAuthDbReady } from '../server/auth.ts';
import { answerGroundedChatFromReport } from '../server/chat/groundedChat.ts';
import {
  beginGitHubOAuthRedirect,
  clearGitHubConnection,
  completeGitHubOAuthCallback,
  fetchConnectedRepoTree,
  getGitHubOAuthCallbackUrl,
  getGitHubOAuthClientConfig,
  getUserGitHubConnection,
  listConnectedGitHubRepos,
} from '../server/github/githubOAuth.ts';
import { runLiveAnalysisStream } from '../server/pipeline/liveAnalyzer.ts';
import { parseCookies } from '../server/security/cookies.ts';
import { scrubSecrets } from '../server/security/logScrubber.ts';
import { renderTrustBadgeSvg } from '../server/security/trustCertificate.ts';
import { runVerificationLoop } from '../server/vaccine/verifyLoop.ts';
import { detectLlmConfig, resolveAllLlmProviders } from '../server/stage4/llmRouter.ts';
import {
  extractRequestClientMeta,
  recordUserActivity,
} from '../server/storage/activityStore.ts';
import {
  getServerlessAuditForUser,
  isPgAuditStoreReady,
  listServerlessAuditsForUser,
} from '../server/storage/pgAuditStore.ts';
import {
  DailyBudgetCircuitOpenError,
  InsufficientCreditsError,
  PrepayExhaustedError,
  RateLimitExceededError,
} from '../src/lib/ai/metered-gateway.ts';
import type { AuditReport } from '../server/types.ts';

const AnalyzeBodySchema = z.object({
  kind: z.enum(['github', 'url', 'files', 'folder', 'snippet']),
  repoUrl: z.string().max(400).optional(),
  gitRef: z.string().max(120).optional(),
  selectedPaths: z.array(z.string().min(1).max(300)).max(200).optional(),
  url: z.string().max(500).optional(),
  ownershipToken: z.string().max(128).optional(),
  sourceLabel: z.string().max(180).optional(),
  depth: z.enum(['fast', 'quick', 'deep']).default('deep'),
  targetTool: z.enum(['cursor', 'lovable', 'bolt', 'replit']).default('cursor'),
  fileTree: z.array(z.string().max(300)).max(400).optional(),
  files: z
    .array(
      z.object({
        path: z.string().min(1).max(300),
        content: z.string().max(260_000),
      }),
    )
    .max(120)
    .optional(),
});

const ChatBodySchema = z.object({
  auditId: z.string().max(128).optional().nullable(),
  question: z.string().min(1).max(4000),
  history: z
    .array(
      z.object({
        role: z.enum(['user', 'assistant']),
        content: z.string().min(1).max(4000),
      }),
    )
    .max(16)
    .optional(),
  report: z.any().optional().nullable(),
});

const ActivityBodySchema = z.object({
  eventType: z.enum([
    'guest_continue',
    'login_google',
    'login_email',
    'signup_email',
    'logout',
    'report_viewed',
    'fix_prompt_copied',
  ]),
  sourceKind: z.string().max(40).optional(),
  targetLabel: z.string().max(180).optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});

const VerifyLoopBodySchema = z.object({
  auditId: z.string().max(128).optional().nullable(),
  repoUrl: z.string().max(400).optional(),
  gitRef: z.string().max(120).optional(),
  selectedPaths: z.array(z.string().min(1).max(300)).max(200).optional(),
  sourceLabel: z.string().max(180).optional(),
  maxIterations: z.number().int().min(1).max(5).optional(),
  targetTool: z.enum(['cursor', 'lovable', 'bolt', 'replit']).default('cursor'),
  files: z
    .array(
      z.object({
        path: z.string().min(1).max(300),
        content: z.string().max(260_000),
      }),
    )
    .max(120)
    .optional(),
});

const SESSION_COOKIE_FALLBACK = 'cc_anon_uid';
const MAX_REQUEST_BYTES = 4_200_000;

function setSecurityHeaders(res: ServerResponse): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  setSecurityHeaders(res);
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(body));
}

async function readJsonBody(req: IncomingMessage & { body?: unknown }): Promise<unknown> {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string' && req.body.trim().length > 0) {
    return JSON.parse(req.body);
  }
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_REQUEST_BYTES) {
      throw new Error('Request payload exceeds 4 MB limit.');
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  if (!text) return {};
  return JSON.parse(text);
}

async function resolveUserIdentity(
  req: IncomingMessage,
  res: ServerResponse,
): Promise<{ userId: string; isAuthenticated: boolean }> {
  const cookies = parseCookies(req.headers.cookie);

  if (
    isBetterAuthDbReady() &&
    (cookies['better-auth.session_token'] || cookies['__Secure-better-auth.session_token'])
  ) {
    try {
      const baSession = await getBetterAuthInstance().api.getSession({
        headers: fromNodeHeaders(req.headers),
      });
      if (baSession?.user?.id) {
        return { userId: baSession.user.id, isAuthenticated: true };
      }
    } catch {
      // Fall through to signed/anon cookie id
    }
  }

  const existingAnon = cookies[SESSION_COOKIE_FALLBACK];
  if (existingAnon && /^[0-9a-f-]{36}$/i.test(existingAnon)) {
    return { userId: existingAnon, isAuthenticated: false };
  }

  const generated = crypto.randomUUID();
  const isProd = process.env.NODE_ENV === 'production';
  res.setHeader(
    'Set-Cookie',
    [
      `${SESSION_COOKIE_FALLBACK}=${generated}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      `Max-Age=${30 * 24 * 3600}`,
      ...(isProd ? ['Secure'] : []),
    ].join('; '),
  );
  return { userId: generated, isAuthenticated: false };
}

/**
 * Single Vercel Serverless Function powering:
 * - GET  /api/health
 * - POST /api/analyze   (real SSE streaming: Stage 1 + AST + Graph + Stage 3 DAST + Live AI Review)
 * - POST /api/chat      (grounded AI chat over real fileTree, findings, and code chunks)
 * - GET  /api/audits    (persisted Postgres audits scoped to current user)
 * - GET  /api/audits/:id
 */
export default async function handler(
  req: IncomingMessage & { originalUrl?: string; body?: unknown },
  res: ServerResponse,
) {
  setSecurityHeaders(res);
  const rawUrl = req.originalUrl || req.url || '/';
  const pathname = rawUrl.split('?')[0].replace(/\/+$/, '') || '/';
  const method = (req.method || 'GET').toUpperCase();

  try {
    // 1. Health & live LLM provider chain check
    if (method === 'GET' && pathname === '/api/health') {
      const chain = resolveAllLlmProviders();
      const llm = detectLlmConfig();
      sendJson(res, 200, {
        ok: true,
        runtime: 'vercel-serverless',
        queueBackend: 'serverless-stream',
        indexBackend: isPgAuditStoreReady() ? 'postgres-jsonb' : 'in-memory',
        dockerSandboxEnabled: false,
        llmProvider: llm.provider,
        failoverProvider: chain[1]?.provider ?? null,
        providerChain: chain.map((p) => p.provider),
        fastModel: llm.fastModel,
        reasoningModel: llm.reasoningModel,
        judgeModel: chain[1]?.judgeModel ?? llm.judgeModel ?? null,
        dbConfigured: isPgAuditStoreReady(),
        timestamp: new Date().toISOString(),
      });
      return;
    }

    // 1b. GitHub OAuth & Repository Explorer Routes (`/api/github/*`)
    if (pathname === '/api/github/status' && method === 'GET') {
      const { userId } = await resolveUserIdentity(req, res);
      const cfg = getGitHubOAuthClientConfig();
      const conn = await getUserGitHubConnection(req, userId);
      sendJson(res, 200, {
        configured: cfg.configured,
        connected: Boolean(conn),
        account: conn?.account ?? null,
        callbackUrl: getGitHubOAuthCallbackUrl(req),
        appInstallUrl: cfg.appSlug
          ? `https://github.com/apps/${encodeURIComponent(cfg.appSlug)}/installations/new`
          : null,
      });
      return;
    }

    if (pathname === '/api/github/connect' && method === 'GET') {
      await resolveUserIdentity(req, res);
      beginGitHubOAuthRedirect(req, res);
      return;
    }

    if (pathname === '/api/github/callback' && method === 'GET') {
      const { userId } = await resolveUserIdentity(req, res);
      const qsIndex = rawUrl.indexOf('?');
      const sp = new URLSearchParams(qsIndex >= 0 ? rawUrl.slice(qsIndex + 1) : '');
      await completeGitHubOAuthCallback({
        req,
        res,
        userId,
        code: sp.get('code'),
        state: sp.get('state'),
        oauthError: sp.get('error_description') || sp.get('error'),
      });
      return;
    }

    if (pathname === '/api/github/disconnect' && method === 'POST') {
      const { userId } = await resolveUserIdentity(req, res);
      await clearGitHubConnection(res, userId);
      sendJson(res, 200, { ok: true, connected: false });
      return;
    }

    if (pathname === '/api/github/repos' && method === 'GET') {
      const { userId } = await resolveUserIdentity(req, res);
      const conn = await getUserGitHubConnection(req, userId);
      if (!conn) {
        sendJson(res, 401, { error: 'GitHub account is not connected.' });
        return;
      }
      try {
        const repos = await listConnectedGitHubRepos(conn.token);
        sendJson(res, 200, { account: conn.account, repos });
      } catch (err) {
        if (err instanceof Error && err.message === 'GITHUB_TOKEN_EXPIRED') {
          await clearGitHubConnection(res, userId);
          sendJson(res, 401, { error: 'GitHub authorization expired. Please reconnect GitHub.' });
          return;
        }
        throw err;
      }
      return;
    }

    const ghTreeMatch = pathname.match(/^\/api\/github\/repos\/([^/]+)\/([^/]+)\/tree$/);
    if (ghTreeMatch && method === 'GET') {
      const { userId } = await resolveUserIdentity(req, res);
      const conn = await getUserGitHubConnection(req, userId);
      if (!conn) {
        sendJson(res, 401, { error: 'GitHub account is not connected.' });
        return;
      }
      const qsIndex = rawUrl.indexOf('?');
      const sp = new URLSearchParams(qsIndex >= 0 ? rawUrl.slice(qsIndex + 1) : '');
      try {
        const tree = await fetchConnectedRepoTree({
          token: conn.token,
          owner: decodeURIComponent(ghTreeMatch[1]),
          repo: decodeURIComponent(ghTreeMatch[2]),
          branch: sp.get('branch') || undefined,
        });
        sendJson(res, 200, tree);
      } catch (err) {
        if (err instanceof Error && err.message === 'GITHUB_TOKEN_EXPIRED') {
          await clearGitHubConnection(res, userId);
          sendJson(res, 401, { error: 'GitHub authorization expired. Please reconnect GitHub.' });
          return;
        }
        throw err;
      }
      return;
    }

    // 2. List persisted audits for current user
    if (method === 'GET' && pathname === '/api/audits') {
      const { userId } = await resolveUserIdentity(req, res);
      const audits = await listServerlessAuditsForUser(userId, 20);
      sendJson(res, 200, { audits });
      return;
    }

    // 3. Single audit lookup (IDOR-protected by user_id)
    const auditDetailMatch = pathname.match(/^\/api\/audits\/([^/]+)$/);
    if (method === 'GET' && auditDetailMatch) {
      const { userId } = await resolveUserIdentity(req, res);
      const auditId = decodeURIComponent(auditDetailMatch[1]);
      const found = await getServerlessAuditForUser(auditId, userId);
      if (!found) {
        sendJson(res, 404, { error: 'Audit not found.' });
        return;
      }
      sendJson(res, 200, found.report);
      return;
    }

    // 3b. Signed SVG Trust Certificate Badge (`GET /api/certificates/:auditId/badge.svg`)
    const badgeMatch = pathname.match(/^\/api\/certificates\/([^/]+)\/badge\.svg$/);
    if (method === 'GET' && badgeMatch) {
      const { userId } = await resolveUserIdentity(req, res);
      const auditId = decodeURIComponent(badgeMatch[1]);
      const found = await getServerlessAuditForUser(auditId, userId);
      if (!found?.report?.trustCertificate) {
        sendJson(res, 404, { error: 'Trust certificate not found.' });
        return;
      }
      const svg = renderTrustBadgeSvg(found.report.trustCertificate);
      res.statusCode = 200;
      res.setHeader('Content-Type', 'image/svg+xml; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.end(svg);
      return;
    }

    // 4. Unified SSE Streaming Analysis (`POST /api/analyze`)
    if (method === 'POST' && pathname === '/api/analyze') {
      const { userId, isAuthenticated } = await resolveUserIdentity(req, res);
      const clientMeta = extractRequestClientMeta(req);
      const rawBody = await readJsonBody(req);
      const parsed = AnalyzeBodySchema.safeParse(rawBody);
      if (!parsed.success) {
        sendJson(res, 400, {
          error: parsed.error.issues[0]?.message || 'Invalid analyze request.',
        });
        return;
      }

      const auditId = crypto.randomUUID();
      void recordUserActivity({
        userId,
        isAuthenticated,
        eventType: 'scan_started',
        sourceKind: parsed.data.kind,
        targetLabel: parsed.data.sourceLabel || parsed.data.repoUrl || parsed.data.url || parsed.data.kind,
        metadata: { auditId, depth: parsed.data.depth },
        ...clientMeta,
      });

      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache, no-transform');
      res.setHeader('Connection', 'keep-alive');
      res.setHeader('X-Accel-Buffering', 'no');
      res.flushHeaders?.();

      let seq = 0;
      const writeEvent = (payload: Record<string, unknown>) => {
        if (res.writableEnded) return;
        seq += 1;
        res.write(
          `data: ${JSON.stringify({
            seq,
            auditId,
            timestamp: new Date().toISOString(),
            ...payload,
          })}\n\n`,
        );
      };

      const heartbeat = setInterval(() => {
        if (!res.writableEnded) res.write(': ping\n\n');
      }, 12_000);

      try {
        const ghConn =
          parsed.data.kind === 'github' ? await getUserGitHubConnection(req, userId) : null;
        const result = await runLiveAnalysisStream({
          auditId,
          userId,
          input: {
            ...parsed.data,
            githubToken: ghConn?.token ?? null,
          },
          emit: (ev) => writeEvent(ev as Record<string, unknown>),
        });
        void recordUserActivity({
          userId,
          isAuthenticated,
          eventType: 'scan_completed',
          sourceKind: parsed.data.kind,
          targetLabel: result.report.sourceLabel,
          metadata: {
            auditId,
            score: result.report.score,
            findings: result.report.findings.length,
            filesScanned: result.report.filesScanned,
            llmStatus: result.report.llmTelemetry?.llmStatus ?? null,
          },
          ...clientMeta,
        });
      } catch (err) {
        const msg = scrubSecrets(err instanceof Error ? err.message : 'Analysis failed.');
        writeEvent({ type: 'error', stage: 'error', error: msg });
      } finally {
        clearInterval(heartbeat);
        if (!res.writableEnded) res.end();
      }
      return;
    }

    // 5. Grounded AI Chat (`POST /api/chat`)
    if (method === 'POST' && pathname === '/api/chat') {
      const { userId, isAuthenticated } = await resolveUserIdentity(req, res);
      const clientMeta = extractRequestClientMeta(req);
      const rawBody = await readJsonBody(req);
      const parsed = ChatBodySchema.safeParse(rawBody);
      if (!parsed.success) {
        sendJson(res, 400, {
          error: parsed.error.issues[0]?.message || 'Invalid chat request.',
        });
        return;
      }

      let report: AuditReport | null = null;
      let chunks = [] as Awaited<ReturnType<typeof getServerlessAuditForUser>> extends infer T
        ? T extends { chunks: infer C }
          ? C
          : never
        : never;

      if (parsed.data.auditId) {
        const stored = await getServerlessAuditForUser(parsed.data.auditId, userId);
        if (stored) {
          report = stored.report;
          chunks = stored.chunks;
        }
      }

      if (!report && parsed.data.report && typeof parsed.data.report === 'object') {
        report = parsed.data.report as AuditReport;
      }

      const reply = await answerGroundedChatFromReport({
        report,
        chunks,
        question: parsed.data.question,
        history: parsed.data.history,
        userId,
        idempotencyKey:
          typeof req.headers['idempotency-key'] === 'string'
            ? req.headers['idempotency-key']
            : undefined,
      });
      void recordUserActivity({
        userId,
        isAuthenticated,
        eventType: 'chat_asked',
        sourceKind: report?.mode ?? 'chat',
        targetLabel: report?.sourceLabel ?? 'General chat',
        metadata: {
          auditId: parsed.data.auditId ?? null,
          questionPreview: parsed.data.question.slice(0, 140),
          llmStatus: reply.llmStatus,
        },
        ...clientMeta,
      });
      sendJson(res, 200, reply);
      return;
    }

    // 5b. Closed-Loop Deterministic Verification Engine (`POST /api/verify-loop`)
    if (method === 'POST' && pathname === '/api/verify-loop') {
      const { userId } = await resolveUserIdentity(req, res);
      const rawBody = await readJsonBody(req);
      const parsed = VerifyLoopBodySchema.safeParse(rawBody);
      if (!parsed.success) {
        sendJson(res, 400, {
          error: parsed.error.issues[0]?.message || 'Invalid verification loop payload.',
        });
        return;
      }

      let repoUrl = parsed.data.repoUrl;
      let sourceLabel = parsed.data.sourceLabel;
      if (!parsed.data.files?.length && !repoUrl && parsed.data.auditId) {
        const stored = await getServerlessAuditForUser(parsed.data.auditId, userId);
        if (stored?.report.repoId.startsWith('github.com/')) {
          repoUrl = `https://${stored.report.repoId}`;
          sourceLabel = sourceLabel || stored.report.sourceLabel;
        }
      }

      const ghConn = repoUrl ? await getUserGitHubConnection(req, userId) : null;
      const result = await runVerificationLoop({
        files: parsed.data.files,
        repoUrl,
        gitRef: parsed.data.gitRef,
        githubToken: ghConn?.token ?? null,
        selectedPaths: parsed.data.selectedPaths,
        sourceLabel,
        maxIterations: parsed.data.maxIterations,
        targetTool: parsed.data.targetTool,
      });
      sendJson(res, 200, result);
      return;
    }

    // 6. Client Activity Tracking (`POST /api/activity`)
    if (method === 'POST' && pathname === '/api/activity') {
      const { userId, isAuthenticated } = await resolveUserIdentity(req, res);
      const clientMeta = extractRequestClientMeta(req);
      const rawBody = await readJsonBody(req);
      const parsed = ActivityBodySchema.safeParse(rawBody);
      if (!parsed.success) {
        sendJson(res, 400, { error: 'Invalid activity payload.' });
        return;
      }
      await recordUserActivity({
        userId,
        isAuthenticated,
        eventType: parsed.data.eventType,
        sourceKind: parsed.data.sourceKind ?? null,
        targetLabel: parsed.data.targetLabel ?? null,
        metadata: parsed.data.metadata,
        ...clientMeta,
      });
      sendJson(res, 200, { ok: true });
      return;
    }

    sendJson(res, 404, { error: 'Not found.' });
  } catch (err) {
    if (err instanceof InsufficientCreditsError) {
      if (!res.headersSent) {
        sendJson(res, 402, err.toHttpPayload());
      }
      return;
    }
    if (err instanceof PrepayExhaustedError || err instanceof DailyBudgetCircuitOpenError) {
      if (!res.headersSent) {
        sendJson(res, 503, { code: err.code, error: err.message });
      }
      return;
    }
    if (err instanceof RateLimitExceededError) {
      if (!res.headersSent) {
        sendJson(res, 429, { code: err.code, error: err.message, retryAfterMs: err.retryAfterMs });
      }
      return;
    }
    const message = scrubSecrets(err instanceof Error ? err.message : 'Internal server error.');
    console.error('[api/engine] error:', message);
    if (!res.headersSent) {
      sendJson(res, 500, {
        error: process.env.NODE_ENV === 'production' ? 'Internal server error.' : message,
      });
    } else if (!res.writableEnded) {
      res.end();
    }
  }
}
