import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { toNodeHandler } from 'better-auth/node';
import express, { type Request, type Response } from 'express';
import multer from 'multer';
import { z } from 'zod';
import {
  getBetterAuthCallbackUrl,
  getBetterAuthInstance,
  isBetterAuthDbReady,
  isBetterAuthGoogleReady,
} from './auth.ts';
import {
  createDodoCheckoutSessionForUser,
  getActiveBillingProvider,
  handleDodoWebhookEvent,
  isDodoPlanConfigured,
} from './billing/dodoService.ts';
import {
  createRazorpayOrderForUser,
  createRazorpaySubscriptionForUser,
  handleRazorpayWebhookEvent,
  handleReconcileCronRequest,
  isAdminUser,
} from './billing/razorpayService.ts';
import { defaultWalletStore } from './billing/walletStore.ts';
import {
  DailyBudgetCircuitOpenError,
  InsufficientCreditsError,
  PrepayExhaustedError,
  RateLimitExceededError,
} from '../src/lib/ai/metered-gateway.ts';
import { answerGroundedChatFromReport, answerGroundedQuestion } from './chat/groundedChat.ts';
import { loadDotEnv } from './envLoader.ts';
import {
  GithubAppClient,
  isGithubAppReady,
  loadGithubAppConfig,
  type GithubAppConfig,
} from './github/githubApp.ts';
import {
  beginGitHubOAuthRedirect,
  clearGitHubConnection,
  completeGitHubOAuthCallback,
  fetchConnectedRepoTree,
  getGitHubOAuthCallbackUrl,
  getGitHubOAuthClientConfig,
  getUserGitHubConnection,
  listConnectedGitHubRepos,
} from './github/githubOAuth.ts';
import { GithubStore } from './github/githubStore.ts';
import { executePrAuditJob } from './github/prWorker.ts';
import { createGithubWebhookHandler } from './github/webhookHandler.ts';
import { normalizeRepoId } from './ingestion/gitIngestor.ts';
import { executeAuditPipeline } from './pipeline/auditPipeline.ts';
import { runLiveAnalysisStream } from './pipeline/liveAnalyzer.ts';
import { MultiLaneAuditQueue } from './queue/multiLaneQueue.ts';
import { HybridRpmTpmLimiter } from './queue/redisLimiter.ts';
import {
  SANDBOX_MAX_ZIP_BYTES,
  createEphemeralSandbox,
  safeExtractZip,
} from './security/archiveSandbox.ts';
import {
  SESSION_COOKIE_NAME,
  clearSessionCookie,
  getRequestUser,
  mintSessionCookie,
  requireAuditOwner,
  requireAuthMiddleware,
  verifyAuthJwt,
  verifyBearerToken,
} from './security/authz.ts';
import { strictCorsMiddleware } from './security/cors.ts';
import { requestIdMiddleware, unifiedErrorHandler } from './security/errorHandler.ts';
import { securityHeadersMiddleware } from './security/headers.ts';
import { safeLog, scrubSecrets } from './security/logScrubber.ts';
import { createRateLimiter } from './security/rateLimiter.ts';
import { assertSafeExternalUrl } from './security/ssrfGuard.ts';
import { renderTrustBadgeSvg } from './security/trustCertificate.ts';
import { verifyVaccinePatch } from './vaccine/vaccineEngine.ts';
import { runVerificationLoop } from './vaccine/verifyLoop.ts';
import { sendSseEvent, verifyBillingHmac, verifyTurnstileToken } from './security/webhookAuth.ts';
import { LlmGateway } from './stage4/llmGateway.ts';
import { detectLlmConfig, resolveAllLlmProviders } from './stage4/llmRouter.ts';
import { AuditDatabase } from './storage/database.ts';
import { extractRequestClientMeta, recordUserActivity } from './storage/activityStore.ts';
import { getServerlessAuditForUser } from './storage/pgAuditStore.ts';
import { ProductionLedger, type PriorityLane } from './storage/productionLedger.ts';
import type { AuditMode, AuditReport, AuditStartRequest, ScanDepth } from './types.ts';

const StartAuditSchema = z.object({
  repoUrl: z.string().url().optional(),
  localRepoPath: z.string().optional(),
  gitRef: z.string().optional(),
  baseSha: z.string().optional(),
  url: z.string().optional(),
  stagingUrl: z.string().optional(),
  zipUploadId: z.string().optional(),
  ownershipToken: z.string().max(128).optional(),
  turnstileToken: z.string().optional(),
  depth: z.enum(['fast', 'quick', 'deep']).default('deep'),
  mode: z.enum(['diff', 'full', 'url', 'archive']).optional(),
  lane: z.enum(['paid_rescan', 'paid_audit', 'free_preview']).optional(),
  planTier: z.enum(['free', 'paid', 'pro']).optional(),
  targetTool: z.enum(['cursor', 'lovable', 'bolt', 'replit']).default('cursor'),
  maxFiles: z.coerce.number().int().min(1).max(5000).optional(),
  sourceLabel: z.string().max(180).optional(),
});

const BillingWebhookSchema = z.object({
  external_payment_id: z.string().min(4).max(128),
  user_id: z.string().min(2).max(128),
  credits: z.coerce.number().int().min(1).max(10_000),
  plan_tier: z.enum(['free', 'paid', 'pro']).optional(),
  description: z.string().max(200).optional(),
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: SANDBOX_MAX_ZIP_BYTES,
    files: 3000,
  },
});

export interface CreatedAuditServer {
  app: express.Express;
  db: AuditDatabase;
  ledger: ProductionLedger;
  githubStore: GithubStore;
  queue: MultiLaneAuditQueue;
  limiter: HybridRpmTpmLimiter;
  llmGateway: LlmGateway;
  close: () => Promise<void>;
}

function makeInitialReport(params: {
  id: string;
  userId?: string;
  repoId: string;
  commitSha: string;
  mode: AuditMode;
  depth: ScanDepth;
  sourceLabel: string;
  repoUrl?: string | null;
  targetUrl?: string | null;
  baseSha?: string | null;
  parentAuditId?: string | null;
}): AuditReport {
  const now = new Date().toISOString();
  return {
    id: params.id,
    userId: params.userId ?? '',
    repoId: params.repoId,
    commitSha: params.commitSha,
    baseSha: params.baseSha ?? null,
    mode: params.mode,
    depth: params.depth,
    status: 'queued',
    sourceLabel: params.sourceLabel,
    repoUrl: params.repoUrl ?? null,
    targetUrl: params.targetUrl ?? null,
    filesScanned: 0,
    linesScanned: 0,
    cacheHits: 0,
    cacheMisses: 0,
    cacheHitRatio: 0,
    isPartial: false,
    skippedBreakdown: {
      gitignore: 0,
      lockfile: 0,
      vendored: 0,
      binary: 0,
      minified: 0,
      oversized: 0,
      capExceeded: 0,
    },
    score: 100,
    mergeRiskScore: 0,
    blastRadiusSummary: null,
    architectureMermaid: '',
    repoRulesLoaded: [],
    suppressedCount: 0,
    unreachableFilteredCount: 0,
    verdict: 'Pending scan...',
    totalFixUsd: 0,
    counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
    findings: [],
    notes: [],
    verificationSummary: null,
    llmTelemetry: null,
    planTier: 'free',
    stage1FindingsJson: [],
    stage3ReviewedIssues: [],
    promptVersions: null,
    symbolsCount: 0,
    edgesCount: 0,
    chunksCount: 0,
    parentAuditId: params.parentAuditId ?? null,
    errorMessage: null,
    createdAt: now,
    updatedAt: now,
    completedAt: null,
  };
}

export function createApp(options?: {
  dbPath?: string;
  allowLoopbackForTest?: boolean;
  github?: Partial<GithubAppConfig>;
}): CreatedAuditServer {
  const app = express();
  app.disable('x-powered-by');
  app.use(requestIdMiddleware);
  app.use(securityHeadersMiddleware);
  app.use(strictCorsMiddleware);

  const db = new AuditDatabase(options?.dbPath);
  const ledger = new ProductionLedger(db.db);
  const githubConfig = loadGithubAppConfig(options?.github);
  const githubStore = new GithubStore(db.db);
  const githubClient = new GithubAppClient(githubConfig);
  let llmGatewayRef!: LlmGateway;
  const queue = new MultiLaneAuditQueue(
    db,
    ledger,
    (auditId, req, emit) =>
      req.prAudit
        ? executePrAuditJob({
            auditId,
            db,
            githubStore,
            githubClient,
            job: req.prAudit,
            emit,
          })
        : executeAuditPipeline(db, auditId, req, emit, {
            gateway: llmGatewayRef,
            userId: db.getReport(auditId)?.userId || undefined,
          }),
    process.env.REDIS_URL?.trim() || undefined,
  );
  const limiter = new HybridRpmTpmLimiter({
    maxRpm: Number(process.env.MAX_AI_RPM || 60),
    maxTpm: Number(process.env.MAX_AI_TPM || 120_000),
    maxDailyRequests: Number(process.env.MAX_DAILY_AI_REQUESTS || 5_000),
    redis: queue.redis,
  });
  const llmGateway = new LlmGateway(limiter, ledger);
  llmGatewayRef = llmGateway;

  // IMPORTANT: GitHub webhook MUST receive exact raw bytes BEFORE express.json() alters req.body
  app.post(
    '/api/webhooks/github',
    express.raw({ type: 'application/json', limit: '5mb' }),
    createGithubWebhookHandler({
      config: githubConfig,
      store: githubStore,
      enqueuePrAudit: async (job) => {
        const auditId = crypto.randomUUID();
        const existingReport = db.getReport(auditId);
        const repoId = normalizeRepoId(`https://github.com/${job.repoFullName}`);
        const hasPriorSummary = githubStore.getLatestSummaryCommentId(job.repoFullName, job.prNumber) !== null;
        const jobReq: AuditStartRequest = {
          depth: 'deep',
          mode: 'diff',
          sourceLabel: `${job.repoFullName}#${job.prNumber}`,
          prAudit: job,
        };
        if (!existingReport) {
          const report = makeInitialReport({
            id: auditId,
            userId: `github:${job.installationId}`,
            repoId,
            commitSha: job.headSha,
            mode: 'diff',
            depth: 'deep',
            sourceLabel: `${job.repoFullName}#${job.prNumber}`,
            repoUrl: `https://github.com/${job.repoFullName}`,
            baseSha: job.baseSha,
          });
          db.insertRun(report, jobReq);
        }
        const priorityLane: PriorityLane = hasPriorSummary ? 'paid_rescan' : 'paid_audit';
        ledger.recordAuditMeta({
          auditId,
          userId: `github:${job.installationId}`,
          priorityLane,
          creditState: 'NONE',
          creditsReserved: 0,
          cacheHit: false,
          stageStatus: 'QUEUED',
        });
        await queue.enqueue({
          auditId,
          userId: `github:${job.installationId}`,
          priorityLane,
          req: jobReq,
        });
      },
    }),
  );

  // Better Auth config status endpoint (public metadata, zero secrets)
  app.get('/api/auth/config', (req: Request, res: Response) => {
    const origin =
      (req.header('origin') || '').trim() ||
      `${req.protocol}://${req.get('host') || '127.0.0.1:4173'}`;
    res.json({
      ok: true,
      provider: 'better-auth',
      dbConfigured: isBetterAuthDbReady(),
      googleConfigured: isBetterAuthGoogleReady(),
      callbackUrl: getBetterAuthCallbackUrl(origin),
    });
  });

  // Mount Better Auth handler BEFORE express.json() so it reads raw request bodies cleanly.
  // Skip internal custom endpoints (/api/auth/session, /api/auth/logout, /api/auth/config).
  app.all('/api/auth/*splat', async (req: Request, res: Response, next) => {
    const reqPath = req.path.replace(/\/+$/, '');
    if (
      reqPath === '/api/auth/session' ||
      reqPath === '/api/auth/logout' ||
      reqPath === '/api/auth/config'
    ) {
      next();
      return;
    }
    try {
      const nodeHandler = toNodeHandler(getBetterAuthInstance());
      await nodeHandler(req, res);
    } catch (err) {
      if (!res.headersSent) {
        res.status(503).json({
          error: 'Auth database temporarily unreachable.',
          code: 'AUTH_DB_UNAVAILABLE',
        });
      }
      safeLog('warn', 'Better Auth handler error', {
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  // IMPORTANT: Dodo Payments & Razorpay webhooks MUST receive exact raw bytes BEFORE express.json() alters req.body
  app.post(
    '/api/webhooks/dodo',
    express.raw({ type: 'application/json', limit: '2mb' }),
    async (req: Request, res: Response, next: express.NextFunction) => {
      try {
        const rawBody = Buffer.isBuffer(req.body)
          ? req.body
          : Buffer.from(typeof req.body === 'string' ? req.body : JSON.stringify(req.body ?? {}), 'utf8');
        const outcome = await handleDodoWebhookEvent({
          rawBody,
          webhookId: req.header('webhook-id'),
          webhookTimestamp: req.header('webhook-timestamp'),
          webhookSignature: req.header('webhook-signature'),
        });
        res.status(outcome.statusCode).json(outcome.body);
      } catch (err) {
        next(err);
      }
    },
  );

  app.post(
    '/api/webhooks/razorpay',
    express.raw({ type: 'application/json', limit: '2mb' }),
    async (req: Request, res: Response, next: express.NextFunction) => {
      try {
        const rawBody = Buffer.isBuffer(req.body)
          ? req.body
          : Buffer.from(typeof req.body === 'string' ? req.body : JSON.stringify(req.body ?? {}), 'utf8');
        const outcome = await handleRazorpayWebhookEvent({
          rawBody,
          signatureHeader: req.header('x-razorpay-signature'),
          eventIdHeader: req.header('x-razorpay-event-id'),
        });
        res.status(outcome.statusCode).json(outcome.body);
      } catch (err) {
        next(err);
      }
    },
  );

  // Capture rawBody for HMAC verification on billing webhook
  app.use(
    express.json({
      limit: '4mb',
      verify: (req: Request & { rawBody?: string }, _res, buf) => {
        req.rawBody = buf.toString('utf8');
      },
    }),
  );

  const auditLimiter = createRateLimiter({ windowMs: 60_000, max: 30, name: 'audit-start' });
  const chatLimiter = createRateLimiter({ windowMs: 60_000, max: 40, name: 'chat' });

  // ---- Health & Observability ----
  app.get('/api/health', (_req: Request, res: Response) => {
    const chain = resolveAllLlmProviders();
    const llm = detectLlmConfig();
    res.json({
      ok: true,
      queueBackend: queue.backend,
      indexBackend: process.env.DATABASE_URL ? 'pgvector+sqlite' : 'sqlite-hybrid-bm25-vec',
      dockerSandboxEnabled: process.env.ENABLE_DOCKER_SANDBOX === 'true',
      llmProvider: llm.provider,
      failoverProvider: chain[1]?.provider ?? null,
      providerChain: chain.map((p) => p.provider),
      fastModel: llm.fastModel,
      reasoningModel: llm.reasoningModel,
      judgeModel: chain[1]?.judgeModel ?? llm.judgeModel ?? null,
      githubAppConfigured: isGithubAppReady(githubConfig),
      timestamp: new Date().toISOString(),
    });
  });

  app.get('/api/health/queues', requireAuthMiddleware, async (_req: Request, res: Response) => {
    const qMetrics = await queue.getMetrics();
    const ledgerStats = ledger.getStats();
    const totalCacheLookups = ledgerStats.scanCacheHits + ledgerStats.scanCacheMisses;
    const cacheHitRate =
      totalCacheLookups > 0 ? Number((ledgerStats.scanCacheHits / totalCacheLookups).toFixed(4)) : 0;

    res.json({
      ok: true,
      ...qMetrics,
      cache: {
        hits: ledgerStats.scanCacheHits,
        misses: ledgerStats.scanCacheMisses,
        hitRate: cacheHitRate,
      },
      dlqCount: ledgerStats.dlqCount,
      waitingForCreditsCount: ledgerStats.waitingForCreditsCount,
      rateLimiter: limiter.getSnapshot(),
      timestamp: new Date().toISOString(),
    });
  });

  // ---- Session Sync & Logout Endpoints (Binds verified Supabase JWT or dev session to HttpOnly cookie for SSE) ----
  app.post('/api/auth/session', async (req: Request, res: Response) => {
    const authHeader = req.header('authorization')?.trim();
    if (authHeader?.toLowerCase().startsWith('bearer ')) {
      const rawToken = authHeader.slice(7).trim();
      const verified = await verifyBearerToken(rawToken);
      if (!verified) {
        res.status(401).json({ error: 'Invalid or expired Supabase token.', code: 'UNAUTHORIZED' });
        return;
      }
      mintSessionCookie(res, verified.id, 'supabase');
      res.status(200).json({ ok: true, userId: verified.id, source: 'supabase' });
      return;
    }

    if (process.env.REQUIRE_SUPABASE_JWT === 'true') {
      res.status(401).json({ error: 'Supabase JWT login is required.', code: 'UNAUTHORIZED' });
      return;
    }

    const existingHeader = req.header('cookie') || '';
    const match = existingHeader
      .split(';')
      .map((c) => c.trim())
      .find((c) => c.startsWith(`${SESSION_COOKIE_NAME}=`));
    if (match) {
      const rawCookie = decodeURIComponent(match.slice(SESSION_COOKIE_NAME.length + 1));
      const existingUser = verifyAuthJwt(rawCookie);
      if (existingUser) {
        res.status(200).json({ ok: true, existing: true, userId: existingUser.id });
        return;
      }
    }

    const { userId } = mintSessionCookie(res, undefined, 'anon');
    res.status(201).json({ ok: true, userId, source: 'anon' });
  });

  app.post('/api/auth/logout', (_req: Request, res: Response) => {
    clearSessionCookie(res);
    res.status(200).json({ ok: true });
  });

  // ---- Credits & Account Inspection (Strict server-side user identity) ----
  app.get('/api/credits', requireAuthMiddleware, (req: Request, res: Response) => {
    const userId = getRequestUser(req).id;
    const account = ledger.ensureUserAccount(userId);
    const transactions = ledger.getTransactions(userId, 25);
    res.json({ account, transactions });
  });

  // ---- Unified Live AI Analysis & Grounded Chat (Parity with Vercel api/engine.ts) ----
  const LiveAnalyzeSchema = z.object({
    kind: z.enum(['github', 'url', 'files', 'folder', 'snippet']),
    repoUrl: z.string().max(400).optional(),
    gitRef: z.string().max(120).optional(),
    url: z.string().max(500).optional(),
    ownershipToken: z.string().max(128).optional(),
    sourceLabel: z.string().max(180).optional(),
    selectedPaths: z.array(z.string().min(1).max(300)).max(200).optional(),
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

  app.post('/api/analyze', requireAuthMiddleware, auditLimiter, async (req: Request, res: Response) => {
    const userId = getRequestUser(req).id;
    const parsed = LiveAnalyzeSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid analyze request.' });
      return;
    }

    const auditId = crypto.randomUUID();
    res.status(200);
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    let seq = 0;
    const emit = (ev: Record<string, unknown>) => {
      if (res.writableEnded) return;
      seq += 1;
      res.write(
        `data: ${JSON.stringify({
          seq,
          auditId,
          timestamp: new Date().toISOString(),
          ...ev,
        })}\n\n`,
      );
    };

    const heartbeat = setInterval(() => {
      if (!res.writableEnded) res.write(': ping\n\n');
    }, 12_000);

    try {
      const reqUser = getRequestUser(req);
      const clientMeta = extractRequestClientMeta(req);
      void recordUserActivity({
        userId: reqUser.id,
        isAuthenticated: reqUser.source === 'better-auth' || reqUser.source === 'supabase',
        eventType: 'scan_started',
        sourceKind: parsed.data.kind,
        targetLabel: parsed.data.sourceLabel || parsed.data.repoUrl || parsed.data.url || parsed.data.kind,
        metadata: { auditId, depth: parsed.data.depth },
        ...clientMeta,
      });

      const ghConn =
        parsed.data.kind === 'github' ? await getUserGitHubConnection(req, userId) : null;
      const result = await runLiveAnalysisStream({
        auditId,
        userId,
        input: {
          ...parsed.data,
          githubToken: ghConn?.token ?? null,
          allowLoopbackForTest: options?.allowLoopbackForTest,
        },
        emit: (ev) => emit(ev as Record<string, unknown>),
      });

      void recordUserActivity({
        userId: reqUser.id,
        isAuthenticated: reqUser.source === 'better-auth' || reqUser.source === 'supabase',
        eventType: 'scan_completed',
        sourceKind: parsed.data.kind,
        targetLabel: result.report.sourceLabel,
        metadata: {
          auditId,
          score: result.report.score,
          findings: result.report.findings.length,
          filesScanned: result.report.filesScanned,
        },
        ...clientMeta,
      });
    } catch (err) {
      emit({
        type: 'error',
        stage: 'error',
        error: scrubSecrets(err instanceof Error ? err.message : 'Analysis failed.'),
      });
    } finally {
      clearInterval(heartbeat);
      if (!res.writableEnded) res.end();
    }
  });

  // ---- GitHub OAuth & Repository Explorer Routes (`/api/github/*`) ----
  app.get('/api/github/status', requireAuthMiddleware, async (req: Request, res: Response) => {
    const userId = getRequestUser(req).id;
    const cfg = getGitHubOAuthClientConfig();
    const conn = await getUserGitHubConnection(req, userId);
    res.json({
      configured: cfg.configured,
      connected: Boolean(conn),
      account: conn?.account ?? null,
      callbackUrl: getGitHubOAuthCallbackUrl(req),
      appInstallUrl: cfg.appSlug
        ? `https://github.com/apps/${encodeURIComponent(cfg.appSlug)}/installations/new`
        : null,
    });
  });

  app.get('/api/github/connect', requireAuthMiddleware, auditLimiter, (req: Request, res: Response) => {
    beginGitHubOAuthRedirect(req, res);
  });

  app.get('/api/github/callback', requireAuthMiddleware, async (req: Request, res: Response) => {
    const userId = getRequestUser(req).id;
    await completeGitHubOAuthCallback({
      req,
      res,
      userId,
      code: typeof req.query.code === 'string' ? req.query.code : null,
      state: typeof req.query.state === 'string' ? req.query.state : null,
      oauthError:
        (typeof req.query.error_description === 'string' && req.query.error_description) ||
        (typeof req.query.error === 'string' ? req.query.error : null),
    });
  });

  app.post('/api/github/disconnect', requireAuthMiddleware, async (req: Request, res: Response) => {
    const userId = getRequestUser(req).id;
    await clearGitHubConnection(res, userId);
    res.json({ ok: true, connected: false });
  });

  app.get('/api/github/repos', requireAuthMiddleware, async (req: Request, res: Response, next) => {
    const userId = getRequestUser(req).id;
    const conn = await getUserGitHubConnection(req, userId);
    if (!conn) {
      res.status(401).json({ error: 'GitHub account is not connected.' });
      return;
    }
    try {
      const repos = await listConnectedGitHubRepos(conn.token);
      res.json({ account: conn.account, repos });
    } catch (err) {
      if (err instanceof Error && err.message === 'GITHUB_TOKEN_EXPIRED') {
        await clearGitHubConnection(res, userId);
        res.status(401).json({ error: 'GitHub authorization expired. Please reconnect GitHub.' });
        return;
      }
      next(err);
    }
  });

  app.get(
    '/api/github/repos/:owner/:repo/tree',
    requireAuthMiddleware,
    async (req: Request, res: Response, next) => {
      const userId = getRequestUser(req).id;
      const conn = await getUserGitHubConnection(req, userId);
      if (!conn) {
        res.status(401).json({ error: 'GitHub account is not connected.' });
        return;
      }
      try {
        const tree = await fetchConnectedRepoTree({
          token: conn.token,
          owner: String(req.params.owner),
          repo: String(req.params.repo),
          branch: typeof req.query.branch === 'string' ? req.query.branch : undefined,
        });
        res.json(tree);
      } catch (err) {
        if (err instanceof Error && err.message === 'GITHUB_TOKEN_EXPIRED') {
          await clearGitHubConnection(res, userId);
          res.status(401).json({ error: 'GitHub authorization expired. Please reconnect GitHub.' });
          return;
        }
        next(err);
      }
    },
  );

  app.post('/api/chat', requireAuthMiddleware, async (req: Request, res: Response) => {
    const userId = getRequestUser(req).id;
    const question = typeof req.body?.question === 'string' ? req.body.question.trim() : '';
    if (!question) {
      res.status(400).json({ error: 'Question is required.' });
      return;
    }

    const auditId = typeof req.body?.auditId === 'string' ? req.body.auditId.trim() : '';
    const history = Array.isArray(req.body?.history)
      ? (req.body.history as Array<{ role?: string; content?: string }>)
          .filter(
            (m): m is { role: 'user' | 'assistant'; content: string } =>
              (m?.role === 'user' || m?.role === 'assistant') &&
              typeof m?.content === 'string' &&
              m.content.trim().length > 0,
          )
          .slice(-14)
      : undefined;
    let report: AuditReport | null = null;
    let chunks: Awaited<ReturnType<typeof getServerlessAuditForUser>> extends infer T
      ? T extends { chunks: infer C }
        ? C
        : never
      : never = [];

    if (auditId) {
      const stored = await getServerlessAuditForUser(auditId, userId);
      if (stored) {
        report = stored.report;
        chunks = stored.chunks;
      } else {
        const sqliteReport = db.getReportForUser(auditId, userId);
        if (sqliteReport) {
          const reply = await answerGroundedQuestion({ db, auditId, question, history });
          res.json(reply);
          return;
        }
      }
    }

    if (!report && req.body?.report && typeof req.body.report === 'object') {
      report = req.body.report as AuditReport;
    }

    const reqUser = getRequestUser(req);
    try {
      const reply = await answerGroundedChatFromReport({
        report,
        chunks,
        question,
        history,
        userId: reqUser.id,
        idempotencyKey: req.header('idempotency-key') || undefined,
      });
      void recordUserActivity({
        userId: reqUser.id,
        isAuthenticated: reqUser.source === 'better-auth' || reqUser.source === 'supabase',
        eventType: 'chat_asked',
        sourceKind: report?.mode ?? 'chat',
        targetLabel: report?.sourceLabel ?? 'General chat',
        metadata: { auditId: auditId || null, questionPreview: question.slice(0, 140) },
        ...extractRequestClientMeta(req),
      });
      res.json(reply);
    } catch (err) {
      if (err instanceof InsufficientCreditsError) {
        res.status(402).json(err.toHttpPayload());
        return;
      }
      if (err instanceof PrepayExhaustedError || err instanceof DailyBudgetCircuitOpenError) {
        res.status(503).json({ code: err.code, error: err.message });
        return;
      }
      if (err instanceof RateLimitExceededError) {
        res.status(429).json({ code: err.code, error: err.message, retryAfterMs: err.retryAfterMs });
        return;
      }
      throw err;
    }
  });

  // ---- Metered Wallet, Dodo Payments / Razorpay Checkout, Reconciliation Cron & Admin Margin Routes ----
  app.get('/api/billing/wallet', requireAuthMiddleware, async (req: Request, res: Response, next) => {
    try {
      const reqUser = getRequestUser(req);
      const billingProvider = getActiveBillingProvider();
      const dodoConfigured = isDodoPlanConfigured('pro_monthly');
      if (!defaultWalletStore.isReady()) {
        res.json({
          plan: 'free',
          scansAvailable: 0,
          fixUnlocksAvailable: 1,
          chatsAvailable: 3,
          aiBudgetPaiseAvailable: 500,
          subscriptionStatus: 'none',
          currentPeriodEnd: null,
          isAdmin: isAdminUser(reqUser.id),
          dbConfigured: false,
          billingProvider,
          dodoConfigured,
        });
        return;
      }
      const wallet = await defaultWalletStore.getWalletSummary(reqUser.id);
      res.json({
        plan: wallet.plan,
        scansAvailable: wallet.scansAvailable,
        fixUnlocksAvailable: wallet.fixUnlocksAvailable,
        chatsAvailable: wallet.chatsAvailable,
        aiBudgetPaiseAvailable: wallet.aiBudgetPaiseAvailable,
        subscriptionStatus: wallet.subscriptionStatus,
        currentPeriodEnd: wallet.currentPeriodEnd,
        isAdmin: isAdminUser(reqUser.id),
        dbConfigured: true,
        billingProvider,
        dodoConfigured,
      });
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/billing/create-checkout', requireAuthMiddleware, async (req: Request, res: Response, next) => {
    try {
      const reqUser = getRequestUser(req);
      const planKeyRaw = typeof req.body?.planKey === 'string' ? req.body.planKey.trim() : 'pro_monthly';
      if (planKeyRaw !== 'launch_pass' && planKeyRaw !== 'pro_monthly' && planKeyRaw !== 'topup_pack') {
        res.status(400).json({ error: 'Invalid planKey.' });
        return;
      }
      const session = await createDodoCheckoutSessionForUser({
        userId: reqUser.id,
        planKey: planKeyRaw,
        returnUrl: typeof req.body?.returnUrl === 'string' ? req.body.returnUrl : undefined,
      });
      res.json(session);
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/billing/create-order', requireAuthMiddleware, async (req: Request, res: Response, next) => {
    try {
      const reqUser = getRequestUser(req);
      const planKey = typeof req.body?.planKey === 'string' ? req.body.planKey.trim() : '';
      if (planKey !== 'launch_pass' && planKey !== 'topup_pack') {
        res.status(400).json({ error: 'Invalid planKey. Expected launch_pass or topup_pack.' });
        return;
      }
      const order = await createRazorpayOrderForUser({
        userId: reqUser.id,
        planKey,
      });
      res.json(order);
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/billing/create-subscription', requireAuthMiddleware, async (req: Request, res: Response, next) => {
    try {
      const reqUser = getRequestUser(req);
      const sub = await createRazorpaySubscriptionForUser({
        userId: reqUser.id,
      });
      res.json(sub);
    } catch (err) {
      next(err);
    }
  });

  const handleReconcile = async (req: Request, res: Response, next: express.NextFunction) => {
    try {
      res.setHeader('Cache-Control', 'no-store');
      const outcome = await handleReconcileCronRequest({
        authHeader: req.header('authorization'),
      });
      res.status(outcome.statusCode).json(outcome.body);
    } catch (err) {
      next(err);
    }
  };
  app.get('/api/internal/cron/reconcile', handleReconcile);
  app.post('/api/internal/cron/reconcile', handleReconcile);

  app.get('/api/admin/margins', requireAuthMiddleware, async (req: Request, res: Response, next) => {
    try {
      const reqUser = getRequestUser(req);
      if (!isAdminUser(reqUser.id)) {
        res.status(403).json({ error: 'Forbidden: admin access required.' });
        return;
      }
      const overview = await defaultWalletStore.getAdminMarginsOverview();
      res.json(overview);
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/admin/prepay-topup', requireAuthMiddleware, async (req: Request, res: Response, next) => {
    try {
      const reqUser = getRequestUser(req);
      if (!isAdminUser(reqUser.id)) {
        res.status(403).json({ error: 'Forbidden: admin access required.' });
        return;
      }
      const newRemainingPaise =
        req.body?.newRemainingPaise !== undefined ? Number(req.body.newRemainingPaise) : undefined;
      const addPaise = req.body?.addPaise !== undefined ? Number(req.body.addPaise) : undefined;
      const lowBalanceThresholdPaise =
        req.body?.lowBalanceThresholdPaise !== undefined
          ? Number(req.body.lowBalanceThresholdPaise)
          : undefined;
      if (newRemainingPaise === undefined && addPaise === undefined) {
        res.status(400).json({ error: 'Provide either newRemainingPaise or addPaise.' });
        return;
      }
      const updated = await defaultWalletStore.recordManualPrepayTopUp({
        newRemainingPaise,
        addPaise,
        lowBalanceThresholdPaise,
      });
      res.json({ ok: true, prepayTracker: updated });
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/activity', requireAuthMiddleware, async (req: Request, res: Response) => {
    const reqUser = getRequestUser(req);
    const eventType = typeof req.body?.eventType === 'string' ? req.body.eventType.trim() : '';
    if (!eventType) {
      res.status(400).json({ error: 'eventType is required.' });
      return;
    }
    await recordUserActivity({
      userId: reqUser.id,
      isAuthenticated: reqUser.source === 'better-auth' || reqUser.source === 'supabase',
      eventType,
      sourceKind: typeof req.body?.sourceKind === 'string' ? req.body.sourceKind : null,
      targetLabel: typeof req.body?.targetLabel === 'string' ? req.body.targetLabel : null,
      metadata:
        req.body?.metadata && typeof req.body.metadata === 'object'
          ? (req.body.metadata as Record<string, unknown>)
          : undefined,
      ...extractRequestClientMeta(req),
    });
    res.json({ ok: true });
  });

  // ---- Audit List & Detail (IDOR Protected) ----
  app.get('/api/audits', requireAuthMiddleware, (req: Request, res: Response) => {
    const userId = getRequestUser(req).id;
    res.json({ audits: db.listReportsForUser(userId, 30) });
  });

  app.get('/api/audits/:id', requireAuthMiddleware, (req: Request, res: Response) => {
    const userId = getRequestUser(req).id;
    const report = requireAuditOwner(db, String(req.params.id), userId);
    const meta = ledger.getAuditMeta(report.id);
    res.json({ ...report, meta });
  });
  // Backward-compatible singular alias
  app.get('/api/audit/:id', requireAuthMiddleware, (req: Request, res: Response) => {
    const userId = getRequestUser(req).id;
    const report = requireAuditOwner(db, String(req.params.id), userId);
    res.json(report);
  });

  // ---- SSE Event Stream (IDOR Protected) ----
  const handleEventsStream = (req: Request, res: Response) => {
    const userId = getRequestUser(req).id;
    const auditId = String(req.params.id);
    const report = requireAuditOwner(db, auditId, userId);

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    const sinceSeq = Number(req.query.since ?? 0) || 0;
    const pastEvents = db.getEvents(auditId, sinceSeq);
    for (const ev of pastEvents) sendSseEvent(res, ev);

    const isTerminal =
      pastEvents.some((e) => e.type === 'complete' || e.type === 'error') ||
      report.status === 'completed' ||
      report.status === 'partial' ||
      report.status === 'failed';

    if (isTerminal) {
      res.end();
      return;
    }

    const heartbeat = setInterval(() => {
      res.write(': heartbeat\n\n');
    }, 15_000);

    const unsub = queue.subscribe(auditId, (ev) => {
      sendSseEvent(res, ev);
      if (ev.type === 'complete' || ev.type === 'error') {
        clearInterval(heartbeat);
        unsub();
        res.end();
      }
    });

    req.on('close', () => {
      clearInterval(heartbeat);
      unsub();
    });
  };
  app.get('/api/audits/:id/events', requireAuthMiddleware, handleEventsStream);
  app.get('/api/audit/:id/events', requireAuthMiddleware, handleEventsStream);

  // ---- Start Audit (canonical POST /api/audits + legacy /api/audit/start) ----
  const handleStartAudit = async (req: Request, res: Response, next: express.NextFunction) => {
    try {
      const userId = getRequestUser(req).id;
      const rawIdemKey = req.header('idempotency-key')?.trim();
      // Scope idempotency keys per user so another user can never replay someone else's audit_id
      const idemKey = rawIdemKey ? `${userId}:${rawIdemKey}` : undefined;

      // Enforce Idempotency-Key when provided (and require it on strict POST /api/audits unless skipped in test/UI)
      if (idemKey) {
        const existingIdem = ledger.getIdempotency(idemKey);
        if (existingIdem) {
          res.status(existingIdem.statusCode).json(JSON.parse(existingIdem.responseJson));
          return;
        }
      }

      const parsed = StartAuditSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid audit request.', details: parsed.error.flatten() });
        return;
      }
      const body = parsed.data;

      // Turnstile verification when configured
      const turnstileOk = await verifyTurnstileToken(body.turnstileToken, req.ip);
      if (!turnstileOk) {
        res.status(403).json({ error: 'Turnstile human verification failed.' });
        return;
      }

      const uploadedFilesMap = req.files as Record<string, Express.Multer.File[]> | undefined;
      const zipFile = uploadedFilesMap?.zipUpload?.[0];
      const rawFiles = uploadedFilesMap?.files ?? [];

      // SSRF validation before enqueueing or reserving credits
      if (body.url) {
        await assertSafeExternalUrl(body.url, { allowLoopbackForTest: options?.allowLoopbackForTest });
      }
      if (body.stagingUrl) {
        await assertSafeExternalUrl(body.stagingUrl, { allowLoopbackForTest: options?.allowLoopbackForTest });
      }

      const account = ledger.ensureUserAccount(userId);
      // Priority lane, planTier, and credits always come from the verified server DB account — never trust forged request fields
      const priorityLane: PriorityLane =
        body.lane === 'paid_rescan' && account.planTier !== 'free'
          ? 'paid_rescan'
          : body.lane === 'paid_audit' || account.planTier !== 'free'
            ? 'paid_audit'
            : 'free_preview';
      const unlockLayer2 = account.planTier !== 'free' || priorityLane !== 'free_preview';
      const effectivePlanTier: 'free' | 'paid' | 'pro' =
        body.planTier === 'free'
          ? 'free'
          : unlockLayer2
            ? (account.planTier === 'pro' ? 'pro' : 'paid')
            : 'free';

      // Compute deterministic scan_cache key scoped per userId & planTier
      const cacheKey =
        !zipFile && rawFiles.length === 0
          ? ledger.computeScanCacheKey({
              userId,
              repoUrl: body.repoUrl || null,
              localRepoPath: body.localRepoPath || null,
              gitRef: body.gitRef || null,
              baseSha: body.baseSha || null,
              url: body.url || null,
              depth: body.depth,
              planTier: effectivePlanTier,
              targetTool: body.targetTool,
            })
          : null;

      if (cacheKey && req.body?.skipCache !== true) {
        const hit = ledger.getScanCache(cacheKey);
        if (hit) {
          const cachedReport = JSON.parse(hit.reportJson) as AuditReport;
          const payload = {
            audit_id: cachedReport.id,
            auditId: cachedReport.id,
            status: 'COMPLETED',
            cache_hit: true,
            ai_cost_usd: 0,
            queue_position: 0,
            stream_url: `/api/audits/${cachedReport.id}/events`,
            eventsUrl: `/api/audits/${cachedReport.id}/events`,
            report: cachedReport,
          };
          if (idemKey) {
            ledger.saveIdempotency({
              idemKey,
              userId,
              auditId: cachedReport.id,
              statusCode: 200,
              responseJson: JSON.stringify(payload),
            });
          }
          res.status(200).json(payload);
          return;
        }
      }

      const auditId = crypto.randomUUID();

      // Reserve credit inside atomic transaction (`BEGIN IMMEDIATE` ~ `FOR UPDATE`)
      const requiredCredits = priorityLane === 'free_preview' ? 0 : 1;
      let creditState: 'NONE' | 'RESERVED' = 'NONE';
      if (requiredCredits > 0) {
        const reserved = ledger.reserveCredit(
          userId,
          auditId,
          requiredCredits,
          `Reserved ${requiredCredits} credit for ${priorityLane}`,
        );
        if (!reserved) {
          // Persist paused WAITING_FOR_CREDITS job so billing webhook can auto-trigger it
          ledger.recordAuditMeta({
            auditId,
            userId,
            priorityLane,
            creditState: 'NONE',
            creditsReserved: requiredCredits,
            cacheHit: false,
            waitingForCredits: true,
            stageStatus: 'WAITING_FOR_CREDITS',
          });
          res.status(402).json({
            error: 'Insufficient scan credits. Complete checkout to resume this audit automatically.',
            audit_id: auditId,
            status: 'WAITING_FOR_CREDITS',
            required_credits: requiredCredits,
            balance: account.balance,
          });
          return;
        }
        creditState = 'RESERVED';
      }

      let uploadedDir: string | undefined;
      let repoId = 'workspace';
      let commitSha = `scan-${Date.now()}`;
      let mode: AuditMode = body.mode ?? 'full';
      let sourceLabel = body.sourceLabel || 'Audit';

      if (zipFile) {
        const extracted = await safeExtractZip(zipFile.buffer, auditId, {
          maxFiles: body.maxFiles ?? 3000,
        });
        uploadedDir = extracted.sandboxDir;
        repoId = normalizeRepoId(extracted.rootLabel);
        sourceLabel = body.sourceLabel || zipFile.originalname || extracted.rootLabel;
        mode = 'archive';
      } else if (rawFiles.length > 0) {
        uploadedDir = await createEphemeralSandbox('codecherry-files-');
        const resolvedRoot = path.resolve(uploadedDir);
        const relPaths = Array.isArray(req.body?.relativePaths)
          ? (req.body.relativePaths as string[])
          : typeof req.body?.relativePaths === 'string'
            ? [req.body.relativePaths]
            : [];

        let firstRootSeg = '';
        for (let i = 0; i < rawFiles.length; i++) {
          const f = rawFiles[i];
          const rawRel = (relPaths[i] || f.originalname).replace(/\\/g, '/');
          if (rawRel.includes('..') || rawRel.startsWith('/') || /^[a-zA-Z]:/.test(rawRel)) continue;
          const target = path.resolve(resolvedRoot, rawRel);
          if (!target.startsWith(resolvedRoot + path.sep)) continue;
          await fs.mkdir(path.dirname(target), { recursive: true });
          await fs.writeFile(target, f.buffer);
          if (!firstRootSeg && rawRel.includes('/')) firstRootSeg = rawRel.split('/')[0];
        }
        repoId = normalizeRepoId(firstRootSeg || body.sourceLabel || 'uploaded-folder');
        sourceLabel = body.sourceLabel || firstRootSeg || `${rawFiles.length} uploaded file(s)`;
        mode = 'archive';
      } else if (body.localRepoPath) {
        if (process.env.ALLOW_LOCAL_REPO_PATH !== 'true') {
          if (creditState === 'RESERVED') ledger.refundReservedCredit(userId, auditId, requiredCredits, 'Local path disallowed');
          res.status(403).json({ error: 'Local repository paths are disabled on this server.' });
          return;
        }
        repoId = normalizeRepoId(body.localRepoPath);
        sourceLabel = body.sourceLabel || path.basename(body.localRepoPath);
        mode = body.baseSha ? 'diff' : 'full';
      } else if (body.repoUrl) {
        repoId = normalizeRepoId(body.repoUrl);
        sourceLabel = body.sourceLabel || repoId;
        mode = body.baseSha ? 'diff' : 'full';
      } else if (body.url) {
        const u = new URL(body.url);
        repoId = u.host.toLowerCase();
        sourceLabel = body.sourceLabel || u.origin;
        mode = 'url';
      } else {
        if (creditState === 'RESERVED') ledger.refundReservedCredit(userId, auditId, requiredCredits, 'Invalid request target');
        res.status(400).json({ error: 'Provide repoUrl, url, zipUpload, or files[].' });
        return;
      }

      const jobReq: AuditStartRequest = {
        repoUrl: body.repoUrl,
        localRepoPath: body.localRepoPath,
        gitRef: body.gitRef,
        baseSha: body.baseSha,
        url: body.url,
        stagingUrl: body.stagingUrl,
        ownershipToken: body.ownershipToken,
        uploadedDir,
        depth: body.depth,
        mode,
        planTier: effectivePlanTier,
        targetTool: body.targetTool,
        unlockLayer2: effectivePlanTier !== 'free',
        maxFiles: body.maxFiles,
        sourceLabel,
        allowLoopbackForTest: options?.allowLoopbackForTest,
      };

      const report = makeInitialReport({
        id: auditId,
        userId,
        repoId,
        commitSha,
        mode,
        depth: body.depth,
        sourceLabel,
        repoUrl: body.repoUrl,
        targetUrl: body.url || body.stagingUrl,
        baseSha: body.baseSha,
      });

      const reusablePayload: AuditStartRequest = {
        repoUrl: body.repoUrl,
        localRepoPath: body.localRepoPath,
        gitRef: body.gitRef,
        baseSha: body.baseSha,
        url: body.url,
        stagingUrl: body.stagingUrl,
        depth: body.depth,
        maxFiles: body.maxFiles,
        sourceLabel,
        allowLoopbackForTest: options?.allowLoopbackForTest,
      };

      db.insertRun(report, reusablePayload);
      ledger.recordAuditMeta({
        auditId,
        userId,
        priorityLane,
        creditState,
        creditsReserved: requiredCredits,
        cacheHit: false,
        waitingForCredits: false,
        stageStatus: 'QUEUED',
      });

      // Populate scan_cache once audit completes
      if (cacheKey) {
        const unsub = queue.subscribe(auditId, (ev) => {
          if (ev.type === 'complete' && ev.report) {
            ledger.setScanCache(cacheKey, auditId, ev.report);
            unsub();
          } else if (ev.type === 'error') {
            unsub();
          }
        });
      }

      const { queuePosition } = await queue.enqueue({ auditId, userId, priorityLane, req: jobReq });
      const responsePayload = {
        audit_id: auditId,
        auditId,
        status: 'QUEUED',
        priority_lane: priorityLane,
        queue_position: queuePosition,
        stream_url: `/api/audits/${auditId}/events`,
        eventsUrl: `/api/audits/${auditId}/events`,
        reportUrl: `/api/audits/${auditId}`,
      };

      if (idemKey) {
        ledger.saveIdempotency({
          idemKey,
          userId,
          auditId,
          statusCode: 202,
          responseJson: JSON.stringify(responsePayload),
        });
      }

      res.status(202).json(responsePayload);
    } catch (err) {
      next(err);
    }
  };

  const multerFields = upload.fields([
    { name: 'zipUpload', maxCount: 1 },
    { name: 'files', maxCount: 3000 },
  ]);
  app.post('/api/audits', requireAuthMiddleware, auditLimiter, multerFields, handleStartAudit);
  app.post('/api/audit/start', requireAuthMiddleware, auditLimiter, multerFields, handleStartAudit);

  // ---- Incremental Rescan (IDOR Protected) ----
  const handleRescan = async (req: Request, res: Response) => {
    const userId = getRequestUser(req).id;
    const parentId = String(req.params.id);
    const prev = requireAuditOwner(db, parentId, userId);
    const savedPayload = db.getJobPayload(parentId) as AuditStartRequest | null;
    if (!savedPayload || (!savedPayload.repoUrl && !savedPayload.localRepoPath && !savedPayload.url)) {
      res.status(400).json({
        error: 'One-off archive uploads cannot be automatically re-fetched — upload the updated folder/zip to diff against this run.',
      });
      return;
    }

    const auditId = crypto.randomUUID();
    const nextReq: AuditStartRequest = {
      ...savedPayload,
      baseSha: req.body?.baseSha || prev.commitSha,
      parentAuditId: parentId,
      mode: req.body?.mode || (savedPayload.url && !savedPayload.repoUrl && !savedPayload.localRepoPath ? 'url' : 'diff'),
      depth: req.body?.depth || savedPayload.depth,
    };

    const report = makeInitialReport({
      id: auditId,
      userId,
      repoId: prev.repoId,
      commitSha: `scan-${Date.now()}`,
      mode: nextReq.mode ?? 'diff',
      depth: nextReq.depth,
      sourceLabel: prev.sourceLabel,
      repoUrl: prev.repoUrl,
      targetUrl: prev.targetUrl,
      baseSha: nextReq.baseSha,
      parentAuditId: parentId,
    });

    db.insertRun(report, savedPayload);
    ledger.recordAuditMeta({
      auditId,
      userId,
      priorityLane: 'paid_rescan',
      creditState: 'NONE',
      creditsReserved: 0,
      cacheHit: false,
      stageStatus: 'QUEUED',
    });

    const { queuePosition } = await queue.enqueue({
      auditId,
      userId,
      priorityLane: 'paid_rescan',
      req: nextReq,
    });

    res.status(202).json({
      audit_id: auditId,
      auditId,
      parentAuditId: parentId,
      status: 'QUEUED',
      priority_lane: 'paid_rescan',
      queue_position: queuePosition,
      stream_url: `/api/audits/${auditId}/events`,
      eventsUrl: `/api/audits/${auditId}/events`,
      reportUrl: `/api/audits/${auditId}`,
    });
  };
  app.post('/api/audits/:id/rescan', requireAuthMiddleware, auditLimiter, handleRescan);
  app.post('/api/audit/:id/rescan', requireAuthMiddleware, auditLimiter, handleRescan);

  // ---- Grounded Chat (IDOR Protected + Server-Side Credit Check) ----
  const handleChat = async (req: Request, res: Response, next: express.NextFunction) => {
    const userId = getRequestUser(req).id;
    const auditId = String(req.params.id);
    requireAuditOwner(db, auditId, userId);

    const question = typeof req.body?.question === 'string' ? req.body.question.trim() : '';
    if (!question) {
      res.status(400).json({ error: 'Question is required.' });
      return;
    }

    const charged = ledger.consumeChatCredit(userId, auditId);
    if (!charged) {
      res.status(402).json({ error: 'Insufficient chat credits. Top up credits to continue.' });
      return;
    }

    try {
      const response = await answerGroundedQuestion({ db, auditId, question });
      res.json(response);
    } catch (err) {
      ledger.refundChatCredit(userId, auditId, 'Automatic refund after chat failure');
      next(err);
    }
  };
  app.post('/api/audits/:id/chat', requireAuthMiddleware, chatLimiter, handleChat);
  app.post('/api/audit/:id/chat', requireAuthMiddleware, chatLimiter, handleChat);

  // ---- Closed-Loop Deterministic Verification Engine (`POST /api/verify-loop`) ----
  const VerifyLoopSchema = z.object({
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

  app.post('/api/verify-loop', requireAuthMiddleware, auditLimiter, async (req: Request, res: Response, next: express.NextFunction) => {
    try {
      const userId = getRequestUser(req).id;
      const parsed = VerifyLoopSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid verify-loop payload.' });
        return;
      }

      let repoUrl = parsed.data.repoUrl;
      let sourceLabel = parsed.data.sourceLabel;
      if (!parsed.data.files?.length && !repoUrl && parsed.data.auditId) {
        const storedReport = requireAuditOwner(db, parsed.data.auditId, userId);
        if (storedReport.repoId.startsWith('github.com/')) {
          repoUrl = `https://${storedReport.repoId}`;
          sourceLabel = sourceLabel || storedReport.sourceLabel;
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
      res.json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---- Idempotent Billing Webhook (HMAC-verified, external_payment_id unique) ----
  app.post('/api/webhooks/billing', async (req: Request & { rawBody?: string }, res: Response) => {
    const rawBody = req.rawBody ?? JSON.stringify(req.body ?? {});
    if (!verifyBillingHmac(req, rawBody)) {
      res.status(401).json({ error: 'Invalid webhook HMAC signature.' });
      return;
    }

    const parsed = BillingWebhookSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid billing webhook payload.', details: parsed.error.flatten() });
      return;
    }

    const { external_payment_id, user_id, credits, plan_tier, description } = parsed.data;
    const result = ledger.grantCreditsIdempotent({
      userId: user_id,
      amount: credits,
      externalPaymentId: external_payment_id,
      planTier: plan_tier ?? 'paid',
      description: description || `Billing credit pack (${credits} credits)`,
    });

    // Wake up any WAITING_FOR_CREDITS paused audits for this user
    const resumed: string[] = [];
    if (result.granted) {
      const paused = ledger.getWaitingForCreditsAudits(user_id);
      for (const p of paused) {
        const reserved = ledger.reserveCredit(user_id, p.auditId, p.creditsNeeded, `Resumed after payment ${external_payment_id}`);
        if (reserved) {
          ledger.updateAuditStage(p.auditId, 'QUEUED', false);
          resumed.push(p.auditId);
        }
      }
    }

    res.status(200).json({
      ok: true,
      granted: result.granted,
      duplicate: result.duplicate,
      balance: result.account.balance,
      plan_tier: result.account.planTier,
      resumed_audits: resumed,
    });
  });

  // Operator DLQ inspection endpoint (authenticated)
  app.get('/api/dlq', requireAuthMiddleware, (_req: Request, res: Response) => {
    res.json({ entries: ledger.listDlq(50) });
  });

  // ---- Signed Trust Certificate SVG Badge (IDOR Protected) ----
  app.get('/api/certificates/:auditId/badge.svg', requireAuthMiddleware, (req: Request, res: Response) => {
    const userId = getRequestUser(req).id;
    const report = requireAuditOwner(db, String(req.params.auditId), userId);
    if (!report.trustCertificate) {
      res.status(404).json({ error: 'Trust certificate not available for this audit.' });
      return;
    }
    res.setHeader('Content-Type', 'image/svg+xml; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.send(renderTrustBadgeSvg(report.trustCertificate));
  });

  // ---- Closed-Loop Vaccine Re-Verification Endpoint (IDOR Protected) ----
  app.post('/api/audits/:id/vaccine/verify', requireAuthMiddleware, (req: Request, res: Response) => {
    const userId = getRequestUser(req).id;
    const report = requireAuditOwner(db, String(req.params.id), userId);
    const findingId = typeof req.body?.findingId === 'string' ? req.body.findingId.trim() : '';
    const originalContent = typeof req.body?.originalContent === 'string' ? req.body.originalContent : '';
    const patchedContent = typeof req.body?.patchedContent === 'string' ? req.body.patchedContent : '';

    const finding = report.findings.find((f) => f.id === findingId);
    if (!finding) {
      res.status(404).json({ error: 'Finding not found.' });
      return;
    }
    if (!originalContent || !patchedContent) {
      res.status(400).json({ error: 'originalContent and patchedContent are required.' });
      return;
    }
    const result = verifyVaccinePatch({
      finding,
      originalFile: {
        path: finding.file,
        content: originalContent,
        sha256: '',
        bytes: Buffer.byteLength(originalContent, 'utf8'),
        lines: originalContent.split(/\r?\n/).length,
        language: 'text',
      },
      patchedContent,
    });
    res.json(result);
  });

  // ---- Feature 4: "Dismiss & Learn" Team Memory Endpoints (IDOR Protected) ----
  app.post('/api/audits/:id/findings/:findingId/dismiss', requireAuthMiddleware, (req: Request, res: Response) => {
    const userId = getRequestUser(req).id;
    const auditId = String(req.params.id);
    requireAuditOwner(db, auditId, userId);

    const findingId = String(req.params.findingId);
    const reason =
      typeof req.body?.reason === 'string' && req.body.reason.trim().length > 0
        ? req.body.reason.trim().slice(0, 240)
        : 'Accepted risk / handled upstream';

    const result = db.dismissFindingAndLearn({
      auditId,
      findingId,
      reason,
      dismissedBy: userId,
    });
    if (!result) {
      res.status(404).json({ error: 'Audit or finding not found.' });
      return;
    }
    res.json({
      ok: true,
      dismissed: result.dismissed,
      report: result.updatedReport,
    });
  });

  app.get('/api/dismissed-rules', requireAuthMiddleware, (req: Request, res: Response) => {
    const userId = getRequestUser(req).id;
    const repoId = typeof req.query.repoId === 'string' ? req.query.repoId.trim() : undefined;
    res.json({ rules: db.listDismissedRulesForUser(userId, repoId || undefined) });
  });

  app.delete('/api/dismissed-rules/:id', requireAuthMiddleware, (req: Request, res: Response) => {
    const userId = getRequestUser(req).id;
    const deleted = db.deleteDismissedRuleForUser(String(req.params.id), userId);
    res.json({ ok: deleted });
  });

  // ---- Zero-Mock Live Workspace Self-Audit Endpoint (Authenticated) ----
  app.post('/api/audits/workspace', requireAuthMiddleware, auditLimiter, async (req: Request, res: Response, next: express.NextFunction) => {
    try {
      const userId = getRequestUser(req).id;
      const depth: ScanDepth =
        req.body?.depth === 'fast' || req.body?.depth === 'quick' ? req.body.depth : 'deep';
      const workspaceRoot = process.cwd();
      const repoId = normalizeRepoId(workspaceRoot);
      const sourceLabel = `${path.basename(workspaceRoot)} (live workspace)`;
      const auditId = crypto.randomUUID();

      // Copy workspace source files (excluding node_modules/dist/.git/.codecherry-data) into an isolated ephemeral sandbox
      const sandboxDir = await createEphemeralSandbox('codecherry-ws-');
      const allowedTop = ['src', 'server', 'supabase', 'package.json', 'AGENTS.md', 'CLAUDE.md', '.auditrules.yaml'];
      for (const item of allowedTop) {
        const srcPath = path.join(workspaceRoot, item);
        try {
          const st = await fs.stat(srcPath);
          const dstPath = path.join(sandboxDir, item);
          if (st.isDirectory()) {
            await fs.cp(srcPath, dstPath, {
              recursive: true,
              filter: (p) => !p.includes('__tests__'),
            });
          } else if (st.isFile()) {
            await fs.copyFile(srcPath, dstPath);
          }
        } catch {
          // optional file not present
        }
      }

      const report = makeInitialReport({
        id: auditId,
        userId,
        repoId,
        commitSha: `ws-${Date.now()}`,
        mode: 'full',
        depth,
        sourceLabel,
      });

      const requestedPlan: 'free' | 'paid' | 'pro' =
        req.body?.planTier === 'free'
          ? 'free'
          : req.body?.planTier === 'pro'
            ? 'pro'
            : resolveAllLlmProviders().length > 0
              ? 'paid'
              : 'free';
      const targetTool: 'cursor' | 'lovable' | 'bolt' | 'replit' =
        req.body?.targetTool === 'lovable' ||
        req.body?.targetTool === 'bolt' ||
        req.body?.targetTool === 'replit'
          ? req.body.targetTool
          : 'cursor';

      const jobReq: AuditStartRequest = {
        uploadedDir: sandboxDir,
        depth,
        mode: 'full',
        planTier: requestedPlan,
        targetTool,
        unlockLayer2: requestedPlan !== 'free',
        sourceLabel,
      };

      db.insertRun(report, { depth, mode: 'full', sourceLabel });
      ledger.recordAuditMeta({
        auditId,
        userId,
        priorityLane: 'free_preview',
        creditState: 'NONE',
        creditsReserved: 0,
        cacheHit: false,
        stageStatus: 'QUEUED',
      });

      const { queuePosition } = await queue.enqueue({
        auditId,
        userId,
        priorityLane: 'free_preview',
        req: jobReq,
      });

      res.status(202).json({
        audit_id: auditId,
        auditId,
        status: 'QUEUED',
        queue_position: queuePosition,
        stream_url: `/api/audits/${auditId}/events`,
        eventsUrl: `/api/audits/${auditId}/events`,
      });
    } catch (err) {
      next(err);
    }
  });

  // ---- GitHub App PR Automation Inspection (Authenticated) ----
  app.get('/api/github/runs', requireAuthMiddleware, (_req: Request, res: Response) => {
    res.json({
      configured: isGithubAppReady(githubConfig),
      runs: githubStore.listRuns(30),
    });
  });

  app.get('/api/github/installations', requireAuthMiddleware, (_req: Request, res: Response) => {
    res.json({
      configured: isGithubAppReady(githubConfig),
      installations: githubStore.listInstallations(50),
    });
  });

  app.use(unifiedErrorHandler);

  return {
    app,
    db,
    ledger,
    githubStore,
    queue,
    limiter,
    llmGateway,
    close: async () => {
      await queue.gracefulShutdown();
      db.close();
    },
  };
}

// Standalone process bootstrap with graceful SIGTERM/SIGINT shutdown
const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]).toLowerCase().endsWith(path.join('server', 'index.ts').toLowerCase());

if (isMain) {
  loadDotEnv();
  const port = Number(process.env.PORT || 4174);
  const instance = createApp();
  const server = instance.app.listen(port, '127.0.0.1', () => {
    safeLog('info', `CodeCherry auditing engine listening on http://127.0.0.1:${port}`);
  });

  let closing = false;
  const shutdown = async (signal: string) => {
    if (closing) return;
    closing = true;
    safeLog('info', `Received ${signal} — starting graceful shutdown...`);
    server.close(async () => {
      await instance.close();
      safeLog('info', 'Shutdown complete.');
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref?.();
  };

  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
}
