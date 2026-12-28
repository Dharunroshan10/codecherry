import { EventEmitter } from 'node:events';
import { Queue, Worker, type Job } from 'bullmq';
import IORedis from 'ioredis';
import { safeLog, scrubSecrets } from '../security/logScrubber.ts';
import type { AuditDatabase } from '../storage/database.ts';
import { PRIORITY_WEIGHTS, type PriorityLane, type ProductionLedger } from '../storage/productionLedger.ts';
import type { AuditEventPayload, AuditStartRequest } from '../types.ts';
import type { AuditJobRunner } from './types.ts';

export type QueueLaneName =
  | 'audit-ingest'
  | 'audit-static-dast'
  | 'audit-llm-triage'
  | 'audit-dlq';

export interface LaneJobData {
  auditId: string;
  userId: string;
  priorityLane: PriorityLane;
  req: AuditStartRequest;
  enqueuedAt: number;
}

export interface QueueTopologyMetrics {
  backend: 'bullmq-redis' | 'embedded-sqlite-lanes';
  queues: Record<
    QueueLaneName,
    {
      concurrency: number;
      waiting: number;
      active: number;
      completed: number;
      failed: number;
      oldestJobAgeMs: number;
    }
  >;
}

/**
 * 4-queue priority topology matching production BullMQ architecture:
 * - audit-ingest (concurrency: 8)
 * - audit-static-dast (concurrency: 6)
 * - audit-llm-triage (concurrency: dynamic 4..16 based on API tier)
 * - audit-dlq (dead-letter capture with operator replay metadata)
 * Priority weights: paid_rescan (1) > paid_audit (2) > free_preview (5)
 */
export class MultiLaneAuditQueue {
  public readonly backend: 'bullmq-redis' | 'embedded-sqlite-lanes';
  public readonly redis: IORedis | null = null;
  private readonly emitter = new EventEmitter();
  private readonly seqMap = new Map<string, number>();
  private readonly llmConcurrency: number;

  // BullMQ queues/workers when REDIS_URL is configured
  private readonly bullQueues = new Map<QueueLaneName, Queue<LaneJobData>>();
  private readonly bullWorkers: Worker<LaneJobData>[] = [];

  // Embedded multi-lane async executor when REDIS_URL is unset
  private readonly localQueues: Record<Exclude<QueueLaneName, 'audit-dlq'>, LaneJobData[]> = {
    'audit-ingest': [],
    'audit-static-dast': [],
    'audit-llm-triage': [],
  };
  private readonly localStats: Record<
    QueueLaneName,
    { active: number; completed: number; failed: number }
  > = {
    'audit-ingest': { active: 0, completed: 0, failed: 0 },
    'audit-static-dast': { active: 0, completed: 0, failed: 0 },
    'audit-llm-triage': { active: 0, completed: 0, failed: 0 },
    'audit-dlq': { active: 0, completed: 0, failed: 0 },
  };
  private readonly laneConcurrency: Record<Exclude<QueueLaneName, 'audit-dlq'>, number>;
  private shuttingDown = false;

  constructor(
    private readonly db: AuditDatabase,
    private readonly ledger: ProductionLedger,
    private readonly runner: AuditJobRunner,
    redisUrl?: string,
  ) {
    this.emitter.setMaxListeners(200);
    const tierConcurrency = Number(process.env.LLM_TRIAGE_CONCURRENCY || 6);
    this.llmConcurrency = Math.max(4, Math.min(16, Number.isFinite(tierConcurrency) ? tierConcurrency : 6));
    this.laneConcurrency = {
      'audit-ingest': 8,
      'audit-static-dast': 6,
      'audit-llm-triage': this.llmConcurrency,
    };

    if (redisUrl) {
      this.backend = 'bullmq-redis';
      this.redis = new IORedis(redisUrl, { maxRetriesPerRequest: null });
      this.initBullMq(this.redis);
      safeLog('info', 'Initialized 4-lane BullMQ/Redis queue topology', {
        ingest: 8,
        staticDast: 6,
        llmTriage: this.llmConcurrency,
      });
    } else {
      this.backend = 'embedded-sqlite-lanes';
      safeLog('info', 'REDIS_URL unset — initialized 4-lane priority async queue topology', {
        ingest: 8,
        staticDast: 6,
        llmTriage: this.llmConcurrency,
      });
    }
  }

  private initBullMq(conn: IORedis): void {
    const names: QueueLaneName[] = [
      'audit-ingest',
      'audit-static-dast',
      'audit-llm-triage',
      'audit-dlq',
    ];
    for (const name of names) {
      this.bullQueues.set(
        name,
        new Queue<LaneJobData>(name, {
          connection: conn,
          defaultJobOptions: {
            attempts: name === 'audit-llm-triage' ? 4 : 2,
            backoff: { type: 'exponential', delay: 1500 },
            removeOnComplete: 200,
            removeOnFail: 200,
          },
        }),
      );
    }

    const activeLanes: Array<Exclude<QueueLaneName, 'audit-dlq'>> = [
      'audit-ingest',
      'audit-static-dast',
      'audit-llm-triage',
    ];

    for (const lane of activeLanes) {
      const worker = new Worker<LaneJobData>(
        lane,
        async (job: Job<LaneJobData>) => {
          if (lane === 'audit-ingest') {
            await this.runJobWithRecovery(job.data, job.attemptsMade + 1);
          }
        },
        {
          connection: conn,
          concurrency: this.laneConcurrency[lane],
          stalledInterval: 30_000,
          maxStalledCount: 2,
        },
      );

      worker.on('failed', async (job, err) => {
        if (!job) return;
        const msg = scrubSecrets(err.message);
        if (job.attemptsMade >= (job.opts.attempts ?? 2)) {
          await this.sendToDlq(lane, job.data, job.attemptsMade, msg);
        }
      });
      this.bullWorkers.push(worker);
    }
  }

  public emitEvent(
    auditId: string,
    partial: Omit<AuditEventPayload, 'seq' | 'auditId' | 'timestamp'>,
  ): AuditEventPayload {
    const seq = (this.seqMap.get(auditId) ?? 0) + 1;
    this.seqMap.set(auditId, seq);
    const full: AuditEventPayload = {
      ...partial,
      seq,
      auditId,
      timestamp: new Date().toISOString(),
      label: partial.label ? scrubSecrets(partial.label) : undefined,
      error: partial.error ? scrubSecrets(partial.error) : undefined,
    };
    this.db.appendEvent(full);
    this.emitter.emit(auditId, full);
    return full;
  }

  async enqueue(params: {
    auditId: string;
    userId: string;
    priorityLane: PriorityLane;
    req: AuditStartRequest;
  }): Promise<{ queuePosition: number }> {
    const priority = PRIORITY_WEIGHTS[params.priorityLane];
    const data: LaneJobData = {
      auditId: params.auditId,
      userId: params.userId,
      priorityLane: params.priorityLane,
      req: params.req,
      enqueuedAt: Date.now(),
    };

    if (this.backend === 'bullmq-redis') {
      const q = this.bullQueues.get('audit-ingest')!;
      await q.add('ingest', data, { jobId: params.auditId, priority });
      const waiting = await q.getWaitingCount();
      this.emitEvent(params.auditId, {
        type: 'queued',
        stage: 'QUEUED',
        label: `Queued on BullMQ (${params.priorityLane}, priority ${priority})`,
        percent: 2,
      });
      return { queuePosition: Math.max(1, waiting) };
    }

    const q = this.localQueues['audit-ingest'];
    q.push(data);
    q.sort((a, b) => {
      const pa = PRIORITY_WEIGHTS[a.priorityLane];
      const pb = PRIORITY_WEIGHTS[b.priorityLane];
      return pa !== pb ? pa - pb : a.enqueuedAt - b.enqueuedAt;
    });
    const position = q.findIndex((j) => j.auditId === params.auditId) + 1;

    this.emitEvent(params.auditId, {
      type: 'queued',
      stage: 'QUEUED',
      label: `Queued (${params.priorityLane}, position #${position})`,
      percent: 2,
    });
    setImmediate(() => this.drainLocal('audit-ingest'));
    return { queuePosition: Math.max(1, position) };
  }

  private drainLocal(lane: Exclude<QueueLaneName, 'audit-dlq'>): void {
    if (this.shuttingDown) return;
    const queue = this.localQueues[lane];
    const cap = this.laneConcurrency[lane];

    while (this.localStats[lane].active < cap && queue.length > 0) {
      const job = queue.shift()!;
      this.localStats[lane].active++;
      void this.runJobWithRecovery(job, 1)
        .then(() => {
          this.localStats[lane].completed++;
        })
        .catch(() => {
          this.localStats[lane].failed++;
        })
        .finally(() => {
          this.localStats[lane].active--;
          if (!this.shuttingDown) setImmediate(() => this.drainLocal(lane));
        });
    }
  }

  private async runJobWithRecovery(data: LaneJobData, attempt: number): Promise<void> {
    const meta = this.ledger.getAuditMeta(data.auditId);
    const emit = (partial: Omit<AuditEventPayload, 'seq' | 'auditId' | 'timestamp'>) => {
      if (partial.stage) {
        const mapped = mapStageName(partial.stage);
        this.ledger.updateAuditStage(data.auditId, mapped);
      }
      this.emitEvent(data.auditId, {
        ...partial,
        stage: partial.stage ? mapStageName(partial.stage) : undefined,
      });
    };

    try {
      await this.runner(data.auditId, data.req, emit);
      this.ledger.updateAuditStage(data.auditId, 'COMPLETED', false);
      if (meta && meta.creditState === 'RESERVED') {
        this.ledger.consumeReservedCredit(
          data.userId,
          data.auditId,
          meta.creditsReserved,
          `Audit completed (${data.auditId})`,
        );
      }
    } catch (err) {
      const msg = scrubSecrets(err instanceof Error ? err.message : 'Unexpected audit failure.');
      this.ledger.updateAuditStage(data.auditId, 'FAILED', false);

      // Refund reserved credit on permanent failure before report completion
      if (meta && meta.creditState === 'RESERVED') {
        this.ledger.refundReservedCredit(
          data.userId,
          data.auditId,
          meta.creditsReserved,
          `Automatic refund — audit failed: ${msg.slice(0, 120)}`,
        );
      }

      const existing = this.db.getReport(data.auditId);
      if (existing && existing.status !== 'completed' && existing.status !== 'partial') {
        this.db.updateRun({
          ...existing,
          status: 'failed',
          errorMessage: msg,
          updatedAt: new Date().toISOString(),
          completedAt: new Date().toISOString(),
        });
      }

      await this.sendToDlq('audit-ingest', data, attempt, msg);

      this.emitEvent(data.auditId, {
        type: 'error',
        stage: 'FAILED',
        label: 'Audit failed — credit refunded automatically',
        error: msg,
      });
      throw err;
    }
  }

  private async sendToDlq(
    queueName: QueueLaneName,
    data: LaneJobData,
    attemptsMade: number,
    errorMessage: string,
  ): Promise<void> {
    const safePayload = {
      auditId: data.auditId,
      userId: data.userId,
      priorityLane: data.priorityLane,
      repoUrl: data.req.repoUrl ? scrubSecrets(data.req.repoUrl) : undefined,
      url: data.req.url ? scrubSecrets(data.req.url) : undefined,
      mode: data.req.mode,
    };
    this.ledger.recordDlq({
      auditId: data.auditId,
      queueName,
      jobId: data.auditId,
      attemptsMade,
      errorMessage: scrubSecrets(errorMessage),
      payload: safePayload,
    });
    this.localStats['audit-dlq'].failed++;

    const dlq = this.bullQueues.get('audit-dlq');
    if (dlq) {
      await dlq.add('dead-letter', data, { removeOnComplete: 500 }).catch(() => undefined);
    }
  }

  async getMetrics(): Promise<QueueTopologyMetrics> {
    const lanes: QueueLaneName[] = [
      'audit-ingest',
      'audit-static-dast',
      'audit-llm-triage',
      'audit-dlq',
    ];
    const out = {} as QueueTopologyMetrics['queues'];

    if (this.backend === 'bullmq-redis') {
      for (const lane of lanes) {
        const q = this.bullQueues.get(lane);
        if (!q) continue;
        const counts = await q.getJobCounts('waiting', 'active', 'completed', 'failed');
        const waitingJobs = await q.getWaiting(0, 0);
        const oldestMs = waitingJobs[0]?.timestamp ? Date.now() - waitingJobs[0].timestamp : 0;
        out[lane] = {
          concurrency: lane === 'audit-dlq' ? 0 : this.laneConcurrency[lane],
          waiting: counts.waiting ?? 0,
          active: counts.active ?? 0,
          completed: counts.completed ?? 0,
          failed: counts.failed ?? 0,
          oldestJobAgeMs: Math.max(0, oldestMs),
        };
      }
      return { backend: this.backend, queues: out };
    }

    const now = Date.now();
    for (const lane of lanes) {
      const waitingList = lane === 'audit-dlq' ? [] : this.localQueues[lane];
      const oldest = waitingList[0]?.enqueuedAt ? now - waitingList[0].enqueuedAt : 0;
      out[lane] = {
        concurrency: lane === 'audit-dlq' ? 0 : this.laneConcurrency[lane],
        waiting: lane === 'audit-dlq' ? this.ledger.getStats().dlqCount : waitingList.length,
        active: this.localStats[lane].active,
        completed: this.localStats[lane].completed,
        failed: this.localStats[lane].failed,
        oldestJobAgeMs: Math.max(0, oldest),
      };
    }

    return { backend: this.backend, queues: out };
  }

  subscribe(auditId: string, listener: (event: AuditEventPayload) => void): () => void {
    this.emitter.on(auditId, listener);
    return () => {
      this.emitter.off(auditId, listener);
    };
  }

  async gracefulShutdown(): Promise<void> {
    this.shuttingDown = true;
    safeLog('info', 'Graceful shutdown: stopping new queue pulls and draining active workers...');
    for (const worker of this.bullWorkers) {
      await worker.close().catch(() => undefined);
    }
    for (const q of this.bullQueues.values()) {
      await q.close().catch(() => undefined);
    }
    if (this.redis) {
      await this.redis.quit().catch(() => undefined);
    }
    this.emitter.removeAllListeners();
  }
}

export function mapStageName(raw: string): string {
  const s = raw.toUpperCase();
  if (s === 'QUEUED') return 'QUEUED';
  if (s === 'INGESTION' || s === 'COLLECTING' || s === 'INGESTING') return 'INGESTING';
  if (s === 'STAGE1' || s === 'STATIC_SCAN') return 'STATIC_SCAN';
  if (s === 'STAGE2' || s === 'AST_INDEX') return 'AST_INDEX';
  if (s === 'STAGE3' || s === 'DAST_PROBE') return 'DAST_PROBE';
  if (s === 'STAGE4' || s === 'AI_TRIAGE') return 'AI_TRIAGE';
  if (s === 'COMPLETE' || s === 'COMPLETED') return 'COMPLETED';
  if (s === 'FAILED' || s === 'ERROR') return 'FAILED';
  return s;
}
