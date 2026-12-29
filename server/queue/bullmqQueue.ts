import { EventEmitter } from 'node:events';
import { Queue, Worker, type Job } from 'bullmq';
import IORedis from 'ioredis';
import { scrubSecrets } from '../security/logScrubber.ts';
import type { AuditDatabase } from '../storage/database.ts';
import type { AuditEventPayload, AuditStartRequest } from '../types.ts';
import type { AuditJobRunner, AuditQueueAdapter } from './types.ts';

interface BullJobData {
  auditId: string;
  req: AuditStartRequest;
}

export class BullMQQueueAdapter implements AuditQueueAdapter {
  public readonly backend = 'bullmq' as const;
  private readonly emitter = new EventEmitter();
  private readonly connection: IORedis;
  private readonly queue: Queue<BullJobData>;
  private readonly worker: Worker<BullJobData>;
  private readonly seqMap = new Map<string, number>();

  constructor(
    redisUrl: string,
    private readonly db: AuditDatabase,
    private readonly runner: AuditJobRunner,
    concurrency = 2,
  ) {
    this.emitter.setMaxListeners(100);
    this.connection = new IORedis(redisUrl, { maxRetriesPerRequest: null });
    this.queue = new Queue<BullJobData>('codecherry-audits', {
      connection: this.connection,
      defaultJobOptions: {
        attempts: 1,
        removeOnComplete: 100,
        removeOnFail: 100,
      },
    });
    this.worker = new Worker<BullJobData>(
      'codecherry-audits',
      async (job: Job<BullJobData>) => {
        const { auditId, req } = job.data;
        await this.runner(auditId, req, (partial) => {
          this.emitEvent(auditId, partial);
        });
      },
      { connection: this.connection, concurrency },
    );

    this.worker.on('failed', (job, err) => {
      if (!job) return;
      const msg = scrubSecrets(err.message);
      this.emitEvent(job.data.auditId, {
        type: 'error',
        stage: 'failed',
        label: 'Audit failed',
        error: msg,
      });
    });
  }

  private emitEvent(
    auditId: string,
    partial: Omit<AuditEventPayload, 'seq' | 'auditId' | 'timestamp'>,
  ): void {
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
  }

  async enqueue(auditId: string, req: AuditStartRequest): Promise<void> {
    this.emitEvent(auditId, {
      type: 'queued',
      stage: 'queued',
      label: 'Queued on BullMQ worker...',
      percent: 2,
    });
    await this.queue.add('audit', { auditId, req }, { jobId: auditId });
  }

  subscribe(auditId: string, listener: (event: AuditEventPayload) => void): () => void {
    this.emitter.on(auditId, listener);
    return () => {
      this.emitter.off(auditId, listener);
    };
  }

  async close(): Promise<void> {
    await this.worker.close();
    await this.queue.close();
    await this.connection.quit();
  }
}
