import { EventEmitter } from 'node:events';
import { scrubSecrets } from '../security/logScrubber.ts';
import type { AuditDatabase } from '../storage/database.ts';
import type { AuditEventPayload, AuditStartRequest } from '../types.ts';
import type { AuditJobRunner, AuditQueueAdapter } from './types.ts';

interface PendingJob {
  auditId: string;
  req: AuditStartRequest;
}

export class SqliteQueueAdapter implements AuditQueueAdapter {
  public readonly backend = 'sqlite' as const;
  private readonly emitter = new EventEmitter();
  private readonly queue: PendingJob[] = [];
  private readonly seqMap = new Map<string, number>();
  private running = 0;
  private closed = false;

  constructor(
    private readonly db: AuditDatabase,
    private readonly runner: AuditJobRunner,
    private readonly concurrency = 2,
    private readonly jobTimeoutMs = 120_000,
  ) {
    this.emitter.setMaxListeners(100);
  }

  private emitEvent(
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

  async enqueue(auditId: string, req: AuditStartRequest): Promise<void> {
    this.emitEvent(auditId, {
      type: 'queued',
      stage: 'queued',
      label: 'Queued for background security audit...',
      percent: 2,
    });
    this.queue.push({ auditId, req });
    setImmediate(() => this.drain());
  }

  private drain(): void {
    if (this.closed) return;
    while (this.running < this.concurrency && this.queue.length > 0) {
      const job = this.queue.shift()!;
      this.running++;
      void this.execute(job).finally(() => {
        this.running--;
        if (!this.closed) setImmediate(() => this.drain());
      });
    }
  }

  private async execute(job: PendingJob): Promise<void> {
    let timedOut = false;
    const timeoutHandle = setTimeout(() => {
      timedOut = true;
    }, this.jobTimeoutMs);
    timeoutHandle.unref?.();

    const emit = (partial: Omit<AuditEventPayload, 'seq' | 'auditId' | 'timestamp'>) => {
      if (timedOut && partial.type !== 'error' && partial.type !== 'complete') return;
      this.emitEvent(job.auditId, partial);
    };

    try {
      await Promise.race([
        this.runner(job.auditId, job.req, emit),
        new Promise<never>((_, reject) => {
          const id = setTimeout(
            () => reject(new Error(`Audit job exceeded timeout (${Math.round(this.jobTimeoutMs / 1000)}s).`)),
            this.jobTimeoutMs,
          );
          id.unref?.();
        }),
      ]);
    } catch (err) {
      const msg = scrubSecrets(err instanceof Error ? err.message : 'Unexpected audit failure.');
      const existing = this.db.getReport(job.auditId);
      if (existing && existing.status !== 'completed' && existing.status !== 'partial') {
        this.db.updateRun({
          ...existing,
          status: 'failed',
          errorMessage: msg,
          updatedAt: new Date().toISOString(),
          completedAt: new Date().toISOString(),
        });
      }
      this.emitEvent(job.auditId, {
        type: 'error',
        stage: 'failed',
        label: 'Audit failed',
        error: msg,
      });
    } finally {
      clearTimeout(timeoutHandle);
    }
  }

  subscribe(auditId: string, listener: (event: AuditEventPayload) => void): () => void {
    this.emitter.on(auditId, listener);
    return () => {
      this.emitter.off(auditId, listener);
    };
  }

  async close(): Promise<void> {
    this.closed = true;
    this.emitter.removeAllListeners();
  }
}
