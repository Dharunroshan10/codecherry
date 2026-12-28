import type { AuditEventPayload, AuditStartRequest } from '../types.ts';

export type AuditJobRunner = (
  auditId: string,
  req: AuditStartRequest,
  emit: (event: Omit<AuditEventPayload, 'seq' | 'auditId' | 'timestamp'>) => void,
) => Promise<void>;

export interface AuditQueueAdapter {
  readonly backend: 'bullmq' | 'sqlite';
  enqueue(auditId: string, req: AuditStartRequest): Promise<void>;
  subscribe(auditId: string, listener: (event: AuditEventPayload) => void): () => void;
  close(): Promise<void>;
}
