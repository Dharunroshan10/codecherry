import { safeLog } from '../security/logScrubber.ts';
import type { AuditDatabase } from '../storage/database.ts';
import { BullMQQueueAdapter } from './bullmqQueue.ts';
import { SqliteQueueAdapter } from './sqliteQueue.ts';
import type { AuditJobRunner, AuditQueueAdapter } from './types.ts';

export function createAuditQueue(
  db: AuditDatabase,
  runner: AuditJobRunner,
): AuditQueueAdapter {
  const redisUrl = process.env.REDIS_URL?.trim();
  if (redisUrl) {
    safeLog('info', 'Using BullMQ/Redis queue adapter');
    return new BullMQQueueAdapter(redisUrl, db, runner, 2);
  }
  safeLog('info', 'REDIS_URL unset — using embedded SQLite async queue adapter');
  return new SqliteQueueAdapter(db, runner, 2, 120_000);
}
