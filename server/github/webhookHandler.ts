import crypto from 'node:crypto';
import type { Request, Response } from 'express';
import { safeLog } from '../security/logScrubber.ts';
import type { GithubAppConfig } from './githubApp.ts';
import type { GithubStore } from './githubStore.ts';
import type { PrAuditJob } from '../types.ts';

const SCANNABLE_PR_ACTIONS = new Set(['opened', 'synchronize', 'reopened', 'ready_for_review']);

/** Constant-time verification of `X-Hub-Signature-256` over the exact raw bytes GitHub sent. */
export function verifyGithubSignature(rawBody: Buffer, signatureHeader: string | undefined, secret: string): boolean {
  if (!secret || !signatureHeader || !signatureHeader.startsWith('sha256=')) return false;
  const expected = Buffer.from(
    `sha256=${crypto.createHmac('sha256', secret).update(rawBody).digest('hex')}`,
    'utf8',
  );
  const provided = Buffer.from(signatureHeader, 'utf8');
  if (provided.length !== expected.length) return false;
  return crypto.timingSafeEqual(provided, expected);
}

interface AccountPayload {
  login?: string;
  type?: string;
}

function accountType(t: string | undefined): 'User' | 'Organization' {
  return t === 'Organization' ? 'Organization' : 'User';
}

export function createGithubWebhookHandler(deps: {
  config: GithubAppConfig;
  store: GithubStore;
  enqueuePrAudit: (job: PrAuditJob) => Promise<void>;
}) {
  return async (req: Request, res: Response): Promise<void> => {
    // Fail closed when the secret is not configured.
    if (!deps.config.webhookSecret) {
      res.status(503).json({ error: 'GitHub webhook secret is not configured.' });
      return;
    }

    const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from([]);
    const signature = req.header('x-hub-signature-256');
    if (!verifyGithubSignature(rawBody, signature, deps.config.webhookSecret)) {
      res.status(401).json({ error: 'Invalid webhook signature.' });
      return;
    }

    const event = req.header('x-github-event') ?? '';
    let payload: Record<string, any>;
    try {
      payload = JSON.parse(rawBody.toString('utf8'));
    } catch {
      res.status(400).json({ error: 'Malformed JSON payload.' });
      return;
    }

    try {
      if (event === 'ping') {
        res.status(200).json({ ok: true, pong: true });
        return;
      }

      if (event === 'installation' || event === 'installation_repositories') {
        const inst = payload.installation as { id?: number; account?: AccountPayload } | undefined;
        if (!inst?.id) {
          res.status(400).json({ error: 'Missing installation id.' });
          return;
        }
        if (event === 'installation' && payload.action === 'deleted') {
          const removed = deps.store.removeInstallation(inst.id);
          res.status(200).json({ ok: true, removed });
          return;
        }
        deps.store.upsertInstallation({
          installationId: inst.id,
          accountLogin: inst.account?.login ?? 'unknown',
          accountType: accountType(inst.account?.type),
        });
        res.status(200).json({ ok: true, installation_id: inst.id });
        return;
      }

      if (event === 'pull_request') {
        const action = String(payload.action ?? '');
        const pr = payload.pull_request as Record<string, any> | undefined;
        const repo = payload.repository as Record<string, any> | undefined;
        const installationId = Number(payload.installation?.id);

        if (!SCANNABLE_PR_ACTIONS.has(action)) {
          res.status(200).json({ ok: true, skipped: `action:${action}` });
          return;
        }
        if (!pr || !repo?.full_name || !Number.isFinite(installationId)) {
          res.status(400).json({ error: 'Incomplete pull_request payload.' });
          return;
        }
        if (pr.draft === true && deps.config.skipDrafts) {
          res.status(200).json({ ok: true, skipped: 'draft' });
          return;
        }

        deps.store.upsertInstallation({
          installationId,
          accountLogin: repo.owner?.login ?? payload.installation?.account?.login ?? 'unknown',
          accountType: accountType(repo.owner?.type),
        });

        const headSha = String(pr.head?.sha ?? '');
        const prNumber = Number(pr.number ?? payload.number);
        const repoFullName = String(repo.full_name);
        if (!headSha || !Number.isFinite(prNumber)) {
          res.status(400).json({ error: 'Missing head sha or PR number.' });
          return;
        }

        const { run, created, requeued } = deps.store.createRunIfNew({
          installationId,
          repoFullName,
          prNumber,
          headSha,
          baseSha: pr.base?.sha ? String(pr.base.sha) : null,
        });

        if (!created && !requeued) {
          res.status(200).json({ ok: true, duplicate: true, run_id: run.id, status: run.status });
          return;
        }

        const [owner, name] = repoFullName.split('/');
        await deps.enqueuePrAudit({
          runId: run.id,
          installationId,
          owner,
          repo: name,
          repoFullName,
          prNumber,
          headSha,
          baseSha: pr.base?.sha ? String(pr.base.sha) : undefined,
          title: typeof pr.title === 'string' ? pr.title : undefined,
          htmlUrl: typeof pr.html_url === 'string' ? pr.html_url : undefined,
        });

        res.status(202).json({ ok: true, queued: true, run_id: run.id });
        return;
      }

      res.status(200).json({ ok: true, ignored: event });
    } catch (err) {
      safeLog('error', `GitHub webhook handling failed (${event})`, {
        error: err instanceof Error ? err.message : 'unknown',
      });
      res.status(500).json({ error: 'Webhook processing failed.' });
    }
  };
}
