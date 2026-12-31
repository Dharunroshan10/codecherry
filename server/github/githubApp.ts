import crypto from 'node:crypto';
import { scrubSecrets } from '../security/logScrubber.ts';

export interface GithubAppConfig {
  appId: string;
  privateKey: string;
  webhookSecret: string;
  apiBaseUrl: string;
  skipDrafts: boolean;
}

/** Handles `\n`-escaped single-line keys from .env files, with or without wrapping quotes. */
export function normalizePrivateKey(raw: string): string {
  let key = raw.trim();
  if (
    (key.startsWith('"') && key.endsWith('"')) ||
    (key.startsWith("'") && key.endsWith("'"))
  ) {
    key = key.slice(1, -1);
  }
  return key.replace(/\\n/g, '\n');
}

export function loadGithubAppConfig(overrides?: Partial<GithubAppConfig>): GithubAppConfig {
  return {
    appId: overrides?.appId ?? process.env.GITHUB_APP_ID?.trim() ?? '',
    privateKey: normalizePrivateKey(overrides?.privateKey ?? process.env.GITHUB_PRIVATE_KEY ?? ''),
    webhookSecret: overrides?.webhookSecret ?? process.env.GITHUB_WEBHOOK_SECRET?.trim() ?? '',
    apiBaseUrl: (overrides?.apiBaseUrl ?? process.env.GITHUB_API_URL?.trim() ?? 'https://api.github.com').replace(/\/+$/, ''),
    skipDrafts: overrides?.skipDrafts ?? process.env.GITHUB_SCAN_DRAFTS !== 'true',
  };
}

export function isGithubAppReady(cfg: GithubAppConfig): boolean {
  return Boolean(cfg.appId && cfg.privateKey && cfg.webhookSecret);
}

export class GithubApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
  ) {
    super(message);
    this.name = 'GithubApiError';
  }
}

export interface PrFile {
  filename: string;
  status: string;
  patch?: string;
  additions: number;
  deletions: number;
  sha?: string;
}

export interface CheckRunInput {
  headSha: string;
  status: 'in_progress' | 'completed';
  conclusion?: 'success' | 'neutral' | 'action_required' | 'failure';
  title: string;
  summary: string;
}

export interface ReviewComment {
  path: string;
  line: number;
  side: 'RIGHT';
  body: string;
}

function b64url(input: string | Buffer): string {
  return Buffer.from(input).toString('base64url');
}

export function createAppJwt(appId: string, privateKey: string, nowSec = Math.floor(Date.now() / 1000)): string {
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  // iat backdated 60s for clock drift; GitHub max exp is 10 minutes
  const payload = b64url(JSON.stringify({ iat: nowSec - 60, exp: nowSec + 9 * 60, iss: appId }));
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(`${header}.${payload}`);
  const signature = signer.sign(privateKey).toString('base64url');
  return `${header}.${payload}.${signature}`;
}

export class GithubAppClient {
  private readonly tokenCache = new Map<number, { token: string; expiresAt: number }>();

  constructor(public readonly config: GithubAppConfig) {}

  private async request<T>(params: {
    method: 'GET' | 'POST' | 'PATCH' | 'PUT';
    path: string;
    bearer: string;
    body?: unknown;
    accept?: string;
    allow404?: boolean;
  }): Promise<{ status: number; data: T | null; text: string }> {
    const res = await fetch(`${this.config.apiBaseUrl}${params.path}`, {
      method: params.method,
      headers: {
        Authorization: `Bearer ${params.bearer}`,
        Accept: params.accept ?? 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'codecherry-github-app',
        ...(params.body ? { 'Content-Type': 'application/json' } : {}),
      },
      body: params.body ? JSON.stringify(params.body) : undefined,
    });
    const text = await res.text();
    if (res.status === 404 && params.allow404) return { status: 404, data: null, text };
    if (!res.ok) {
      throw new GithubApiError(
        scrubSecrets(`GitHub ${params.method} ${params.path} -> HTTP ${res.status}: ${text.slice(0, 200)}`),
        res.status,
      );
    }
    let data: T | null = null;
    try {
      data = text ? (JSON.parse(text) as T) : null;
    } catch {
      data = null;
    }
    return { status: res.status, data, text };
  }

  /** Short-lived App JWT exchanged for a cached Installation Access Token. */
  async getInstallationToken(installationId: number): Promise<string> {
    const cached = this.tokenCache.get(installationId);
    if (cached && cached.expiresAt - Date.now() > 60_000) return cached.token;

    const jwt = createAppJwt(this.config.appId, this.config.privateKey);
    const { data } = await this.request<{ token: string; expires_at: string }>({
      method: 'POST',
      path: `/app/installations/${installationId}/access_tokens`,
      bearer: jwt,
    });
    if (!data?.token) throw new GithubApiError('Installation token response missing token.', 502);
    this.tokenCache.set(installationId, {
      token: data.token,
      expiresAt: new Date(data.expires_at).getTime(),
    });
    return data.token;
  }

  async listPullRequestFiles(installationId: number, owner: string, repo: string, prNumber: number): Promise<PrFile[]> {
    const token = await this.getInstallationToken(installationId);
    const all: PrFile[] = [];
    for (let page = 1; page <= 3; page++) {
      const { data } = await this.request<PrFile[]>({
        method: 'GET',
        path: `/repos/${owner}/${repo}/pulls/${prNumber}/files?per_page=100&page=${page}`,
        bearer: token,
      });
      const batch = data ?? [];
      all.push(...batch);
      if (batch.length < 100) break;
    }
    return all;
  }

  /** Raw file content at a ref; returns null on 404. */
  async getFileContent(
    installationId: number,
    owner: string,
    repo: string,
    filePath: string,
    ref: string,
  ): Promise<string | null> {
    const token = await this.getInstallationToken(installationId);
    const encodedPath = filePath.split('/').map(encodeURIComponent).join('/');
    const res = await this.request<unknown>({
      method: 'GET',
      path: `/repos/${owner}/${repo}/contents/${encodedPath}?ref=${encodeURIComponent(ref)}`,
      bearer: token,
      accept: 'application/vnd.github.raw+json',
      allow404: true,
    });
    return res.status === 404 ? null : res.text;
  }

  /** Creates or updates the single CodeCherry summary comment (never spams new comments). */
  async upsertSummaryComment(params: {
    installationId: number;
    owner: string;
    repo: string;
    prNumber: number;
    body: string;
    marker: string;
    knownCommentId?: number | null;
  }): Promise<{ commentId: number; updated: boolean }> {
    const token = await this.getInstallationToken(params.installationId);
    const base = `/repos/${params.owner}/${params.repo}`;

    let commentId = params.knownCommentId ?? null;
    if (!commentId) {
      const { data } = await this.request<Array<{ id: number; body?: string }>>({
        method: 'GET',
        path: `${base}/issues/${params.prNumber}/comments?per_page=100`,
        bearer: token,
      });
      commentId = (data ?? []).find((c) => c.body?.includes(params.marker))?.id ?? null;
    }

    if (commentId) {
      try {
        const { data } = await this.request<{ id: number }>({
          method: 'PATCH',
          path: `${base}/issues/comments/${commentId}`,
          bearer: token,
          body: { body: params.body },
        });
        return { commentId: data?.id ?? commentId, updated: true };
      } catch (err) {
        if (!(err instanceof GithubApiError) || err.status !== 404) throw err;
        // Comment was deleted by a human; fall through and create a fresh one.
      }
    }

    const { data } = await this.request<{ id: number }>({
      method: 'POST',
      path: `${base}/issues/${params.prNumber}/comments`,
      bearer: token,
      body: { body: params.body },
    });
    if (!data?.id) throw new GithubApiError('Create comment returned no id.', 502);
    return { commentId: data.id, updated: false };
  }

  /** Inline review comments anchored to exact changed lines. */
  async createReview(params: {
    installationId: number;
    owner: string;
    repo: string;
    prNumber: number;
    headSha: string;
    body: string;
    comments: ReviewComment[];
  }): Promise<void> {
    const token = await this.getInstallationToken(params.installationId);
    await this.request({
      method: 'POST',
      path: `/repos/${params.owner}/${params.repo}/pulls/${params.prNumber}/reviews`,
      bearer: token,
      body: {
        commit_id: params.headSha,
        body: params.body,
        event: 'COMMENT',
        comments: params.comments,
      },
    });
  }

  async createCheckRun(
    installationId: number,
    owner: string,
    repo: string,
    input: CheckRunInput,
  ): Promise<number> {
    const token = await this.getInstallationToken(installationId);
    const { data } = await this.request<{ id: number }>({
      method: 'POST',
      path: `/repos/${owner}/${repo}/check-runs`,
      bearer: token,
      body: this.checkRunBody(input, true),
    });
    if (!data?.id) throw new GithubApiError('Create check run returned no id.', 502);
    return data.id;
  }

  async updateCheckRun(
    installationId: number,
    owner: string,
    repo: string,
    checkRunId: number,
    input: CheckRunInput,
  ): Promise<void> {
    const token = await this.getInstallationToken(installationId);
    await this.request({
      method: 'PATCH',
      path: `/repos/${owner}/${repo}/check-runs/${checkRunId}`,
      bearer: token,
      body: this.checkRunBody(input, false),
    });
  }

  /**
   * Closed-Loop CodeCherry Vaccine: opens a 1-click surgical fix Pull Request on GitHub
   * containing only the verified patch diff on a dedicated `codecherry/vaccine-*` branch.
   */
  async createVaccineFixPullRequest(params: {
    installationId: number;
    owner: string;
    repo: string;
    baseBranch: string;
    branchName: string;
    filePath: string;
    updatedContent: string;
    commitMessage: string;
    prTitle: string;
    prBody: string;
  }): Promise<{ prNumber: number; prUrl: string; branchName: string }> {
    const token = await this.getInstallationToken(params.installationId);
    const base = `/repos/${params.owner}/${params.repo}`;

    const refRes = await this.request<{ object?: { sha?: string } }>({
      method: 'GET',
      path: `${base}/git/ref/heads/${encodeURIComponent(params.baseBranch)}`,
      bearer: token,
    });
    const baseSha = refRes.data?.object?.sha;
    if (!baseSha) {
      throw new GithubApiError(`Unable to resolve base branch ${params.baseBranch}.`, 502);
    }

    await this.request({
      method: 'POST',
      path: `${base}/git/refs`,
      bearer: token,
      body: {
        ref: `refs/heads/${params.branchName}`,
        sha: baseSha,
      },
    });

    const encodedPath = params.filePath.split('/').map(encodeURIComponent).join('/');
    const existing = await this.request<{ sha?: string }>({
      method: 'GET',
      path: `${base}/contents/${encodedPath}?ref=${encodeURIComponent(params.branchName)}`,
      bearer: token,
      allow404: true,
    });

    const putBody: Record<string, unknown> = {
      message: params.commitMessage,
      content: Buffer.from(params.updatedContent, 'utf8').toString('base64'),
      branch: params.branchName,
    };
    if (existing.data?.sha) putBody.sha = existing.data.sha;

    await this.request({
      method: 'PUT',
      path: `${base}/contents/${encodedPath}`,
      bearer: token,
      body: putBody,
    });

    const prRes = await this.request<{ number: number; html_url: string }>({
      method: 'POST',
      path: `${base}/pulls`,
      bearer: token,
      body: {
        title: params.prTitle,
        body: params.prBody,
        head: params.branchName,
        base: params.baseBranch,
      },
    });

    if (!prRes.data?.number || !prRes.data?.html_url) {
      throw new GithubApiError('Create PR returned incomplete payload.', 502);
    }

    return {
      prNumber: prRes.data.number,
      prUrl: prRes.data.html_url,
      branchName: params.branchName,
    };
  }

  private checkRunBody(input: CheckRunInput, includeHeadSha: boolean): Record<string, unknown> {
    return {
      name: 'CodeCherry Security Audit',
      ...(includeHeadSha ? { head_sha: input.headSha } : {}),
      status: input.status,
      ...(input.status === 'completed' ? { conclusion: input.conclusion, completed_at: new Date().toISOString() } : {}),
      output: { title: input.title, summary: input.summary },
    };
  }
}
