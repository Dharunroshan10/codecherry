import crypto from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { getSharedWalletPgPool } from '../billing/walletStore.ts';
import { assertSafeExternalUrl, safeFetch } from '../security/ssrfGuard.ts';

export interface GitHubConnectedAccount {
  githubUserId: string;
  login: string;
  name: string | null;
  avatarUrl: string | null;
  scope: string;
  connectedAt: string;
}

export interface GitHubUserRepoItem {
  id: number;
  name: string;
  fullName: string;
  owner: string;
  private: boolean;
  defaultBranch: string;
  language: string | null;
  description: string | null;
  updatedAt: string;
  htmlUrl: string;
}

export interface GitHubTreeFileItem {
  path: string;
  folder: string;
  size: number;
}

const OAUTH_STATE_COOKIE = 'cc_gh_oauth_state';
const CONN_COOKIE = 'cc_gh_conn';

const SKIP_TREE_DIR_RE =
  /(^|\/)(node_modules|\.git|dist|build|\.next|\.nuxt|out|coverage|vendor|__pycache__|\.venv|venv|\.turbo|\.vercel|\.cache)(\/|$)/i;

const BINARY_TREE_EXT_RE =
  /\.(png|jpe?g|gif|webp|avif|ico|svg|pdf|zip|tar|gz|tgz|rar|7z|woff2?|ttf|eot|otf|mp[34]|wav|webm|mov|avi|exe|dll|so|dylib|bin|class|jar|wasm|sqlite3?|db|pyc|pyo|map)$/i;

const LOCKFILE_TREE_RE =
  /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|composer\.lock|Cargo\.lock|poetry\.lock|Gemfile\.lock|Pipfile\.lock)$/i;

function getEncryptionKey(): Buffer {
  const rawSecret =
    process.env.BETTER_AUTH_SECRET?.trim() ||
    process.env.SESSION_SECRET?.trim() ||
    process.env.SUPABASE_JWT_SECRET?.trim() ||
    'codecherry-dev-ephemeral-github-key';
  return crypto.createHash('sha256').update(`cc-gh-oauth:${rawSecret}`).digest();
}

export function encryptTokenPayload(plaintext: string): string {
  const key = getEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${encrypted.toString('base64url')}`;
}

export function decryptTokenPayload(sealed: string): string | null {
  try {
    const parts = sealed.split('.');
    if (parts.length !== 3) return null;
    const iv = Buffer.from(parts[0], 'base64url');
    const tag = Buffer.from(parts[1], 'base64url');
    const ciphertext = Buffer.from(parts[2], 'base64url');
    if (iv.length !== 12 || tag.length !== 16) return null;
    const decipher = crypto.createDecipheriv('aes-256-gcm', getEncryptionKey(), iv);
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return decrypted.toString('utf8');
  } catch {
    return null;
  }
}

export function getGitHubOAuthClientConfig(): {
  configured: boolean;
  clientId: string;
  clientSecret: string;
  appSlug: string | null;
} {
  const clientId = (
    process.env.GITHUB_CLIENT_ID ||
    process.env.GITHUB_OAUTH_CLIENT_ID ||
    ''
  ).trim();
  const clientSecret = (
    process.env.GITHUB_CLIENT_SECRET ||
    process.env.GITHUB_OAUTH_CLIENT_SECRET ||
    ''
  ).trim();
  const appSlug = (process.env.GITHUB_APP_SLUG || '').trim() || null;

  return {
    configured: Boolean(clientId && clientSecret),
    clientId,
    clientSecret,
    appSlug,
  };
}

export function resolveRequestOrigin(req: IncomingMessage): string {
  const configuredBase = process.env.BETTER_AUTH_URL?.trim().replace(/\/+$/, '');
  if (configuredBase && process.env.NODE_ENV === 'production') {
    return configuredBase;
  }
  const host =
    (req.headers['x-forwarded-host'] as string | undefined)?.split(',')[0]?.trim() ||
    req.headers.host ||
    'localhost:5173';
  const isLocal = host.startsWith('localhost') || host.startsWith('127.0.0.1');
  const proto =
    (req.headers['x-forwarded-proto'] as string | undefined)?.split(',')[0]?.trim() ||
    (isLocal ? 'http' : 'https');
  return `${proto}://${host}`;
}

export function getGitHubOAuthCallbackUrl(req: IncomingMessage): string {
  return `${resolveRequestOrigin(req)}/api/github/callback`;
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

function appendSetCookie(res: ServerResponse, cookieValue: string): void {
  const prev = res.getHeader('Set-Cookie');
  if (!prev) {
    res.setHeader('Set-Cookie', [cookieValue]);
  } else if (Array.isArray(prev)) {
    res.setHeader('Set-Cookie', [...prev.map(String), cookieValue]);
  } else {
    res.setHeader('Set-Cookie', [String(prev), cookieValue]);
  }
}

let tableEnsured = false;

async function ensureGitHubConnectionsTable(): Promise<boolean> {
  const pool = getSharedWalletPgPool();
  if (!pool) return false;
  if (tableEnsured) return true;
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS github_user_connections (
        user_id TEXT PRIMARY KEY,
        github_user_id TEXT NOT NULL,
        github_login TEXT NOT NULL,
        github_name TEXT,
        github_avatar_url TEXT,
        access_token_enc TEXT NOT NULL,
        scope TEXT NOT NULL DEFAULT 'repo,read:user',
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      ALTER TABLE github_user_connections ENABLE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE github_user_connections FROM anon, authenticated;
    `);
    tableEnsured = true;
    return true;
  } catch {
    return false;
  }
}

interface StoredConnectionPayload {
  token: string;
  account: GitHubConnectedAccount;
}

async function saveGitHubConnection(
  res: ServerResponse,
  userId: string,
  token: string,
  account: GitHubConnectedAccount,
): Promise<void> {
  const tokenEnc = encryptTokenPayload(token);

  if (await ensureGitHubConnectionsTable()) {
    const pool = getSharedWalletPgPool();
    if (pool) {
      await pool
        .query(
          `INSERT INTO github_user_connections (
             user_id, github_user_id, github_login, github_name, github_avatar_url, access_token_enc, scope, updated_at
           )
           VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
           ON CONFLICT (user_id) DO UPDATE SET
             github_user_id = EXCLUDED.github_user_id,
             github_login = EXCLUDED.github_login,
             github_name = EXCLUDED.github_name,
             github_avatar_url = EXCLUDED.github_avatar_url,
             access_token_enc = EXCLUDED.access_token_enc,
             scope = EXCLUDED.scope,
             updated_at = NOW()`,
          [
            userId,
            account.githubUserId,
            account.login,
            account.name,
            account.avatarUrl,
            tokenEnc,
            account.scope,
          ],
        )
        .catch(() => undefined);
    }
  }

  // Also store an AES-256-GCM encrypted HttpOnly cookie backup so guest / local sessions work seamlessly
  const cookieBlob = encryptTokenPayload(JSON.stringify({ token, account } satisfies StoredConnectionPayload));
  const isProd = process.env.NODE_ENV === 'production';
  appendSetCookie(
    res,
    [
      `${CONN_COOKIE}=${encodeURIComponent(cookieBlob)}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      `Max-Age=${30 * 24 * 3600}`,
      ...(isProd ? ['Secure'] : []),
    ].join('; '),
  );
}

export async function clearGitHubConnection(
  res: ServerResponse,
  userId: string,
): Promise<void> {
  if (await ensureGitHubConnectionsTable()) {
    const pool = getSharedWalletPgPool();
    if (pool) {
      await pool
        .query('DELETE FROM github_user_connections WHERE user_id = $1', [userId])
        .catch(() => undefined);
    }
  }
  const isProd = process.env.NODE_ENV === 'production';
  appendSetCookie(
    res,
    [
      `${CONN_COOKIE}=`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      'Max-Age=0',
      ...(isProd ? ['Secure'] : []),
    ].join('; '),
  );
}

export async function getUserGitHubConnection(
  req: IncomingMessage,
  userId: string,
): Promise<{ token: string; account: GitHubConnectedAccount } | null> {
  if (await ensureGitHubConnectionsTable()) {
    const pool = getSharedWalletPgPool();
    if (pool) {
      try {
        const res = await pool.query<{
          github_user_id: string;
          github_login: string;
          github_name: string | null;
          github_avatar_url: string | null;
          access_token_enc: string;
          scope: string;
          updated_at: Date;
        }>(
          `SELECT github_user_id, github_login, github_name, github_avatar_url, access_token_enc, scope, updated_at
           FROM github_user_connections
           WHERE user_id = $1`,
          [userId],
        );
        const row = res.rows[0];
        if (row) {
          const token = decryptTokenPayload(row.access_token_enc);
          if (token) {
            return {
              token,
              account: {
                githubUserId: row.github_user_id,
                login: row.github_login,
                name: row.github_name,
                avatarUrl: row.github_avatar_url,
                scope: row.scope,
                connectedAt: row.updated_at.toISOString(),
              },
            };
          }
        }
      } catch {
        // Fall through to encrypted cookie
      }
    }
  }

  const cookies = parseCookies(req.headers.cookie);
  const rawCookie = cookies[CONN_COOKIE];
  if (!rawCookie) return null;
  const unsealed = decryptTokenPayload(rawCookie);
  if (!unsealed) return null;
  try {
    const parsed = JSON.parse(unsealed) as StoredConnectionPayload;
    if (parsed?.token && parsed?.account?.login) {
      return parsed;
    }
  } catch {
    // Invalid cookie payload
  }
  return null;
}

export function beginGitHubOAuthRedirect(
  req: IncomingMessage,
  res: ServerResponse,
): void {
  const cfg = getGitHubOAuthClientConfig();
  if (!cfg.configured) {
    res.statusCode = 400;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(
      JSON.stringify({
        error: 'GITHUB_OAUTH_NOT_CONFIGURED',
        message: 'Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET in environment variables.',
        callbackUrl: getGitHubOAuthCallbackUrl(req),
      }),
    );
    return;
  }

  const stateNonce = crypto.randomBytes(24).toString('base64url');
  const sealedState = encryptTokenPayload(
    JSON.stringify({ state: stateNonce, exp: Date.now() + 10 * 60 * 1000 }),
  );
  const isProd = process.env.NODE_ENV === 'production';

  appendSetCookie(
    res,
    [
      `${OAUTH_STATE_COOKIE}=${encodeURIComponent(sealedState)}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      'Max-Age=600',
      ...(isProd ? ['Secure'] : []),
    ].join('; '),
  );

  const callbackUrl = getGitHubOAuthCallbackUrl(req);
  const authorizeUrl = new URL('https://github.com/login/oauth/authorize');
  authorizeUrl.searchParams.set('client_id', cfg.clientId);
  authorizeUrl.searchParams.set('redirect_uri', callbackUrl);
  authorizeUrl.searchParams.set('scope', 'repo read:user');
  authorizeUrl.searchParams.set('state', stateNonce);

  res.statusCode = 302;
  res.setHeader('Location', authorizeUrl.toString());
  res.end();
}

export async function completeGitHubOAuthCallback(params: {
  req: IncomingMessage;
  res: ServerResponse;
  userId: string;
  code: string | null;
  state: string | null;
  oauthError?: string | null;
}): Promise<void> {
  const origin = resolveRequestOrigin(params.req);
  const isProd = process.env.NODE_ENV === 'production';

  // Always clear one-time OAuth state cookie
  appendSetCookie(
    params.res,
    [
      `${OAUTH_STATE_COOKIE}=`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      'Max-Age=0',
      ...(isProd ? ['Secure'] : []),
    ].join('; '),
  );

  if (params.oauthError) {
    params.res.statusCode = 302;
    params.res.setHeader(
      'Location',
      `${origin}/?github_error=${encodeURIComponent(params.oauthError)}`,
    );
    params.res.end();
    return;
  }

  const cfg = getGitHubOAuthClientConfig();
  if (!cfg.configured || !params.code || !params.state) {
    params.res.statusCode = 302;
    params.res.setHeader('Location', `${origin}/?github_error=missing_oauth_code`);
    params.res.end();
    return;
  }

  const cookies = parseCookies(params.req.headers.cookie);
  const rawStateCookie = cookies[OAUTH_STATE_COOKIE];
  const unsealed = rawStateCookie ? decryptTokenPayload(rawStateCookie) : null;
  let validState = false;
  if (unsealed) {
    try {
      const parsed = JSON.parse(unsealed) as { state?: string; exp?: number };
      if (
        typeof parsed.state === 'string' &&
        typeof parsed.exp === 'number' &&
        parsed.exp > Date.now()
      ) {
        const a = Buffer.from(parsed.state, 'utf8');
        const b = Buffer.from(params.state, 'utf8');
        if (a.byteLength === b.byteLength && crypto.timingSafeEqual(a, b)) {
          validState = true;
        }
      }
    } catch {
      validState = false;
    }
  }

  if (!validState) {
    params.res.statusCode = 302;
    params.res.setHeader('Location', `${origin}/?github_error=state_mismatch`);
    params.res.end();
    return;
  }

  try {
    const tokenUrl = 'https://github.com/login/oauth/access_token';
    await assertSafeExternalUrl(tokenUrl);
    const { response: tokenRes } = await safeFetch(
      tokenUrl,
      {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          'User-Agent': 'CodeCherry-Security-Auditor/2.0',
        },
        body: JSON.stringify({
          client_id: cfg.clientId,
          client_secret: cfg.clientSecret,
          code: params.code,
          redirect_uri: getGitHubOAuthCallbackUrl(params.req),
        }),
      },
      { timeoutMs: 8000, maxRedirects: 1, maxBodyBytes: 256_000 },
    );

    const tokenJson = (await tokenRes.json()) as {
      access_token?: string;
      scope?: string;
      error?: string;
      error_description?: string;
    };

    if (!tokenRes.ok || !tokenJson.access_token) {
      const reason = tokenJson.error_description || tokenJson.error || 'token_exchange_failed';
      params.res.statusCode = 302;
      params.res.setHeader('Location', `${origin}/?github_error=${encodeURIComponent(reason)}`);
      params.res.end();
      return;
    }

    const userApiUrl = 'https://api.github.com/user';
    await assertSafeExternalUrl(userApiUrl);
    const { response: profileRes } = await safeFetch(
      userApiUrl,
      {
        headers: {
          Accept: 'application/vnd.github+json',
          Authorization: `Bearer ${tokenJson.access_token}`,
          'User-Agent': 'CodeCherry-Security-Auditor/2.0',
        },
      },
      { timeoutMs: 8000, maxRedirects: 1, maxBodyBytes: 512_000 },
    );

    if (!profileRes.ok) {
      params.res.statusCode = 302;
      params.res.setHeader('Location', `${origin}/?github_error=github_profile_failed`);
      params.res.end();
      return;
    }

    const profile = (await profileRes.json()) as {
      id: number;
      login: string;
      name?: string | null;
      avatar_url?: string | null;
    };

    const account: GitHubConnectedAccount = {
      githubUserId: String(profile.id),
      login: profile.login,
      name: profile.name ?? null,
      avatarUrl: profile.avatar_url ?? null,
      scope: tokenJson.scope || 'repo,read:user',
      connectedAt: new Date().toISOString(),
    };

    await saveGitHubConnection(params.res, params.userId, tokenJson.access_token, account);

    params.res.statusCode = 302;
    params.res.setHeader('Location', `${origin}/?github=connected`);
    params.res.end();
  } catch {
    params.res.statusCode = 302;
    params.res.setHeader('Location', `${origin}/?github_error=oauth_exception`);
    params.res.end();
  }
}

export async function listConnectedGitHubRepos(token: string): Promise<GitHubUserRepoItem[]> {
  const apiUrl =
    'https://api.github.com/user/repos?sort=updated&direction=desc&per_page=100&affiliation=owner,collaborator,organization_member';
  await assertSafeExternalUrl(apiUrl);
  const { response } = await safeFetch(
    apiUrl,
    {
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${token}`,
        'User-Agent': 'CodeCherry-Security-Auditor/2.0',
      },
    },
    { timeoutMs: 9000, maxRedirects: 2, maxBodyBytes: 4_000_000 },
  );

  if (response.status === 401) {
    throw new Error('GITHUB_TOKEN_EXPIRED');
  }
  if (!response.ok) {
    throw new Error(`GitHub repositories request failed (HTTP ${response.status}).`);
  }

  const raw = (await response.json()) as Array<{
    id: number;
    name: string;
    full_name: string;
    private: boolean;
    default_branch?: string;
    language?: string | null;
    description?: string | null;
    updated_at?: string;
    html_url: string;
    owner?: { login?: string };
  }>;

  return (Array.isArray(raw) ? raw : []).map((r) => ({
    id: r.id,
    name: r.name,
    fullName: r.full_name,
    owner: r.owner?.login || r.full_name.split('/')[0] || '',
    private: Boolean(r.private),
    defaultBranch: r.default_branch || 'main',
    language: r.language ?? null,
    description: r.description ?? null,
    updatedAt: r.updated_at || new Date().toISOString(),
    htmlUrl: r.html_url,
  }));
}

export async function fetchConnectedRepoTree(params: {
  token: string;
  owner: string;
  repo: string;
  branch?: string;
}): Promise<{
  owner: string;
  repo: string;
  branch: string;
  commitSha: string;
  truncated: boolean;
  files: GitHubTreeFileItem[];
}> {
  if (!/^[A-Za-z0-9_.-]+$/.test(params.owner) || !/^[A-Za-z0-9_.-]+$/.test(params.repo)) {
    throw new Error('Invalid repository owner or name.');
  }

  const headers = {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${params.token}`,
    'User-Agent': 'CodeCherry-Security-Auditor/2.0',
  };

  let branch = params.branch?.trim() || '';
  if (!branch) {
    const metaUrl = `https://api.github.com/repos/${encodeURIComponent(params.owner)}/${encodeURIComponent(params.repo)}`;
    await assertSafeExternalUrl(metaUrl);
    const { response: metaRes } = await safeFetch(
      metaUrl,
      { headers },
      { timeoutMs: 8000, maxRedirects: 2, maxBodyBytes: 1_000_000 },
    );
    if (!metaRes.ok) {
      throw new Error(`Unable to read repository metadata (HTTP ${metaRes.status}).`);
    }
    const meta = (await metaRes.json()) as { default_branch?: string };
    branch = meta.default_branch || 'main';
  }

  const treeUrl = `https://api.github.com/repos/${encodeURIComponent(params.owner)}/${encodeURIComponent(params.repo)}/git/trees/${encodeURIComponent(branch)}?recursive=1`;
  await assertSafeExternalUrl(treeUrl);
  const { response: treeRes } = await safeFetch(
    treeUrl,
    { headers },
    { timeoutMs: 9000, maxRedirects: 2, maxBodyBytes: 4_500_000 },
  );

  if (!treeRes.ok) {
    throw new Error(`Unable to load file tree for branch "${branch}" (HTTP ${treeRes.status}).`);
  }

  const treeJson = (await treeRes.json()) as {
    sha?: string;
    truncated?: boolean;
    tree?: Array<{ path?: string; type?: string; size?: number }>;
  };

  const files: GitHubTreeFileItem[] = [];
  for (const entry of treeJson.tree ?? []) {
    if (entry.type !== 'blob' || !entry.path) continue;
    const rel = entry.path.replace(/\\/g, '/').replace(/^\/+/, '');
    if (SKIP_TREE_DIR_RE.test(rel)) continue;
    if (LOCKFILE_TREE_RE.test(rel)) continue;
    if (BINARY_TREE_EXT_RE.test(rel)) continue;
    if ((entry.size ?? 0) > 250_000) continue;

    const slashIdx = rel.lastIndexOf('/');
    const folder = slashIdx > 0 ? rel.slice(0, slashIdx) : '(root)';
    files.push({
      path: rel,
      folder,
      size: entry.size ?? 0,
    });
    if (files.length >= 600) break;
  }

  return {
    owner: params.owner,
    repo: params.repo,
    branch,
    commitSha: treeJson.sha || branch,
    truncated: Boolean(treeJson.truncated),
    files,
  };
}
