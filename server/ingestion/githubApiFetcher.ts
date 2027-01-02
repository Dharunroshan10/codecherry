import crypto from 'node:crypto';
import { assertSafeExternalUrl, safeFetch } from '../security/ssrfGuard.ts';
import { classifyManifestKind, detectLanguage } from './fileMetadata.ts';
import type { CollectedFile, ManifestFile, SkippedBreakdown } from '../types.ts';

export interface ParsedGitHubRepo {
  owner: string;
  repo: string;
  ref?: string;
}

export interface GitHubApiFetchResult {
  repoId: string;
  commitSha: string;
  branch: string;
  sourceLabel: string;
  files: CollectedFile[];
  manifests: ManifestFile[];
  fileTree: string[];
  skipped: SkippedBreakdown;
  isPartial: boolean;
  tokenRejected?: boolean;
}

const SKIP_DIR_RE =
  /(^|\/)(node_modules|\.git|dist|build|\.next|\.nuxt|out|coverage|vendor|__pycache__|\.venv|venv|\.turbo|\.vercel|\.cache)(\/|$)/i;

const BINARY_EXT_RE =
  /\.(png|jpe?g|gif|webp|avif|ico|svg|pdf|zip|tar|gz|tgz|rar|7z|woff2?|ttf|eot|otf|mp[34]|wav|webm|mov|avi|exe|dll|so|dylib|bin|class|jar|wasm|sqlite3?|db|pyc|pyo|map)$/i;

const LOCKFILE_RE =
  /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|composer\.lock|Cargo\.lock|poetry\.lock|Gemfile\.lock|Pipfile\.lock)$/i;

const SCANNABLE_EXT_RE =
  /\.(ts|tsx|js|jsx|mjs|cjs|mts|cts|py|rb|go|rs|java|kt|cs|php|sql|prisma|graphql|gql|json|toml|ya?ml|xml|html|htm|css|scss|vue|svelte|astro|sh|bash|md|txt)$/i;

const MANIFEST_RE =
  /(^|\/)(package\.json|requirements\.txt|pyproject\.toml)$/i;

export function parseGitHubRepoUrl(rawUrl: string): ParsedGitHubRepo | null {
  const trimmed = rawUrl.trim();
  const normalized = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(normalized);
  } catch {
    return null;
  }
  const host = parsed.hostname.toLowerCase();
  if (host !== 'github.com' && host !== 'www.github.com') return null;

  const segments = parsed.pathname.split('/').filter(Boolean);
  if (segments.length < 2) return null;
  const owner = segments[0];
  const repo = segments[1].replace(/\.git$/i, '');
  if (!/^[A-Za-z0-9_.-]+$/.test(owner) || !/^[A-Za-z0-9_.-]+$/.test(repo)) return null;

  let ref: string | undefined;
  if (segments[2] === 'tree' && segments[3]) {
    ref = decodeURIComponent(segments[3]);
  }
  return { owner, repo, ref };
}

function isScannableCodePath(p: string): boolean {
  if (/(^|\/)\.env(\.|$)/i.test(p)) return true;
  if (/(^|\/)(Dockerfile|Makefile|Procfile|AGENTS\.md|CLAUDE\.md)$/i.test(p)) return true;
  return SCANNABLE_EXT_RE.test(p);
}

function filePriorityScore(p: string): number {
  const lower = p.toLowerCase();
  let score = 0;
  if (MANIFEST_RE.test(lower)) score += 100;
  if (lower === 'readme.md' || lower === 'agents.md' || lower === 'claude.md' || lower === 'vercel.json' || lower === 'next.config.ts' || lower === 'next.config.js' || lower === 'next.config.mjs' || lower === 'vite.config.ts') score += 90;
  if (lower.endsWith('.sql') || lower.includes('schema') || lower.includes('migration') || lower.includes('prisma')) score += 88;
  if (/(auth|login|oauth|session|jwt|middleware|security|webhook|stripe|payment|billing|razorpay|cors|ssrf|rls|permission|admin|secret|crypto)/i.test(lower)) score += 85;
  if (/(^|\/)(api|server|routes?|controllers?|services?|functions?|supabase|backend|handlers?|lib)\//i.test(lower)) score += 70;
  if (/(^|\/)(app|pages|src)\//i.test(lower)) score += 50;
  if (/(^|\/)(index|main|app|server|layout|route)\.(ts|tsx|js|jsx|py|go)$/i.test(lower)) score += 45;
  if (lower.endsWith('.env') || lower.includes('.env.')) score += 92;
  if (/\.(css|scss|md|txt)$/i.test(lower) && score < 50) score -= 20;
  if (/__tests__|\.(test|spec)\./i.test(lower)) score -= 35;
  // Slightly prefer shallower entry files over deeply nested helpers
  const depth = lower.split('/').length;
  score -= Math.min(12, depth);
  return score;
}

function buildGitHubHeaders(explicitToken?: string | null, skipEnvToken = false): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'CodeCherry-Security-Auditor/2.0',
  };
  const token = explicitToken?.trim() || (skipEnvToken ? '' : process.env.GITHUB_TOKEN?.trim() || '');
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

/**
 * Fetches a public or OAuth-authorized private GitHub repository's file tree and
 * highest-signal (or user-selected) source files via GitHub REST API.
 * Automatically retries unauthenticated if a stored/env token returns HTTP 401/Bad credentials
 * so public repositories still scan cleanly.
 */
export async function fetchPublicGitHubRepoViaApi(params: {
  repoUrl: string;
  gitRef?: string;
  githubToken?: string | null;
  selectedPaths?: string[];
  maxFiles?: number;
  maxTotalBytes?: number;
  fetchFn?: typeof safeFetch;
}): Promise<GitHubApiFetchResult> {
  const fetcher = params.fetchFn ?? safeFetch;
  const parsed = parseGitHubRepoUrl(params.repoUrl);
  if (!parsed) {
    throw new Error('Invalid GitHub repository URL. Expected https://github.com/owner/repo.');
  }

  const maxFiles = Math.max(10, Math.min(120, params.maxFiles ?? 90));
  const maxTotalBytes = params.maxTotalBytes ?? 2_200_000;
  const maxSingleFileBytes = 250_000;

  const hadExplicitToken = Boolean(params.githubToken?.trim());
  const unauthHeaders = buildGitHubHeaders(null, true);
  let activeHeaders = buildGitHubHeaders(params.githubToken);
  let hasAuthToken = Boolean(activeHeaders.Authorization);
  let tokenRejected = false;

  const repoApiUrl = `https://api.github.com/repos/${encodeURIComponent(parsed.owner)}/${encodeURIComponent(parsed.repo)}`;
  if (!params.fetchFn) await assertSafeExternalUrl(repoApiUrl);
  let { response: repoRes } = await fetcher(
    repoApiUrl,
    { headers: activeHeaders },
    { timeoutMs: 8000, maxRedirects: 2, maxBodyBytes: 1_000_000 },
  );

  // If a stale/revoked OAuth or env GITHUB_TOKEN yields 401, retry unauthenticated cleanly for public repos
  if (hasAuthToken && repoRes.status === 401) {
    tokenRejected = true;
    activeHeaders = unauthHeaders;
    hasAuthToken = false;
    ({ response: repoRes } = await fetcher(
      repoApiUrl,
      { headers: activeHeaders },
      { timeoutMs: 8000, maxRedirects: 2, maxBodyBytes: 1_000_000 },
    ));
  }

  if (repoRes.status === 404) {
    if (tokenRejected && hadExplicitToken) {
      throw new Error(
        `GITHUB_TOKEN_EXPIRED: Your GitHub authorization expired. Reconnect GitHub in the sidebar to access private repo ${parsed.owner}/${parsed.repo}.`,
      );
    }
    throw new Error(
      `Repository ${parsed.owner}/${parsed.repo} not found or requires GitHub authorization.`,
    );
  }
  if (repoRes.status === 403 || repoRes.status === 429) {
    throw new Error('GitHub API rate limit reached. Connect your GitHub account for 5,000 req/hr quota.');
  }
  if (!repoRes.ok) {
    throw new Error(`GitHub API returned HTTP ${repoRes.status} for ${parsed.owner}/${parsed.repo}.`);
  }

  const repoMeta = (await repoRes.json()) as {
    default_branch?: string;
    full_name?: string;
    private?: boolean;
  };
  const branch = params.gitRef?.trim() || parsed.ref || repoMeta.default_branch || 'main';

  const treeApiUrl = `${repoApiUrl}/git/trees/${encodeURIComponent(branch)}?recursive=1`;
  let { response: treeRes } = await fetcher(
    treeApiUrl,
    { headers: activeHeaders },
    { timeoutMs: 9000, maxRedirects: 2, maxBodyBytes: 4_500_000 },
  );

  if (hasAuthToken && treeRes.status === 401) {
    tokenRejected = true;
    activeHeaders = unauthHeaders;
    hasAuthToken = false;
    ({ response: treeRes } = await fetcher(
      treeApiUrl,
      { headers: activeHeaders },
      { timeoutMs: 9000, maxRedirects: 2, maxBodyBytes: 4_500_000 },
    ));
  }

  if (treeRes.status === 404 && tokenRejected && hadExplicitToken) {
    throw new Error(
      `GITHUB_TOKEN_EXPIRED: Your GitHub authorization expired. Reconnect GitHub in the sidebar to access ${parsed.owner}/${parsed.repo}.`,
    );
  }
  if (!treeRes.ok) {
    throw new Error(`Unable to read repository file tree on branch "${branch}" (HTTP ${treeRes.status}).`);
  }

  const treeData = (await treeRes.json()) as {
    sha?: string;
    truncated?: boolean;
    tree?: Array<{ path?: string; type?: string; size?: number }>;
  };

  const rawEntries = treeData.tree ?? [];
  const skipped: SkippedBreakdown = {
    gitignore: 0,
    lockfile: 0,
    vendored: 0,
    binary: 0,
    minified: 0,
    oversized: 0,
    capExceeded: 0,
  };

  const fileTree: string[] = [];
  const candidates: Array<{ path: string; size: number; priority: number }> = [];

  const selectedSet =
    params.selectedPaths && params.selectedPaths.length > 0
      ? new Set(params.selectedPaths.map((p) => p.replace(/\\/g, '/').replace(/^\/+/, '')))
      : null;

  for (const item of rawEntries) {
    if (item.type !== 'blob' || !item.path) continue;
    const rel = item.path.replace(/\\/g, '/').replace(/^\/+/, '');
    if (SKIP_DIR_RE.test(rel)) {
      skipped.vendored++;
      continue;
    }

    if (fileTree.length < 400) {
      fileTree.push(rel);
    }

    if (LOCKFILE_RE.test(rel)) {
      skipped.lockfile++;
      continue;
    }
    if (BINARY_EXT_RE.test(rel)) {
      skipped.binary++;
      continue;
    }
    if (/\.min\.(js|css)$/i.test(rel)) {
      skipped.minified++;
      continue;
    }
    if (!selectedSet && !isScannableCodePath(rel)) {
      skipped.gitignore++;
      continue;
    }
    if (selectedSet && !selectedSet.has(rel)) {
      continue;
    }
    const size = item.size ?? 0;
    if (size > maxSingleFileBytes) {
      skipped.oversized++;
      continue;
    }

    candidates.push({
      path: rel,
      size,
      priority: filePriorityScore(rel),
    });
  }

  candidates.sort((a, b) => b.priority - a.priority || a.path.localeCompare(b.path));
  const selected = candidates.slice(0, maxFiles);
  if (candidates.length > selected.length) {
    skipped.capExceeded += candidates.length - selected.length;
  }

  const commitSha = treeData.sha?.trim() || branch;
  const files: CollectedFile[] = [];
  const manifests: ManifestFile[] = [];
  let totalBytes = 0;
  const useApiRawFetch = Boolean(hasAuthToken || repoMeta.private);

  const CONCURRENCY = 8;
  for (let i = 0; i < selected.length; i += CONCURRENCY) {
    if (totalBytes >= maxTotalBytes) {
      skipped.capExceeded += selected.length - i;
      break;
    }
    const batch = selected.slice(i, i + CONCURRENCY);
    const results = await Promise.all(
      batch.map(async (item) => {
        const encodedPath = item.path
          .split('/')
          .map((seg) => encodeURIComponent(seg))
          .join('/');
        const contentsFallbackUrl = `${repoApiUrl}/contents/${encodedPath}?ref=${encodeURIComponent(commitSha)}`;
        const rawFallbackUrl = `https://raw.githubusercontent.com/${encodeURIComponent(parsed.owner)}/${encodeURIComponent(parsed.repo)}/${encodeURIComponent(commitSha)}/${encodedPath}`;
        const fetchUrl = useApiRawFetch ? contentsFallbackUrl : rawFallbackUrl;
        const fetchHeaders: Record<string, string> = useApiRawFetch
          ? {
              ...activeHeaders,
              Accept: 'application/vnd.github.raw+json',
            }
          : { 'User-Agent': 'CodeCherry-Security-Auditor/2.0' };
        try {
          let { response } = await fetcher(
            fetchUrl,
            { headers: fetchHeaders },
            { timeoutMs: 8000, maxRedirects: 2, maxBodyBytes: maxSingleFileBytes + 8_192 },
          );
          if (useApiRawFetch && response.status === 401 && !repoMeta.private) {
            ({ response } = await fetcher(
              rawFallbackUrl,
              { headers: { 'User-Agent': 'CodeCherry-Security-Auditor/2.0' } },
              { timeoutMs: 8000, maxRedirects: 2, maxBodyBytes: maxSingleFileBytes + 8_192 },
            ));
          } else if (!useApiRawFetch && !response.ok) {
            ({ response } = await fetcher(
              contentsFallbackUrl,
              { headers: { ...unauthHeaders, Accept: 'application/vnd.github.raw+json' } },
              { timeoutMs: 8000, maxRedirects: 2, maxBodyBytes: maxSingleFileBytes + 8_192 },
            ));
          }
          if (!response.ok) return null;
          const content = await response.text();
          if (content.includes('\u0000')) return null; // binary guard
          return { path: item.path, content };
        } catch {
          if (!useApiRawFetch && !params.fetchFn) {
            try {
              const { response } = await fetcher(
                contentsFallbackUrl,
                { headers: { ...unauthHeaders, Accept: 'application/vnd.github.raw+json' } },
                { timeoutMs: 8000, maxRedirects: 2, maxBodyBytes: maxSingleFileBytes + 8_192 },
              );
              if (!response.ok) return null;
              const content = await response.text();
              if (content.includes('\u0000')) return null;
              return { path: item.path, content };
            } catch {
              return null;
            }
          }
          return null;
        }
      }),
    );

    for (const r of results) {
      if (!r) continue;
      const bytes = Buffer.byteLength(r.content, 'utf8');
      if (bytes > maxSingleFileBytes) {
        skipped.oversized++;
        continue;
      }
      if (totalBytes + bytes > maxTotalBytes && files.length > 0) {
        skipped.capExceeded++;
        continue;
      }
      totalBytes += bytes;
      const lines = r.content.split(/\r?\n/).length;
      const sha256 = crypto.createHash('sha256').update(r.content).digest('hex');
      files.push({
        path: r.path,
        content: r.content,
        sha256,
        bytes,
        lines,
        language: detectLanguage(r.path),
      });
      const manifestKind = classifyManifestKind(r.path);
      if (manifestKind) {
        manifests.push({ path: r.path, content: r.content, kind: manifestKind });
      }
    }
  }

  return {
    repoId: `github.com/${parsed.owner}/${parsed.repo}`,
    commitSha,
    branch,
    sourceLabel: repoMeta.full_name || `${parsed.owner}/${parsed.repo}`,
    files,
    manifests,
    fileTree,
    skipped,
    isPartial: Boolean(treeData.truncated || skipped.capExceeded > 0),
    tokenRejected,
  };
}
