import { MAX_FILE_BYTES, shouldScanFile } from './scanner';
import type { ScannableFile } from '../types/audit';

export interface ParsedGitHubRepo {
  owner: string;
  repo: string;
  branch?: string;
}

export function parseGitHubUrl(input: string): ParsedGitHubRepo | null {
  const cleaned = input.trim().replace(/\.git$/, '');
  const match = cleaned.match(
    /(?:https?:\/\/)?(?:www\.)?github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?:\/tree\/([^/\s?#]+))?/i,
  );
  if (!match) return null;
  return {
    owner: match[1],
    repo: match[2],
    branch: match[3],
  };
}

interface TreeEntry {
  path: string;
  type: string;
  size?: number;
}

export async function fetchPublicGitHubFiles(
  parsed: ParsedGitHubRepo,
  onProgress?: (msg: string) => void,
): Promise<{ files: ScannableFile[]; branch: string; label: string }> {
  const label = `${parsed.owner}/${parsed.repo}`;
  onProgress?.(`Connecting to ${label}...`);

  const repoRes = await fetch(
    `https://api.github.com/repos/${parsed.owner}/${parsed.repo}`,
  );
  if (repoRes.status === 404) {
    throw new Error(
      `Couldn't find public repo "${label}". If it's private, upload the folder directly from your computer instead.`,
    );
  }
  if (repoRes.status === 403) {
    throw new Error(
      'GitHub API rate limit reached from this browser. Upload the folder directly from your computer to scan instantly with no limits.',
    );
  }
  if (!repoRes.ok) {
    throw new Error(`GitHub returned HTTP ${repoRes.status} for ${label}.`);
  }

  const repoData = (await repoRes.json()) as { default_branch?: string };
  const branch = parsed.branch || repoData.default_branch || 'main';

  onProgress?.(`Reading file tree on ${branch}...`);
  const treeRes = await fetch(
    `https://api.github.com/repos/${parsed.owner}/${parsed.repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
  );
  if (!treeRes.ok) {
    throw new Error(`Couldn't read file tree for ${label} (${branch}).`);
  }

  const treeJson = (await treeRes.json()) as { tree?: TreeEntry[] };
  const candidates = (treeJson.tree ?? [])
    .filter(
      (item) =>
        item.type === 'blob' &&
        shouldScanFile(item.path) &&
        (item.size ?? 0) <= MAX_FILE_BYTES,
    )
    // Prioritize SQL migrations, auth/webhooks, env examples, and src/
    .sort((a, b) => {
      const score = (p: string) =>
        /\.sql$/i.test(p) ? 0 : /(webhook|auth|stripe|login|env|api)/i.test(p) ? 1 : /^src\//i.test(p) ? 2 : 3;
      return score(a.path) - score(b.path);
    })
    .slice(0, 35);

  const files: ScannableFile[] = [];
  for (let i = 0; i < candidates.length; i += 6) {
    const batch = candidates.slice(i, i + 6);
    onProgress?.(
      `Scanning repo files (${Math.min(i + batch.length, candidates.length)}/${candidates.length})...`,
    );
    const fetched = await Promise.all(
      batch.map(async (entry) => {
        const rawUrl = `https://raw.githubusercontent.com/${parsed.owner}/${parsed.repo}/${encodeURIComponent(branch)}/${entry.path}`;
        const res = await fetch(rawUrl);
        if (!res.ok) return null;
        const content = await res.text();
        return { path: entry.path, content };
      }),
    );
    for (const item of fetched) {
      if (item) files.push(item);
    }
  }

  return { files, branch, label: `${label} (${branch})` };
}
