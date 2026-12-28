import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { createEphemeralSandbox } from '../security/archiveSandbox.ts';
import { scrubSecrets } from '../security/logScrubber.ts';
import type { ChangedHunk } from '../types.ts';

const execFileAsync = promisify(execFile);

export interface GitWorkspaceInfo {
  workspaceDir: string;
  shouldCleanup: boolean;
  repoId: string;
  commitSha: string;
  branch: string;
  sourceLabel: string;
}

export function normalizeRepoId(repoUrlOrPath: string): string {
  const cleaned = repoUrlOrPath.trim().replace(/\.git$/i, '');
  const ghMatch = cleaned.match(/github\.com[/:]([^/\s]+)\/([^/\s?#]+)/i);
  if (ghMatch) return `${ghMatch[1]}/${ghMatch[2]}`.toLowerCase();
  const base = path.basename(cleaned.replace(/[\\/]+$/, ''));
  return base.toLowerCase() || 'local-repo';
}

export function validatePublicGitUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`Invalid repository URL: ${scrubSecrets(rawUrl)}`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('Only https:// git repository URLs are allowed.');
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.startsWith('10.') ||
    host.startsWith('192.168.') ||
    host.startsWith('169.254.')
  ) {
    throw new Error(`Blocked internal git host: ${host}`);
  }
  // Strip any embedded credentials before cloning/logging
  parsed.username = '';
  parsed.password = '';
  return parsed.toString();
}

export async function clonePublicGitRepo(params: {
  repoUrl: string;
  gitRef?: string;
  baseSha?: string;
  timeoutMs?: number;
}): Promise<GitWorkspaceInfo> {
  const safeUrl = validatePublicGitUrl(params.repoUrl);
  const repoId = normalizeRepoId(safeUrl);
  const sandboxDir = await createEphemeralSandbox('secondread-git-');
  const timeoutMs = params.timeoutMs ?? 60_000;

  try {
    const cloneArgs = ['clone', '--no-tags'];
    if (!params.baseSha) {
      cloneArgs.push('--depth', '1');
    } else {
      cloneArgs.push('--depth', '50');
    }
    if (params.gitRef && /^[A-Za-z0-9._/\-]+$/.test(params.gitRef)) {
      cloneArgs.push('--branch', params.gitRef);
    }
    cloneArgs.push(safeUrl, sandboxDir);

    await execFileAsync('git', cloneArgs, {
      timeout: timeoutMs,
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
      maxBuffer: 4 * 1024 * 1024,
    });

    const headSha = (
      await execFileAsync('git', ['-C', sandboxDir, 'rev-parse', 'HEAD'], {
        timeout: 5000,
      })
    ).stdout.trim();

    let branch = params.gitRef || 'main';
    try {
      const b = (
        await execFileAsync('git', ['-C', sandboxDir, 'rev-parse', '--abbrev-ref', 'HEAD'], {
          timeout: 5000,
        })
      ).stdout.trim();
      if (b && b !== 'HEAD') branch = b;
    } catch {
      // keep default
    }

    return {
      workspaceDir: sandboxDir,
      shouldCleanup: true,
      repoId,
      commitSha: headSha,
      branch,
      sourceLabel: `${repoId} (${branch})`,
    };
  } catch (err) {
    await fs.rm(sandboxDir, { recursive: true, force: true }).catch(() => undefined);
    const msg = err instanceof Error ? err.message : 'Git clone failed';
    throw new Error(`Failed to clone repository: ${scrubSecrets(msg)}`);
  }
}

export async function inspectLocalGitRepo(localRepoPath: string): Promise<GitWorkspaceInfo> {
  if (process.env.ALLOW_LOCAL_REPO_PATH !== 'true') {
    throw new Error('Local repository paths are disabled unless ALLOW_LOCAL_REPO_PATH=true.');
  }
  const resolved = path.resolve(localRepoPath);
  const stat = await fs.stat(resolved);
  if (!stat.isDirectory()) {
    throw new Error(`Local repository path is not a directory: ${resolved}`);
  }

  let commitSha = 'working-tree';
  let branch = 'local';
  try {
    commitSha = (
      await execFileAsync('git', ['-C', resolved, 'rev-parse', 'HEAD'], { timeout: 5000 })
    ).stdout.trim();
    const b = (
      await execFileAsync('git', ['-C', resolved, 'rev-parse', '--abbrev-ref', 'HEAD'], { timeout: 5000 })
    ).stdout.trim();
    if (b && b !== 'HEAD') branch = b;
  } catch {
    // Non-git folder fallback
    commitSha = `dir-${Date.now()}`;
  }

  const repoId = normalizeRepoId(resolved);
  return {
    workspaceDir: resolved,
    shouldCleanup: false,
    repoId,
    commitSha,
    branch,
    sourceLabel: `${path.basename(resolved)} (${branch})`,
  };
}

export function parseUnifiedDiffHunks(diffText: string): ChangedHunk[] {
  const hunks: ChangedHunk[] = [];
  const lines = diffText.split(/\r?\n/);
  let currentFile: string | null = null;
  let currentHunk: ChangedHunk | null = null;

  for (const line of lines) {
    if (line.startsWith('+++ b/')) {
      currentFile = line.slice(6).replace(/\\/g, '/').trim();
      currentHunk = null;
      continue;
    }
    if (line.startsWith('+++ /dev/null')) {
      currentFile = null;
      currentHunk = null;
      continue;
    }
    if (line.startsWith('@@ ') && currentFile) {
      const m = line.match(/@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/);
      if (m) {
        currentHunk = {
          file: currentFile,
          oldStart: Number(m[1]),
          oldLines: m[2] !== undefined ? Number(m[2]) : 1,
          newStart: Number(m[3]),
          newLines: m[4] !== undefined ? Number(m[4]) : 1,
          addedContent: '',
        };
        hunks.push(currentHunk);
      }
      continue;
    }
    if (currentHunk && line.startsWith('+') && !line.startsWith('+++')) {
      currentHunk.addedContent += `${line.slice(1)}\n`;
    }
  }

  return hunks;
}

export async function getGitDiffHunks(
  workspaceDir: string,
  baseSha: string,
  headSha: string,
): Promise<{ hunks: ChangedHunk[]; changedFiles: string[] }> {
  if (!/^[A-Za-z0-9._/\-^~]+$/.test(baseSha) || !/^[A-Za-z0-9._/\-^~]+$/.test(headSha)) {
    throw new Error('Invalid git SHA/ref format for diff.');
  }

  const { stdout } = await execFileAsync(
    'git',
    ['-C', workspaceDir, 'diff', '--unified=3', '--no-color', `${baseSha}..${headSha}`],
    { timeout: 15_000, maxBuffer: 12 * 1024 * 1024 },
  );

  const hunks = parseUnifiedDiffHunks(stdout);
  const changedFiles = [...new Set(hunks.map((h) => h.file))];
  return { hunks, changedFiles };
}
