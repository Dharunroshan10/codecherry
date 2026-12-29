import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import ignore, { type Ignore } from 'ignore';
import type { CollectedFile, ManifestFile, SkippedBreakdown } from '../types.ts';

export const MAX_FILE_BYTES = 512 * 1024; // 500 KB
export const DEFAULT_MAX_FILES = 2_500;

const VENDORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.vercel',
  '.turbo',
  'coverage',
  'vendor',
  '__pycache__',
  '.venv',
  'venv',
  'target',
  '.codecherry-data',
  '.codewhale-data',
  '.secondread-data',
  '.cache',
  'out',
]);

const LOCKFILE_NAMES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lockb',
  'bun.lock',
  'composer.lock',
  'cargo.lock',
  'poetry.lock',
  'pipfile.lock',
  'gemfile.lock',
  'go.sum',
]);

const MANIFEST_NAMES = new Map<string, ManifestFile['kind']>([
  ['package.json', 'package.json'],
  ['package-lock.json', 'package-lock.json'],
  ['pnpm-lock.yaml', 'pnpm-lock.yaml'],
  ['yarn.lock', 'yarn.lock'],
  ['requirements.txt', 'requirements.txt'],
  ['pyproject.toml', 'pyproject.toml'],
]);

const BINARY_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.ico', '.bmp', '.avif',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.pdf', '.zip', '.tar', '.gz', '.7z', '.rar', '.jar', '.war',
  '.mp4', '.mov', '.avi', '.mkv', '.webm', '.mp3', '.wav', '.ogg', '.flac',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.wasm', '.pyc', '.pyo', '.class',
  '.sqlite', '.sqlite3', '.db', '.parquet', '.feather',
]);

const SCANNABLE_EXTS = new Set([
  '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts',
  '.py', '.sql', '.json', '.toml', '.yaml', '.yml', '.ini', '.conf',
  '.env', '.go', '.rs', '.java', '.kt', '.rb', '.php', '.cs', '.swift',
  '.html', '.htm', '.css', '.scss', '.vue', '.svelte', '.astro',
  '.sh', '.bash', '.zsh', '.prisma', '.graphql', '.gql', '.tf', '.hcl',
]);

export function detectLanguage(filePath: string): string {
  const lower = filePath.toLowerCase();
  const base = path.posix.basename(lower);
  if (base === 'dockerfile' || base.startsWith('dockerfile.')) return 'dockerfile';
  if (base === '.env' || base.startsWith('.env.')) return 'env';
  const ext = path.posix.extname(lower);
  switch (ext) {
    case '.ts':
    case '.mts':
    case '.cts':
      return 'typescript';
    case '.tsx':
      return 'tsx';
    case '.js':
    case '.mjs':
    case '.cjs':
      return 'javascript';
    case '.jsx':
      return 'jsx';
    case '.py':
      return 'python';
    case '.sql':
      return 'sql';
    case '.json':
      return 'json';
    case '.yml':
    case '.yaml':
      return 'yaml';
    case '.toml':
      return 'toml';
    case '.go':
      return 'go';
    case '.rs':
      return 'rust';
    case '.java':
      return 'java';
    case '.php':
      return 'php';
    case '.rb':
      return 'ruby';
    case '.html':
    case '.htm':
      return 'html';
    case '.css':
    case '.scss':
      return 'css';
    case '.sh':
    case '.bash':
      return 'shell';
    case '.prisma':
      return 'prisma';
    case '.graphql':
    case '.gql':
      return 'graphql';
    default:
      return 'text';
  }
}

export function isScannableFileName(relPath: string): boolean {
  const base = path.posix.basename(relPath).toLowerCase();
  if (base === '.env' || base.startsWith('.env.') || base === 'dockerfile' || base.startsWith('dockerfile.')) {
    return true;
  }
  const ext = path.posix.extname(base);
  return SCANNABLE_EXTS.has(ext);
}

export function hasBinaryNullBytes(buffer: Buffer): boolean {
  const checkLen = Math.min(buffer.length, 4096);
  for (let i = 0; i < checkLen; i++) {
    if (buffer[i] === 0) return true;
  }
  return false;
}

export function sha256Text(content: string | Buffer): string {
  return crypto.createHash('sha256').update(content).digest('hex');
}

export interface CollectionResult {
  files: CollectedFile[];
  manifests: ManifestFile[];
  skipped: SkippedBreakdown;
  isPartial: boolean;
  totalBytes: number;
}

export async function collectWorkspaceFiles(
  rootDir: string,
  options?: {
    maxFiles?: number;
    maxFileBytes?: number;
    onlyPaths?: Set<string> | null;
  },
): Promise<CollectionResult> {
  const maxFiles = options?.maxFiles ?? DEFAULT_MAX_FILES;
  const maxFileBytes = options?.maxFileBytes ?? MAX_FILE_BYTES;
  const onlyPaths = options?.onlyPaths ?? null;

  const skipped: SkippedBreakdown = {
    gitignore: 0,
    lockfile: 0,
    vendored: 0,
    binary: 0,
    minified: 0,
    oversized: 0,
    capExceeded: 0,
  };

  const files: CollectedFile[] = [];
  const manifests: ManifestFile[] = [];
  let isPartial = false;
  let totalBytes = 0;

  // Stack of .gitignore matchers keyed by relative directory prefix
  interface IgnoreLayer {
    prefix: string;
    matcher: Ignore;
  }

  const rootIgnore = ignore();
  // Always load root .gitignore if present
  try {
    const content = await fs.readFile(path.join(rootDir, '.gitignore'), 'utf8');
    rootIgnore.add(content);
  } catch {
    // no root .gitignore
  }

  function isIgnored(relPosix: string, isDir: boolean, layers: IgnoreLayer[]): boolean {
    const testTarget = isDir ? `${relPosix}/` : relPosix;
    for (const layer of layers) {
      let localRel = testTarget;
      if (layer.prefix) {
        if (!testTarget.startsWith(`${layer.prefix}/`)) continue;
        localRel = testTarget.slice(layer.prefix.length + 1);
      }
      if (localRel && layer.matcher.ignores(localRel)) return true;
    }
    return false;
  }

  async function walk(absDir: string, relDirPosix: string, layers: IgnoreLayer[]): Promise<void> {
    let entries;
    try {
      entries = await fs.readdir(absDir, { withFileTypes: true });
    } catch {
      return;
    }

    // Load nested .gitignore if present (skip root since already loaded)
    let activeLayers = layers;
    if (relDirPosix) {
      try {
        const nested = await fs.readFile(path.join(absDir, '.gitignore'), 'utf8');
        const m = ignore().add(nested);
        activeLayers = [...layers, { prefix: relDirPosix, matcher: m }];
      } catch {
        // none
      }
    }

    // Sort deterministically
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;

      const name = entry.name;
      const lower = name.toLowerCase();
      const relPosix = relDirPosix ? `${relDirPosix}/${name}` : name;
      const absPath = path.join(absDir, name);

      if (entry.isDirectory()) {
        if (VENDORED_DIRS.has(lower)) {
          skipped.vendored++;
          continue;
        }
        if (isIgnored(relPosix, true, activeLayers)) {
          skipped.gitignore++;
          continue;
        }
        await walk(absPath, relPosix, activeLayers);
        continue;
      }

      if (!entry.isFile()) continue;

      // Capture dependency manifests separately for Stage 1 CVE / typosquatting checks
      const manifestKind = MANIFEST_NAMES.get(lower);
      if (manifestKind && !VENDORED_DIRS.has(lower)) {
        try {
          const stat = await fs.stat(absPath);
          if (stat.size <= 2 * 1024 * 1024) {
            const text = await fs.readFile(absPath, 'utf8');
            manifests.push({ path: relPosix, content: text, kind: manifestKind });
          }
        } catch {
          // ignore unreadable manifest
        }
      }

      if (LOCKFILE_NAMES.has(lower)) {
        skipped.lockfile++;
        continue;
      }

      if (lower.endsWith('.min.js') || lower.endsWith('.min.css') || lower.endsWith('.map')) {
        skipped.minified++;
        continue;
      }

      const ext = path.posix.extname(lower);
      if (BINARY_EXTS.has(ext)) {
        skipped.binary++;
        continue;
      }

      // Note: .env files might be listed in .gitignore; always check committed .env* if present on disk
      const isEnvFile = lower === '.env' || (lower.startsWith('.env.') && !lower.endsWith('.example') && !lower.endsWith('.sample') && !lower.endsWith('.template'));
      if (!isEnvFile && isIgnored(relPosix, false, activeLayers)) {
        skipped.gitignore++;
        continue;
      }

      if (!isScannableFileName(relPosix)) {
        continue;
      }

      if (onlyPaths && !onlyPaths.has(relPosix)) {
        continue;
      }

      let stat;
      try {
        stat = await fs.stat(absPath);
      } catch {
        continue;
      }

      if (stat.size > maxFileBytes) {
        skipped.oversized++;
        continue;
      }

      if (files.length >= maxFiles) {
        skipped.capExceeded++;
        isPartial = true;
        continue;
      }

      let buf: Buffer;
      try {
        buf = await fs.readFile(absPath);
      } catch {
        continue;
      }

      if (hasBinaryNullBytes(buf)) {
        skipped.binary++;
        continue;
      }

      const content = buf.toString('utf8');
      const lines = content.split(/\r?\n/).length;
      const sha256 = sha256Text(buf);
      totalBytes += buf.length;

      files.push({
        path: relPosix,
        content,
        sha256,
        bytes: buf.length,
        lines,
        language: detectLanguage(relPosix),
      });
    }
  }

  await walk(rootDir, '', [{ prefix: '', matcher: rootIgnore }]);

  return { files, manifests, skipped, isPartial, totalBytes };
}
