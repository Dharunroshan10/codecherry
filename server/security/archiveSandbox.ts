import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import JSZip from 'jszip';

export const SANDBOX_MAX_FILES = 3_000;
export const SANDBOX_MAX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024; // 50 MB
export const SANDBOX_MAX_SINGLE_FILE_BYTES = 512 * 1024; // 500 KB
export const SANDBOX_MAX_COMPRESSION_RATIO = 100;

export class ArchiveSecurityError extends Error {
  statusCode = 400;
  constructor(message: string) {
    super(message);
    this.name = 'ArchiveSecurityError';
  }
}

export async function createEphemeralSandbox(prefix = 'codewhale-sandbox-'): Promise<string> {
  const dir = path.join(os.tmpdir(), `${prefix}${crypto.randomUUID()}`);
  await fs.mkdir(dir, { recursive: true });
  return dir;
}

export async function cleanupSandbox(dir: string | null | undefined): Promise<void> {
  if (!dir) return;
  const resolved = path.resolve(dir);
  const tmpRoot = path.resolve(os.tmpdir());
  // Safety check: only delete paths inside OS tmpdir with our prefix
  if (!resolved.startsWith(tmpRoot) || (!path.basename(resolved).startsWith('codewhale-') && !path.basename(resolved).startsWith('secondread-'))) {
    return;
  }
  await fs.rm(resolved, { recursive: true, force: true }).catch(() => undefined);
}

function sanitizeZipEntryPath(rawPath: string): string {
  // Reject null bytes, drive letters, leading slashes, backslashes traversing up
  if (rawPath.includes('\0')) {
    throw new ArchiveSecurityError(`Archive entry contains null byte: ${rawPath}`);
  }
  const normalized = rawPath.replace(/\\/g, '/');
  if (normalized.startsWith('/') || /^[a-zA-Z]:/.test(normalized)) {
    throw new ArchiveSecurityError(`Archive entry uses absolute path: ${rawPath}`);
  }
  const parts = normalized.split('/');
  if (parts.some((p) => p === '..')) {
    throw new ArchiveSecurityError(`Archive entry attempts path traversal (zip-slip): ${rawPath}`);
  }
  return parts.filter((p) => p !== '' && p !== '.').join('/');
}

export interface ExtractResult {
  sandboxDir: string;
  extractedFiles: number;
  skippedOversized: number;
  totalBytes: number;
  rootLabel: string;
}

export async function extractZipSafely(
  zipBuffer: Buffer,
  options?: { maxFiles?: number; maxUncompressedBytes?: number },
): Promise<ExtractResult> {
  const maxFiles = options?.maxFiles ?? SANDBOX_MAX_FILES;
  const maxBytes = options?.maxUncompressedBytes ?? SANDBOX_MAX_UNCOMPRESSED_BYTES;

  if (zipBuffer.length === 0) {
    throw new ArchiveSecurityError('Uploaded zip archive is empty.');
  }

  let zip: JSZip;
  try {
    zip = await JSZip.loadAsync(zipBuffer, { checkCRC32: false });
  } catch {
    throw new ArchiveSecurityError('Invalid or corrupted zip archive.');
  }

  // Raw central-directory scan for zip-slip entries (since JSZip normalizes `../../` away!)
  const rawAscii = zipBuffer.toString('latin1');
  if (/(?:\.\.[/\\]|[/\\]\.\.)/.test(rawAscii)) {
    throw new ArchiveSecurityError('Archive entry attempts path traversal (zip-slip).');
  }

  const sandboxDir = await createEphemeralSandbox('codewhale-zip-');
  const resolvedRoot = path.resolve(sandboxDir);

  let extractedFiles = 0;
  let skippedOversized = 0;
  let totalBytes = 0;
  const topSegments = new Set<string>();

  try {
    const entries = Object.values(zip.files);
    for (const entry of entries) {
      if (entry.dir) continue;

      const safeRel = sanitizeZipEntryPath(entry.name);
      if (!safeRel) continue;

      // Reject symlinks if unixExternalPermissions mark S_IFLNK (0o120000)
      const unixMode = (entry as unknown as { unixPermissions?: number | null }).unixPermissions;
      if (typeof unixMode === 'number' && (unixMode & 0o170000) === 0o120000) {
        throw new ArchiveSecurityError(`Archive entry is a symlink (disallowed): ${entry.name}`);
      }

      if (extractedFiles >= maxFiles) {
        throw new ArchiveSecurityError(`Archive exceeds maximum file limit (${maxFiles}).`);
      }

      const targetPath = path.resolve(resolvedRoot, safeRel);
      if (!targetPath.startsWith(resolvedRoot + path.sep)) {
        throw new ArchiveSecurityError(`Resolved path escapes sandbox: ${entry.name}`);
      }

      // Check declared uncompressed size before decompressing when available
      const dataMeta = (entry as unknown as { _data?: { uncompressedSize?: number; compressedSize?: number } })._data;
      const declaredUncompressed = dataMeta?.uncompressedSize ?? 0;
      const declaredCompressed = Math.max(1, dataMeta?.compressedSize ?? 1);
      if (declaredUncompressed > 1024 * 1024 && declaredUncompressed / declaredCompressed > SANDBOX_MAX_COMPRESSION_RATIO) {
        throw new ArchiveSecurityError(`Potential zip-bomb detected in entry: ${entry.name}`);
      }

      const content = await entry.async('nodebuffer');
      if (content.length > SANDBOX_MAX_SINGLE_FILE_BYTES) {
        skippedOversized++;
        continue;
      }

      totalBytes += content.length;
      if (totalBytes > maxBytes) {
        throw new ArchiveSecurityError(
          `Archive exceeds maximum uncompressed quota (${Math.round(maxBytes / 1024 / 1024)} MB).`,
        );
      }

      if (content.length > 64 * 1024 && content.length / declaredCompressed > SANDBOX_MAX_COMPRESSION_RATIO * 2) {
        throw new ArchiveSecurityError(`Compression ratio limit exceeded in entry: ${entry.name}`);
      }

      await fs.mkdir(path.dirname(targetPath), { recursive: true });
      await fs.writeFile(targetPath, content);
      extractedFiles++;

      const firstSeg = safeRel.split('/')[0];
      if (firstSeg) topSegments.add(firstSeg);
    }

    const rootLabel = topSegments.size === 1 ? [...topSegments][0] : 'Uploaded archive';
    return { sandboxDir, extractedFiles, skippedOversized, totalBytes, rootLabel };
  } catch (err) {
    await cleanupSandbox(sandboxDir);
    throw err;
  }
}
