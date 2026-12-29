import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import JSZip from 'jszip';

export const SANDBOX_MAX_ZIP_BYTES = 25 * 1024 * 1024; // 25 MB uploaded zip cap
export const SANDBOX_MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024; // 100 MB total uncompressed cap
export const SANDBOX_MAX_SINGLE_FILE_BYTES = 2 * 1024 * 1024; // 2 MB single file cap
export const SANDBOX_MAX_FILES = 3_000;
export const SANDBOX_MAX_COMPRESSION_RATIO = 100;

export class ArchiveSecurityError extends Error {
  public readonly statusCode = 400;
  public readonly code = 'ARCHIVE_SECURITY_ERROR';
  constructor(message: string) {
    super(message);
    this.name = 'ArchiveSecurityError';
  }
}

export async function createEphemeralSandbox(prefix = 'codecherry-sandbox-'): Promise<string> {
  const dir = path.join(os.tmpdir(), `${prefix}${crypto.randomUUID()}`);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  return dir;
}

export async function cleanupSandbox(dir: string | null | undefined): Promise<void> {
  if (!dir) return;
  const resolved = path.resolve(dir);
  const tmpRoot = path.resolve(os.tmpdir());
  // Only delete temp directories created under os.tmpdir() with our explicit prefix
  if (
    !resolved.startsWith(tmpRoot) ||
    (!path.basename(resolved).startsWith('codecherry-') && !path.basename(resolved).startsWith('codewhale-') && !path.basename(resolved).startsWith('secondread-'))
  ) {
    return;
  }
  await fs.rm(resolved, { recursive: true, force: true }).catch(() => undefined);
}

function sanitizeZipEntryPath(rawPath: string): string {
  if (rawPath.includes('\0')) {
    throw new ArchiveSecurityError('Archive entry contains null byte.');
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

function assertSafeUnixAndDosAttributes(entry: JSZip.JSZipObject): void {
  const unixMode = (entry as unknown as { unixPermissions?: number | null }).unixPermissions;
  if (typeof unixMode === 'number' && unixMode !== 0) {
    const fileType = unixMode & 0o170000;
    // Allow regular files (0o100000) or unset file-type bits (0); block symlinks (0o120000), FIFOs (0o010000), devices, sockets
    if (fileType !== 0 && fileType !== 0o100000) {
      throw new ArchiveSecurityError(`Archive entry uses disallowed special file mode: ${entry.name}`);
    }
  }
  const dosAttrs = (entry as unknown as { dosPermissions?: number | null }).dosPermissions;
  // Windows/DOS FILE_ATTRIBUTE_REPARSE_POINT (0x0400) indicates symlink/junction
  if (typeof dosAttrs === 'number' && (dosAttrs & 0x0400) !== 0) {
    throw new ArchiveSecurityError(`Archive entry is a reparse-point/symlink: ${entry.name}`);
  }
}

/** Streaming decompression enforcing single-file, total-uncompressed, and real 100:1 ratio caps without trusting zip headers. */
async function readEntryStreamWithCaps(
  entry: JSZip.JSZipObject,
  compressedSize: number,
  maxSingleBytes: number,
  totalBytesSoFar: number,
  maxTotalBytes: number,
): Promise<Buffer> {
  const stream = entry.nodeStream('nodebuffer');
  const chunks: Buffer[] = [];
  let entryBytes = 0;

  return new Promise<Buffer>((resolve, reject) => {
    let failed = false;
    const abort = (err: Error) => {
      if (failed) return;
      failed = true;
      (stream as unknown as { destroy?: () => void }).destroy?.();
      reject(err);
    };

    stream.on('data', (chunk: Buffer) => {
      entryBytes += chunk.length;
      if (entryBytes > maxSingleBytes) {
        abort(
          new ArchiveSecurityError(
            `Archive entry "${entry.name}" exceeds single-file cap (${Math.round(maxSingleBytes / 1024 / 1024)} MB).`,
          ),
        );
        return;
      }
      if (totalBytesSoFar + entryBytes > maxTotalBytes) {
        abort(
          new ArchiveSecurityError(
            `Archive exceeds total uncompressed cap (${Math.round(maxTotalBytes / 1024 / 1024)} MB).`,
          ),
        );
        return;
      }
      if (entryBytes > 64 * 1024 && entryBytes / Math.max(1, compressedSize) > SANDBOX_MAX_COMPRESSION_RATIO) {
        abort(new ArchiveSecurityError(`Archive compression ratio exceeds ${SANDBOX_MAX_COMPRESSION_RATIO}:1 in "${entry.name}".`));
        return;
      }
      chunks.push(chunk);
    });

    stream.on('error', (err) => abort(new ArchiveSecurityError(err instanceof Error ? err.message : 'Zip stream failed.')));
    stream.on('end', () => {
      if (!failed) resolve(Buffer.concat(chunks));
    });
  });
}

export interface ExtractResult {
  sandboxDir: string;
  extractedFiles: number;
  skippedOversized: number;
  totalBytes: number;
  rootLabel: string;
}

export async function safeExtractZip(
  zipBufferOrPath: Buffer | string,
  jobId: string = crypto.randomUUID(),
  options?: {
    maxZipBytes?: number;
    maxFiles?: number;
    maxSingleFileBytes?: number;
    maxUncompressedBytes?: number;
  },
): Promise<ExtractResult> {
  const maxZipBytes = options?.maxZipBytes ?? SANDBOX_MAX_ZIP_BYTES;
  const maxFiles = options?.maxFiles ?? SANDBOX_MAX_FILES;
  const maxSingleBytes = options?.maxSingleFileBytes ?? SANDBOX_MAX_SINGLE_FILE_BYTES;
  const maxTotalBytes = options?.maxUncompressedBytes ?? SANDBOX_MAX_UNCOMPRESSED_BYTES;

  let zipBuffer: Buffer;
  if (typeof zipBufferOrPath === 'string') {
    const stat = await fs.stat(zipBufferOrPath);
    if (stat.size > maxZipBytes) {
      throw new ArchiveSecurityError(
        `Uploaded zip archive exceeds ${Math.round(maxZipBytes / 1024 / 1024)} MB limit.`,
      );
    }
    zipBuffer = await fs.readFile(zipBufferOrPath);
  } else {
    zipBuffer = zipBufferOrPath;
  }

  if (zipBuffer.length === 0) {
    throw new ArchiveSecurityError('Uploaded zip archive is empty.');
  }
  if (zipBuffer.length > maxZipBytes) {
    throw new ArchiveSecurityError(
      `Uploaded zip archive exceeds ${Math.round(maxZipBytes / 1024 / 1024)} MB limit.`,
    );
  }

  // Raw central-directory / header scan before JSZip normalizes traversal sequences like `../../`
  const rawAscii = zipBuffer.toString('latin1');
  if (/(?:\.\.[/\\]|[/\\]\.\.)/.test(rawAscii)) {
    throw new ArchiveSecurityError('Archive entry attempts path traversal (zip-slip).');
  }

  let zip: JSZip;
  try {
    zip = await JSZip.loadAsync(zipBuffer, { checkCRC32: false });
  } catch {
    throw new ArchiveSecurityError('Invalid or corrupted zip archive.');
  }

  const safeJob = jobId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 36) || crypto.randomUUID();
  const destDir = path.join(os.tmpdir(), `codecherry-zip-${safeJob}-${crypto.randomUUID().slice(0, 8)}`);
  await fs.mkdir(destDir, { recursive: true, mode: 0o700 });
  const resolvedRoot = path.resolve(destDir);

  let extractedFiles = 0;
  let totalBytes = 0;
  const topSegments = new Set<string>();

  try {
    const entries = Object.values(zip.files);
    for (const entry of entries) {
      if (entry.dir) continue;

      assertSafeUnixAndDosAttributes(entry);
      const safeRel = sanitizeZipEntryPath(entry.name);
      if (!safeRel) continue;

      if (extractedFiles >= maxFiles) {
        throw new ArchiveSecurityError(`Archive exceeds maximum file count (${maxFiles}).`);
      }

      const targetPath = path.resolve(resolvedRoot, safeRel);
      if (!targetPath.startsWith(resolvedRoot + path.sep)) {
        throw new ArchiveSecurityError(`Resolved path escapes sandbox: ${entry.name}`);
      }

      const dataMeta = (entry as unknown as { _data?: { compressedSize?: number } })._data;
      const compressedSize = Math.max(1, dataMeta?.compressedSize ?? 1);

      const content = await readEntryStreamWithCaps(
        entry,
        compressedSize,
        maxSingleBytes,
        totalBytes,
        maxTotalBytes,
      );
      totalBytes += content.length;

      await fs.mkdir(path.dirname(targetPath), { recursive: true, mode: 0o700 });
      await fs.writeFile(targetPath, content, { mode: 0o600 });
      await fs.chmod(targetPath, 0o600).catch(() => undefined);
      extractedFiles++;

      const firstSeg = safeRel.split('/')[0];
      if (firstSeg) topSegments.add(firstSeg);
    }

    const rootLabel = topSegments.size === 1 ? [...topSegments][0] : 'Uploaded archive';
    return {
      sandboxDir: destDir,
      extractedFiles,
      skippedOversized: 0,
      totalBytes,
      rootLabel,
    };
  } catch (err) {
    await cleanupSandbox(destDir);
    throw err;
  }
}

/** Runs an operation over a safely extracted zip and guarantees cleanup inside `try / finally`. */
export async function withSafeZipSandbox<T>(
  zipBufferOrPath: Buffer | string,
  jobId: string,
  fn: (result: ExtractResult) => Promise<T>,
): Promise<T> {
  const result = await safeExtractZip(zipBufferOrPath, jobId);
  try {
    return await fn(result);
  } finally {
    await cleanupSandbox(result.sandboxDir);
  }
}

export async function extractZipSafely(
  zipBuffer: Buffer,
  options?: { maxFiles?: number; maxUncompressedBytes?: number },
): Promise<ExtractResult> {
  return safeExtractZip(zipBuffer, crypto.randomUUID(), options);
}
