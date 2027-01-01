import path from 'node:path';
import type { ManifestFile } from '../types.ts';

export function classifyManifestKind(p: string): ManifestFile['kind'] | null {
  const base = path.posix.basename(p).toLowerCase();
  if (base === 'package.json') return 'package.json';
  if (base === 'requirements.txt') return 'requirements.txt';
  if (base === 'pyproject.toml') return 'pyproject.toml';
  return null;
}

export function detectLanguage(filePath: string): string {
  const lower = filePath.toLowerCase();
  const base = path.posix.basename(lower);
  if (base === 'dockerfile' || base.startsWith('dockerfile.')) return 'dockerfile';
  if (base === '.env' || base.startsWith('.env.')) return 'dotenv';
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
    case '.go':
      return 'go';
    case '.rs':
      return 'rust';
    case '.java':
      return 'java';
    case '.rb':
      return 'ruby';
    case '.php':
      return 'php';
    case '.json':
      return 'json';
    case '.yaml':
    case '.yml':
      return 'yaml';
    case '.toml':
      return 'toml';
    case '.html':
    case '.htm':
      return 'html';
    case '.css':
    case '.scss':
      return 'css';
    case '.md':
      return 'markdown';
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
