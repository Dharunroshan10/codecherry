import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import type { LoadedRepoRules } from '../types.ts';

const RULE_FILES = ['AGENTS.md', 'CLAUDE.md', '.auditrules.yaml', '.auditrules.yml'];

/**
 * FEATURE 4: Deterministic suppression hash combining `file + ruleId + symbolSignature`
 * so "Dismiss & Learn" persists across line-number shifts and future commits!
 */
export function computeSuppressionHash(params: {
  file: string;
  ruleId: string;
  symbolSignature?: string;
}): string {
  const normFile = params.file.replace(/\\/g, '/').trim().toLowerCase();
  const normRule = params.ruleId.trim().toLowerCase();
  const normSig = (params.symbolSignature || '').trim().replace(/\s+/g, ' ').slice(0, 120).toLowerCase();
  return crypto
    .createHash('sha256')
    .update(`${normFile}::${normRule}::${normSig}`)
    .digest('hex')
    .slice(0, 28);
}

/**
 * Automatically reads `AGENTS.md`, `CLAUDE.md`, or `.auditrules.yaml` in the repo root (if present)
 * and extracts ignored rule IDs, ignored path prefixes, and architectural guidance lines.
 */
export async function loadRepoRules(workspaceDir: string | null | undefined): Promise<LoadedRepoRules> {
  const result: LoadedRepoRules = {
    sources: [],
    ignoredRuleIds: new Set<string>(),
    ignoredPathPrefixes: [],
    customGuidance: [],
  };
  if (!workspaceDir) return result;

  for (const fileName of RULE_FILES) {
    const fullPath = path.join(workspaceDir, fileName);
    let content: string;
    try {
      const stat = await fs.stat(fullPath);
      if (!stat.isFile() || stat.size > 128 * 1024) continue;
      content = await fs.readFile(fullPath, 'utf8');
    } catch {
      continue;
    }

    result.sources.push(fileName);
    const lines = content.split(/\r?\n/);

    if (fileName.endsWith('.yaml') || fileName.endsWith('.yml')) {
      let section: 'none' | 'ignore_rules' | 'ignore_paths' | 'guidance' = 'none';
      for (const raw of lines) {
        const line = raw.trim();
        if (!line || line.startsWith('#')) continue;
        if (/^ignore_rules\s*:/i.test(line)) {
          section = 'ignore_rules';
          continue;
        }
        if (/^ignore_paths\s*:/i.test(line)) {
          section = 'ignore_paths';
          continue;
        }
        if (/^(?:rules|guidance|notes|invariants)\s*:/i.test(line)) {
          section = 'guidance';
          continue;
        }
        if (/^[a-z0-9_]+\s*:/i.test(line)) {
          section = 'none';
          continue;
        }
        const itemMatch = line.match(/^-\s*['"]?([^'"]+)['"]?$/);
        if (itemMatch) {
          const val = itemMatch[1].trim();
          if (section === 'ignore_rules') result.ignoredRuleIds.add(val.toLowerCase());
          else if (section === 'ignore_paths') result.ignoredPathPrefixes.push(val.replace(/\\/g, '/'));
          else if (section === 'guidance' && result.customGuidance.length < 12) result.customGuidance.push(val);
        }
      }
    } else {
      // Markdown (AGENTS.md / CLAUDE.md): extract concise bullet directives mentioning security/auth/db/api/audit
      for (const raw of lines) {
        const line = raw.trim();
        if (!line.startsWith('-') && !line.startsWith('*')) continue;
        const clean = line.replace(/^[-*]\s+/, '').trim();
        if (clean.length >= 12 && clean.length <= 200 && result.customGuidance.length < 12) {
          result.customGuidance.push(`[${fileName}] ${clean}`);
        }
        const ignoreDirective = clean.match(/audit-ignore:\s*([a-z0-9_,-]+)/i);
        if (ignoreDirective) {
          for (const id of ignoreDirective[1].split(',')) {
            if (id.trim()) result.ignoredRuleIds.add(id.trim().toLowerCase());
          }
        }
      }
    }
  }

  return result;
}
