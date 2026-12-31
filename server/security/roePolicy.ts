import { z } from 'zod';
import type { CollectedFile, RoeAuditSummary } from '../types.ts';

const RoePolicySchema = z.object({
  mode: z.enum(['safe_readonly', 'authorized_deep']).default('safe_readonly'),
  allowedDomains: z.array(z.string().min(1).max(200)).max(50).default([]),
  excludedPaths: z.array(z.string().min(1).max(200)).max(100).default([]),
  maxDastPages: z.coerce.number().int().min(1).max(25).default(10),
  maxTokenBudget: z.coerce.number().int().min(500).max(16_000).default(3500),
  forbidDestructiveProbes: z.boolean().default(true),
});

export interface LoadedRoePolicy {
  source: string | null;
  mode: 'safe_readonly' | 'authorized_deep';
  allowedDomains: string[];
  excludedPaths: string[];
  maxDastPages: number;
  maxTokenBudget: number;
  forbidDestructiveProbes: boolean;
}

export function defaultRoePolicy(): LoadedRoePolicy {
  return {
    source: null,
    mode: 'safe_readonly',
    allowedDomains: [],
    excludedPaths: [],
    maxDastPages: 10,
    maxTokenBudget: 3500,
    forbidDestructiveProbes: true,
  };
}

/**
 * Loads CodeCherry Rules of Engagement from `codecherry.roe.json` or `.codecherry.yml`
 * (inspired by Decepticon's operator-approved `roe.json` scope contract).
 */
export function loadRoePolicyFromFiles(files: CollectedFile[]): LoadedRoePolicy {
  const jsonFile = files.find((f) => /(^|\/)codecherry\.roe\.json$/i.test(f.path));
  if (jsonFile) {
    try {
      const parsed = RoePolicySchema.safeParse(JSON.parse(jsonFile.content));
      if (parsed.success) {
        return { source: jsonFile.path, ...parsed.data };
      }
    } catch {
      // Malformed RoE falls back cleanly to strictest safe_readonly defaults
    }
  }

  const ymlFile = files.find((f) => /(^|\/)\.codecherry\.ya?ml$/i.test(f.path));
  if (ymlFile) {
    const modeMatch = ymlFile.content.match(/^\s*mode\s*:\s*(safe_readonly|authorized_deep)/im);
    const maxPagesMatch = ymlFile.content.match(/^\s*maxDastPages\s*:\s*(\d+)/im);
    const maxTokMatch = ymlFile.content.match(/^\s*maxTokenBudget\s*:\s*(\d+)/im);
    const excluded: string[] = [];
    const allowedDomains: string[] = [];

    let section: 'excluded' | 'domains' | null = null;
    for (const line of ymlFile.content.split(/\r?\n/)) {
      if (/^\s*excludedPaths\s*:/i.test(line)) {
        section = 'excluded';
        continue;
      }
      if (/^\s*allowedDomains\s*:/i.test(line)) {
        section = 'domains';
        continue;
      }
      if (/^\s*[a-zA-Z]/.test(line) && !/^\s*-/.test(line)) {
        section = null;
        continue;
      }
      const item = line.match(/^\s*-\s*['"]?([^'"#]+)['"]?/);
      if (item) {
        const val = item[1].trim();
        if (section === 'excluded' && val) excluded.push(val);
        if (section === 'domains' && val) allowedDomains.push(val);
      }
    }

    const parsed = RoePolicySchema.safeParse({
      mode: modeMatch?.[1] ?? 'safe_readonly',
      allowedDomains,
      excludedPaths: excluded,
      maxDastPages: maxPagesMatch ? Number(maxPagesMatch[1]) : 10,
      maxTokenBudget: maxTokMatch ? Number(maxTokMatch[1]) : 3500,
      forbidDestructiveProbes: true,
    });
    if (parsed.success) {
      return { source: ymlFile.path, ...parsed.data };
    }
  }

  return defaultRoePolicy();
}

export function isPathAllowedByRoe(filePath: string, policy: LoadedRoePolicy): boolean {
  const norm = filePath.replace(/\\/g, '/').replace(/^\/+/, '');
  for (const rawRule of policy.excludedPaths) {
    const clean = rawRule.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/\*+$/, '');
    if (!clean) continue;
    if (norm === clean || norm.startsWith(clean.endsWith('/') ? clean : `${clean}/`) || norm.startsWith(clean)) {
      return false;
    }
  }
  return true;
}

export function isUrlAllowedByRoe(rawUrl: string, policy: LoadedRoePolicy): boolean {
  if (policy.allowedDomains.length === 0) return true;
  let host: string;
  try {
    host = new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return false;
  }
  return policy.allowedDomains.some((raw) => {
    const domain = raw.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
    if (!domain) return false;
    if (domain.startsWith('*.')) {
      const suffix = domain.slice(2);
      return host === suffix || host.endsWith(`.${suffix}`);
    }
    return host === domain;
  });
}

export function summarizeRoePolicy(
  policy: LoadedRoePolicy,
  blockedActionsCount: number,
): RoeAuditSummary {
  return {
    source: policy.source,
    mode: policy.mode,
    allowedDomains: policy.allowedDomains,
    excludedPaths: policy.excludedPaths,
    maxDastPages: policy.maxDastPages,
    maxTokenBudget: policy.maxTokenBudget,
    blockedActionsCount,
  };
}
