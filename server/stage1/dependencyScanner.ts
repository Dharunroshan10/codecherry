import { safeFetch } from '../security/ssrfGuard.ts';
import { computeFindingFingerprint } from '../storage/diffEngine.ts';
import type { AuditDatabase } from '../storage/database.ts';
import type { ManifestFile, NormalizedFinding, SeverityLevel } from '../types.ts';

interface ParsedDependency {
  ecosystem: 'npm' | 'PyPI';
  name: string;
  version: string;
  rawSpec: string;
  manifestPath: string;
  line: number;
}

const POPULAR_NPM = [
  'react', 'react-dom', 'next', 'express', 'lodash', 'axios', 'typescript', 'vite',
  'tailwindcss', 'zod', 'prisma', 'mongoose', 'sequelize', 'stripe', 'dotenv', 'cors',
  'helmet', 'jsonwebtoken', 'bcrypt', 'bcryptjs', 'chalk', 'commander', 'debug',
  'eslint', 'prettier', 'jest', 'vitest', 'mocha', 'webpack', 'rollup', 'esbuild',
  'moment', 'dayjs', 'date-fns', 'uuid', 'nanoid', 'socket.io', 'graphql', 'apollo-server',
  'cheerio', 'puppeteer', 'playwright', 'sharp', 'multer', 'nodemailer', 'redis', 'ioredis',
  'bullmq', 'pg', 'mysql2', 'sqlite3', 'fastify', 'koa', 'nestjs', 'svelte', 'vue',
  'sveltekit', 'nuxt', 'remix', 'astro', 'zustand', 'redux', 'swr', 'tanstack',
  'lucide-react', 'framer-motion', 'jszip', 'ignore', 'yaml', 'toml', 'cross-env',
  'undici', 'node-fetch', 'got', 'superagent', 'passport', 'cookie-parser', 'body-parser',
];

const POPULAR_PYPI = [
  'requests', 'numpy', 'pandas', 'flask', 'django', 'fastapi', 'uvicorn', 'pydantic',
  'sqlalchemy', 'psycopg2', 'redis', 'celery', 'pytest', 'boto3', 'botocore', 'pillow',
  'scipy', 'scikit-learn', 'tensorflow', 'torch', 'transformers', 'openai', 'anthropic',
  'httpx', 'aiohttp', 'beautifulsoup4', 'lxml', 'pyyaml', 'cryptography', 'pyjwt',
  'passlib', 'jinja2', 'werkzeug', 'click', 'typer', 'dotenv', 'python-dotenv',
  'stripe', 'supabase', 'sentry-sdk', 'gunicorn', 'paramiko', 'urllib3', 'certifi',
];

function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let diag = prev[0];
    prev[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const temp = prev[j];
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      prev[j] = Math.min(prev[j] + 1, prev[j - 1] + 1, diag + cost);
      diag = temp;
    }
  }
  return prev[b.length];
}

function findTyposquatTarget(name: string, popularList: string[]): string | null {
  const lower = name.toLowerCase();
  if (lower.startsWith('@') || lower.length < 5) return null;
  if (popularList.includes(lower)) return null;
  for (const popular of popularList) {
    if (popular.length < 5) continue;
    if (Math.abs(lower.length - popular.length) > 2) continue;
    const dist = levenshtein(lower, popular);
    if (dist === 1) return popular;
    if (dist === 2 && lower.length >= 8 && lower[0] === popular[0]) return popular;
  }
  return null;
}

function parseManifests(manifests: ManifestFile[]): ParsedDependency[] {
  const deps: ParsedDependency[] = [];

  for (const m of manifests) {
    if (m.kind === 'package.json') {
      try {
        const json = JSON.parse(m.content) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        const lines = m.content.split(/\r?\n/);
        const sections: Array<[string, Record<string, string> | undefined]> = [
          ['dependencies', json.dependencies],
          ['devDependencies', json.devDependencies],
        ];
        for (const [, map] of sections) {
          if (!map) continue;
          for (const [name, rawSpec] of Object.entries(map)) {
            const lineIdx = lines.findIndex((l) => l.includes(`"${name}"`));
            const cleanVer = String(rawSpec).replace(/^[\^~>=<\s]+/, '').split(/\s+/)[0] || '';
            deps.push({
              ecosystem: 'npm',
              name,
              version: /^\d+\.\d+/.test(cleanVer) ? cleanVer : '',
              rawSpec: String(rawSpec),
              manifestPath: m.path,
              line: lineIdx >= 0 ? lineIdx + 1 : 1,
            });
          }
        }
      } catch {
        // invalid package.json
      }
    } else if (m.kind === 'package-lock.json') {
      try {
        const json = JSON.parse(m.content) as {
          packages?: Record<string, { version?: string }>;
        };
        if (json.packages) {
          for (const [pkgPath, meta] of Object.entries(json.packages)) {
            if (!pkgPath.startsWith('node_modules/') || !meta.version) continue;
            const name = pkgPath.slice('node_modules/'.length);
            if (name.includes('node_modules/')) continue;
            deps.push({
              ecosystem: 'npm',
              name,
              version: meta.version,
              rawSpec: meta.version,
              manifestPath: m.path,
              line: 1,
            });
          }
        }
      } catch {
        // invalid lockfile
      }
    } else if (m.kind === 'requirements.txt') {
      const lines = m.content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i].trim();
        if (!line || line.startsWith('#') || line.startsWith('-')) continue;
        const match = line.match(/^([A-Za-z0-9_.-]+)\s*(?:(==|>=|<=|~=|!=)\s*([0-9][A-Za-z0-9._-]*))?/);
        if (!match) continue;
        const [, name, op, ver] = match;
        deps.push({
          ecosystem: 'PyPI',
          name,
          version: op === '==' && ver ? ver : '',
          rawSpec: line,
          manifestPath: m.path,
          line: i + 1,
        });
      }
    }
  }

  return deps;
}

interface OsvVulnSummary {
  id: string;
  summary?: string;
  severity?: SeverityLevel;
}

async function queryOsvBatch(
  deps: ParsedDependency[],
  db?: AuditDatabase | null,
): Promise<{ vulnsByPkg: Map<string, OsvVulnSummary[]>; reachable: boolean }> {
  const vulnsByPkg = new Map<string, OsvVulnSummary[]>();
  const queryable = deps
    .filter((d) => d.version.length > 0)
    .filter((d, idx, arr) => arr.findIndex((x) => x.ecosystem === d.ecosystem && x.name === d.name && x.version === d.version) === idx)
    .slice(0, 150);

  if (queryable.length === 0) return { vulnsByPkg, reachable: true };

  const uncached: ParsedDependency[] = [];
  for (const dep of queryable) {
    const cacheKey = `${dep.ecosystem}:${dep.name}@${dep.version}`;
    const cached = db ? (db.getOsvCache(cacheKey) as OsvVulnSummary[] | null) : null;
    if (cached) {
      if (cached.length > 0) vulnsByPkg.set(cacheKey, cached);
    } else {
      uncached.push(dep);
    }
  }

  if (uncached.length === 0) return { vulnsByPkg, reachable: true };

  let reachable = true;
  for (let i = 0; i < uncached.length; i += 80) {
    const batch = uncached.slice(i, i + 80);
    try {
      const { response: res } = await safeFetch(
        'https://api.osv.dev/v1/querybatch',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            queries: batch.map((d) => ({
              package: { ecosystem: d.ecosystem, name: d.name },
              version: d.version,
            })),
          }),
        },
        { timeoutMs: 5000, maxRedirects: 2 },
      );
      if (!res.ok) {
        reachable = false;
        break;
      }
      const data = (await res.json()) as {
        results?: Array<{ vulns?: Array<{ id: string; modified?: string }> }>;
      };
      const results = data.results ?? [];
      for (let j = 0; j < batch.length; j++) {
        const dep = batch[j];
        const key = `${dep.ecosystem}:${dep.name}@${dep.version}`;
        const rawVulns = results[j]?.vulns ?? [];
        const summaries: OsvVulnSummary[] = rawVulns.slice(0, 3).map((v) => ({
          id: v.id,
          severity: 'HIGH',
        }));
        db?.setOsvCache(key, summaries);
        if (summaries.length > 0) vulnsByPkg.set(key, summaries);
      }
    } catch {
      reachable = false;
      break;
    }
  }

  return { vulnsByPkg, reachable };
}

export async function scanDependencies(
  manifests: ManifestFile[],
  db?: AuditDatabase | null,
): Promise<{
  findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>;
  notes: string[];
}> {
  const findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> = [];
  const notes: string[] = [];
  if (manifests.length === 0) return { findings, notes };

  const deps = parseManifests(manifests);
  const directDeps = deps.filter((d) => d.manifestPath.endsWith('package.json') || d.manifestPath.endsWith('requirements.txt'));

  // 1. Unpinned / insecure specifiers & typosquatting heuristics
  const seenHeuristic = new Set<string>();
  for (const dep of directDeps) {
    const isUnpinned =
      dep.rawSpec === '*' ||
      dep.rawSpec.toLowerCase() === 'latest' ||
      /^git\+http:\/\//i.test(dep.rawSpec);

    if (isUnpinned) {
      const key = `unpinned:${dep.manifestPath}:${dep.name}`;
      if (!seenHeuristic.has(key)) {
        seenHeuristic.add(key);
        const fingerprint = computeFindingFingerprint({
          ruleId: 'dep-unpinned-package',
          file: dep.manifestPath,
          symbol: dep.name,
          snippet: `${dep.name}:${dep.rawSpec}`,
        });
        findings.push({
          id: `s1-${fingerprint}`,
          fingerprint,
          ruleId: 'dep-unpinned-package',
          severity: 'MEDIUM',
          confidence: 0.9,
          category: 'Supply Chain',
          title: `Unpinned or insecure dependency specifier: ${dep.name} (${dep.rawSpec})`,
          summary: `Pinning "${dep.name}" to "${dep.rawSpec}" can silently pull breaking or compromised releases on the next install.`,
          file: dep.manifestPath,
          line: dep.line,
          symbol: dep.name,
          snippet: `"${dep.name}": "${dep.rawSpec}"`,
          evidence: `Manifest declares non-deterministic version specifier "${dep.rawSpec}".`,
          codeContext: [{ line: dep.line, text: `"${dep.name}": "${dep.rawSpec}"`, highlight: true }],
          sourceStage: 'stage1_deps',
          fixEstimateUsd: 35,
          fixPrompt: '',
          toolPrompts: {} as NormalizedFinding['toolPrompts'],
        });
      }
    }

    const popular = dep.ecosystem === 'npm' ? POPULAR_NPM : POPULAR_PYPI;
    const suspectOf = findTyposquatTarget(dep.name, popular);
    if (suspectOf) {
      const key = `typo:${dep.manifestPath}:${dep.name}`;
      if (!seenHeuristic.has(key)) {
        seenHeuristic.add(key);
        const fingerprint = computeFindingFingerprint({
          ruleId: 'dep-possible-typosquat',
          file: dep.manifestPath,
          symbol: dep.name,
          snippet: dep.name,
        });
        findings.push({
          id: `s1-${fingerprint}`,
          fingerprint,
          ruleId: 'dep-possible-typosquat',
          severity: 'HIGH',
          confidence: 0.72,
          category: 'Supply Chain',
          title: `Possible typosquatting package: "${dep.name}" (similar to "${suspectOf}")`,
          summary: `"${dep.name}" is only 1–2 edits away from the popular package "${suspectOf}". Verify this package is legitimate and maintained before deploying.`,
          file: dep.manifestPath,
          line: dep.line,
          symbol: dep.name,
          snippet: `"${dep.name}": "${dep.rawSpec}"`,
          evidence: `Edit distance heuristic matched "${dep.name}" against popular ${dep.ecosystem} package "${suspectOf}".`,
          codeContext: [{ line: dep.line, text: `"${dep.name}": "${dep.rawSpec}"`, highlight: true }],
          sourceStage: 'stage1_deps',
          fixEstimateUsd: 45,
          fixPrompt: '',
          toolPrompts: {} as NormalizedFinding['toolPrompts'],
        });
      }
    }
  }

  // 2. Live OSV.dev CVE lookup (cached in SQLite)
  const { vulnsByPkg, reachable } = await queryOsvBatch(deps, db);
  if (!reachable) {
    notes.push('OSV.dev live CVE API was unreachable during this scan — local typosquatting and unpinned-dependency checks still ran.');
  } else {
    for (const [key, vulns] of vulnsByPkg.entries()) {
      const [ecosystem, rest] = key.split(':');
      const atIdx = rest.lastIndexOf('@');
      const name = rest.slice(0, atIdx);
      const version = rest.slice(atIdx + 1);
      const matchingDep = deps.find((d) => d.ecosystem === ecosystem && d.name === name && d.version === version);
      const manifestPath = matchingDep?.manifestPath ?? manifests[0].path;
      const line = matchingDep?.line ?? 1;
      const vulnIds = vulns.map((v) => v.id).join(', ');

      const fingerprint = computeFindingFingerprint({
        ruleId: 'dep-known-cve',
        file: manifestPath,
        symbol: `${name}@${version}`,
        snippet: vulnIds,
      });

      findings.push({
        id: `s1-${fingerprint}`,
        fingerprint,
        ruleId: 'dep-known-cve',
        severity: 'HIGH',
        confidence: 0.94,
        category: 'Supply Chain',
        title: `Known vulnerability in ${name}@${version} (${vulnIds})`,
        summary: `OSV.dev reports ${vulns.length} known advisory(s) affecting ${name} version ${version}. Upgrade to a patched release.`,
        file: manifestPath,
        line,
        symbol: name,
        snippet: `${name}@${version} -> ${vulnIds}`,
        evidence: `Verified live against OSV.dev batch API for ${ecosystem} package ${name}@${version}.`,
        codeContext: [{ line, text: `"${name}": "${version}" // Advisories: ${vulnIds}`, highlight: true }],
        sourceStage: 'stage1_deps',
        fixEstimateUsd: 60,
        fixPrompt: '',
        toolPrompts: {} as NormalizedFinding['toolPrompts'],
      });
    }
  }

  return { findings, notes };
}
