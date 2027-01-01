import path from 'node:path';
import { redactLineSecrets } from '../security/logScrubber.ts';
import { computeFindingFingerprint } from '../storage/diffEngine.ts';
import type { CodeContextLine, NormalizedFinding, SeverityLevel } from '../types.ts';

export interface SecretRule {
  id: string;
  title: string;
  severity: SeverityLevel;
  confidence: number;
  category: string;
  fixEstimateUsd: number;
  pattern: RegExp;
  summary: string;
}

const SECRET_RULES: SecretRule[] = [
  {
    id: 'secret-private-key-pem',
    title: 'Private cryptographic key committed in repository',
    severity: 'CRITICAL',
    confidence: 0.99,
    category: 'Secrets',
    fixEstimateUsd: 90,
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/,
    summary: 'A PEM private key is stored directly inside source code. Anyone with repo access can impersonate your server, sign forged tokens, or decrypt protected traffic.',
  },
  {
    id: 'secret-aws-access-key',
    title: 'AWS Access Key ID exposed in code',
    severity: 'CRITICAL',
    confidence: 0.96,
    category: 'Secrets',
    fixEstimateUsd: 75,
    pattern: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/,
    summary: 'An AWS access key literal appears in code. Attackers actively scan repos for AWS keys to launch crypto-mining or exfiltrate S3 and database data.',
  },
  {
    id: 'secret-stripe-live-key',
    title: 'Live Stripe secret or webhook key exposed',
    severity: 'CRITICAL',
    confidence: 0.98,
    category: 'Payments',
    fixEstimateUsd: 70,
    pattern: /\b(?:sk_live|rk_live|whsec)_[A-Za-z0-9]{18,}\b/,
    summary: 'A live Stripe secret or webhook signing secret is hardcoded. Anyone who copies it can issue refunds, read customer billing data, or forge paid webhook events.',
  },
  {
    id: 'secret-github-token',
    title: 'GitHub personal access token exposed',
    severity: 'CRITICAL',
    confidence: 0.97,
    category: 'Secrets',
    fixEstimateUsd: 65,
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{24,})\b/,
    summary: 'A GitHub token is committed in source code. Revoke it immediately and move it to repository/deployment secrets.',
  },
  {
    id: 'secret-ai-provider-key',
    title: 'Live AI provider API key exposed (OpenAI / Anthropic / Google)',
    severity: 'CRITICAL',
    confidence: 0.94,
    category: 'Secrets',
    fixEstimateUsd: 60,
    pattern: /\b(?:sk-ant-[A-Za-z0-9\-_]{20,}|sk-(?:proj-)?[A-Za-z0-9\-_]{24,}|AIza[0-9A-Za-z\-_]{35})\b/,
    summary: 'A paid AI API key is hardcoded in code. Automated scrapers abuse leaked keys within minutes and run up massive bills.',
  },
  {
    id: 'secret-resend-sendgrid-slack',
    title: 'Third-party SaaS API token exposed (Resend / SendGrid / Slack)',
    severity: 'HIGH',
    confidence: 0.92,
    category: 'Secrets',
    fixEstimateUsd: 55,
    pattern: /\b(?:re_[A-Za-z0-9]{22,}|SG\.[A-Za-z0-9\-_]{16,}\.[A-Za-z0-9\-_]{16,}|xox[baprs]-[0-9A-Za-z-]{20,})\b/,
    summary: 'A third-party messaging/email token is hardcoded in code. An attacker can send phishing emails or access internal Slack channels.',
  },
  {
    id: 'secret-database-uri',
    title: 'Database connection string with embedded password',
    severity: 'CRITICAL',
    confidence: 0.93,
    category: 'Database',
    fixEstimateUsd: 75,
    pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^/\s:'"]+:[^@\s'"]{6,}@(?!localhost|127\.0\.0\.1)[a-zA-Z0-9.-]+/i,
    summary: 'A live database URI includes plaintext credentials. Move it strictly to server environment variables and rotate the password.',
  },
  {
    id: 'secret-jwt-literal',
    title: 'Hardcoded JWT or Supabase service_role token',
    severity: 'HIGH',
    confidence: 0.89,
    category: 'Secrets',
    fixEstimateUsd: 65,
    pattern: /\beyJ[A-Za-z0-9\-_]{16,}\.[A-Za-z0-9\-_]{16,}\.[A-Za-z0-9\-_]{16,}\b/,
    summary: 'A signed JWT token is hardcoded in source code. If it is a service_role or long-lived session token, it grants full privileged API access.',
  },
];

export function shannonEntropy(value: string): number {
  if (!value) return 0;
  const freq = new Map<string, number>();
  for (const ch of value) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = value.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function buildCodeContext(lines: string[], zeroBasedIdx: number, radius = 2): CodeContextLine[] {
  const start = Math.max(0, zeroBasedIdx - radius);
  const end = Math.min(lines.length - 1, zeroBasedIdx + radius);
  const ctx: CodeContextLine[] = [];
  for (let i = start; i <= end; i++) {
    ctx.push({
      line: i + 1,
      text: redactLineSecrets(lines[i]),
      highlight: i === zeroBasedIdx,
    });
  }
  return ctx;
}

function isPlaceholderValue(val: string): boolean {
  const lower = val.toLowerCase();
  return (
    lower.includes('your-') ||
    lower.includes('your_') ||
    lower.includes('example') ||
    lower.includes('placeholder') ||
    lower.includes('changeme') ||
    lower.includes('replace') ||
    lower.includes('dummy') ||
    lower.includes('xxxx') ||
    lower.includes('process.env') ||
    lower.includes('import.meta.env') ||
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(lower)
  );
}

export function scanFileForSecrets(
  filePath: string,
  content: string,
): Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> {
  const findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> = [];
  const lines = content.split(/\r?\n/);
  const baseName = path.posix.basename(filePath).toLowerCase();
  const isCommittedEnv =
    baseName === '.env' ||
    (baseName.startsWith('.env.') &&
      !baseName.endsWith('.example') &&
      !baseName.endsWith('.sample') &&
      !baseName.endsWith('.template'));

  // 1. Flag committed .env files containing real secret values
  if (isCommittedEnv) {
    let realEntries = 0;
    for (let i = 0; i < lines.length; i++) {
      const m = lines[i].match(/^\s*([A-Z_][A-Z0-9_]*)\s*=\s*['"]?([^\s'"#]+)['"]?/);
      if (!m) continue;
      const [, key, val] = m;
      if (/(SECRET|TOKEN|KEY|PASSWORD|PRIVATE|DATABASE_URL|SUPABASE_SERVICE|STRIPE)/i.test(key) && val.length >= 10 && !isPlaceholderValue(val)) {
        realEntries++;
      }
    }
    if (realEntries > 0) {
      const snippet = `${baseName} (${realEntries} secret-like assignment${realEntries === 1 ? '' : 's'})`;
      const fingerprint = computeFindingFingerprint({
        ruleId: 'secret-committed-env',
        file: filePath,
        snippet: baseName,
      });
      findings.push({
        id: `s1-${fingerprint}`,
        fingerprint,
        ruleId: 'secret-committed-env',
        severity: 'CRITICAL',
        confidence: 0.96,
        category: 'Secrets',
        title: `Committed environment file ${baseName} contains live-like secrets`,
        summary: `The file ${filePath} contains ${realEntries} non-placeholder secret assignment(s). Committed .env files permanently leak credentials in git history.`,
        file: filePath,
        line: 1,
        snippet,
        evidence: `Detected ${realEntries} secret key assignment(s) inside committed env file.`,
        codeContext: lines.slice(0, 5).map((l, idx) => ({
          line: idx + 1,
          text: redactLineSecrets(l.replace(/(=)(.+)$/, '$1••••••')),
          highlight: idx === 0,
        })),
        sourceStage: 'stage1_secret',
        fixEstimateUsd: 70,
        fixPrompt: '',
        toolPrompts: {} as NormalizedFinding['toolPrompts'],
      });
    }
  }

  const seenPerLine = new Set<string>();

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) {
      continue;
    }

    // 2. Pattern-based secret rules
    let matchedRule = false;
    const isTestFile = /(?:__tests__|\.(?:test|spec)\.[a-z]+$)/i.test(filePath);
    for (const rule of SECRET_RULES) {
      const match = rawLine.match(rule.pattern);
      if (!match) continue;
      if (isPlaceholderValue(match[0])) continue;
      // Avoid matching test assertions for fake/redacted strings
      if (/\b(?:example|mock|fake|redacted)\b/i.test(rawLine) && rule.id !== 'secret-private-key-pem') continue;
      if (
        isTestFile &&
        rule.id === 'secret-database-uri' &&
        /(?:\.internal\b|\.local\b|\.test\b|DummyKey|TestToken|TestSecret)/i.test(rawLine)
      ) {
        continue;
      }

      const key = `${rule.id}:${i}`;
      if (seenPerLine.has(key)) continue;
      seenPerLine.add(key);
      matchedRule = true;

      const redacted = redactLineSecrets(trimmed);
      const fingerprint = computeFindingFingerprint({
        ruleId: rule.id,
        file: filePath,
        snippet: redacted,
      });

      findings.push({
        id: `s1-${fingerprint}`,
        fingerprint,
        ruleId: rule.id,
        severity: rule.severity,
        confidence: rule.confidence,
        category: rule.category,
        title: rule.title,
        summary: rule.summary,
        file: filePath,
        line: i + 1,
        snippet: redacted,
        evidence: `Matched high-confidence pattern ${rule.id} (token redacted).`,
        codeContext: buildCodeContext(lines, i),
        sourceStage: 'stage1_secret',
        fixEstimateUsd: rule.fixEstimateUsd,
        fixPrompt: '',
        toolPrompts: {} as NormalizedFinding['toolPrompts'],
      });
    }

    // 3. Shannon entropy scanner on secret-named assignments
    if (!matchedRule && !isCommittedEnv) {
      const assignMatch = rawLine.match(
        /\b([A-Za-z_][A-Za-z0-9_]*(?:secret|token|api[_-]?key|private[_-]?key|signing[_-]?key|auth[_-]?key)[A-Za-z0-9_]*)\s*[:=]\s*['"`]([A-Za-z0-9+/_=\-.]{20,})['"`]/i,
      );
      if (assignMatch) {
        const [, varName, secretVal] = assignMatch;
        if (!isPlaceholderValue(secretVal)) {
          const ent = shannonEntropy(secretVal);
          if (ent >= 4.2) {
            const redacted = redactLineSecrets(trimmed.replace(secretVal, `${secretVal.slice(0, 4)}••••••`));
            const fingerprint = computeFindingFingerprint({
              ruleId: 'secret-high-entropy',
              file: filePath,
              symbol: varName,
              snippet: varName,
            });
            findings.push({
              id: `s1-${fingerprint}`,
              fingerprint,
              ruleId: 'secret-high-entropy',
              severity: 'HIGH',
              confidence: Math.min(0.95, Number((0.68 + (ent - 4.2) * 0.25).toFixed(2))),
              category: 'Secrets',
              title: `High-entropy secret assigned to "${varName}"`,
              summary: `A high-randomness string (entropy ${ent.toFixed(2)} bits/char) is assigned directly to ${varName}. Store credentials in environment variables instead of source code.`,
              file: filePath,
              line: i + 1,
              symbol: varName,
              snippet: redacted,
              evidence: `Shannon entropy ${ent.toFixed(2)} >= 4.20 on ${secretVal.length}-char token assigned to ${varName}.`,
              codeContext: buildCodeContext(lines, i),
              sourceStage: 'stage1_secret',
              fixEstimateUsd: 55,
              fixPrompt: '',
              toolPrompts: {} as NormalizedFinding['toolPrompts'],
            });
          }
        }
      }
    }
  }

  return findings;
}
