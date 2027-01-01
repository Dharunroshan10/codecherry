import type {
  CodeContextLine,
  ScanDepth,
  ScanSourceKind,
  ScanSummary,
  ScannableFile,
  SecurityFinding,
  SeverityLevel,
} from '../types/audit';

export interface SecurityRuleMeta {
  id: string;
  severity: SeverityLevel;
  category: string;
  title: string;
  fixEstimateUsd: number;
  description: string;
}

interface InternalRule extends SecurityRuleMeta {
  pattern: RegExp;
  weight: number;
  fileFilter?: RegExp;
  guard?: (content: string, matchLine: string, path: string) => boolean;
  summary: (path: string) => string;
  buildPrompt: (path: string, line: number, snippet: string) => string;
}

const SEVERITY_ORDER: Record<SeverityLevel, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

const SKIP_PATH_RE =
  /(^|\/)(node_modules|\.git|dist|build|\.next|\.nuxt|coverage|vendor|__pycache__|\.venv|venv)(\/|$)|\.(png|jpg|jpeg|gif|webp|ico|svg|pdf|zip|tar|gz|woff2?|ttf|eot|mp4|mp3|lock)$/i;

const SKIP_FILES_RE = /(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb)$/i;

export const MAX_SCAN_FILES = 180;
export const MAX_FILE_BYTES = 260_000;

export function shouldScanFile(path: string): boolean {
  const normalized = path.replace(/\\/g, '/');
  if (SKIP_PATH_RE.test(normalized) || SKIP_FILES_RE.test(normalized)) {
    return false;
  }
  return (
    /\.(ts|tsx|js|jsx|mjs|cjs|sql|env|py|rb|go|php|java|json|toml|ya?ml|html|svelte|vue)$/i.test(
      normalized,
    ) || /(^|\/)\.env(\.|$)/i.test(normalized)
  );
}

/**
 * Redact live-format secrets strictly using word/quote boundaries so normal
 * code identifiers (like `ensure_stock_media` or `before_action`) are NEVER
 * corrupted or falsely flagged as Resend `re_` keys.
 */
export function redactSecret(text: string): string {
  return text
    .replace(/\b(sk_(?:live|test)_[A-Za-z0-9]{4})[A-Za-z0-9]{8,}/g, '$1••••••••')
    .replace(/\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{6})[A-Za-z0-9_-]{12,}/g, '$1••••••••')
    .replace(/\b(AIza[0-9A-Za-z_-]{5})[0-9A-Za-z_-]{15,}/g, '$1••••••••')
    .replace(/\b(ghp_[A-Za-z0-9]{4})[A-Za-z0-9]{16,}/g, '$1••••••••')
    .replace(/\b(github_pat_[A-Za-z0-9_]{6})[A-Za-z0-9_]{16,}/g, '$1••••••••')
    .replace(/\b(AKIA[0-9A-Z]{4})[0-9A-Z]{12}\b/g, '$1••••••••')
    .replace(/\b(xox[baprs]-[A-Za-z0-9]{4})[A-Za-z0-9-]{12,}/g, '$1••••••••')
    .replace(/(['"`])(re_[A-Za-z0-9]{4})[A-Za-z0-9_]{16,}(['"`])/g, '$1$2••••••••$3')
    .replace(
      /((?:password|secret|private_key|client_secret|service_role)\s*[:=]\s*['"])([^'"]{6,})(['"])/gi,
      '$1••••••••$3',
    )
    .replace(/(postgres(?:ql)?:\/\/[^:\s]+:)([^@\s]+)(@)/gi, '$1••••••••$3');
}

const RULES: InternalRule[] = [
  {
    id: 'exposed-secret-key',
    severity: 'CRITICAL',
    category: 'Secrets',
    title: 'Secret API key exposed in code',
    fixEstimateUsd: 60,
    weight: 100,
    description: 'Detects quoted/assigned OpenAI, Stripe, Google, GitHub, AWS, Slack, or Resend API keys.',
    pattern:
      /(\bsk_(?:live|test)_[A-Za-z0-9]{16,}|\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}|\bAIza[0-9A-Za-z_-]{28,}|\bghp_[A-Za-z0-9]{24,}|\bgithub_pat_[A-Za-z0-9_]{24,}|\bAKIA[0-9A-Z]{16}\b|\bxox[baprs]-[A-Za-z0-9-]{20,}|['"`]re_[A-Za-z0-9_]{20,}['"`])/,
    guard: (_content, line) =>
      !/example|placeholder|your[_-]?key|xxxx|^\s*(?:import|from)\s+/i.test(line),
    summary: (path) =>
      `A live-format API key appears directly inside ${path}. If this file ships to the browser or git repo, anyone can copy it and run up your bill or access connected accounts.`,
    buildPrompt: (path, line, snippet) =>
      `Security fix required in \`${path}\` around line ${line}.\n\nIssue: A secret API key is hardcoded in source (\`${snippet}\`).\n\nPlease fix this without breaking existing app behavior:\n1. Remove the hardcoded API key from \`${path}\` immediately.\n2. Read it from a server-side environment variable (\`process.env.API_KEY\` or Supabase Edge Function \`Deno.env.get(...)\`) — never from a \`VITE_\` or \`NEXT_PUBLIC_\` browser variable.\n3. If this file runs in the browser, move the third-party API call behind a backend route/Edge Function and call that endpoint instead.\n4. Add the variable name (with a blank placeholder) to \`.env.example\` and confirm \`.env\` is gitignored.\n5. Remind me which provider key must be rotated right away.\n\nWhen done, explain exactly which files changed and how to verify the key no longer appears in the frontend bundle.`,
  },
  {
    id: 'permissive-rls',
    severity: 'CRITICAL',
    category: 'Database RLS',
    title: 'Database rule lets anyone read or modify data',
    fixEstimateUsd: 120,
    weight: 98,
    fileFilter: /\.sql$/i,
    description: 'Flags SQL policies using USING (true), WITH CHECK (true), or disabled RLS.',
    pattern: /(disable\s+row\s+level\s+security|using\s*\(\s*true\s*\)|with\s+check\s*\(\s*true\s*\))/i,
    summary: () =>
      'Your database row-level security rule is wide open or disabled. Any visitor with your public site key can query or modify rows that belong to other users.',
    buildPrompt: (path, line, snippet) =>
      `Security fix required in \`${path}\` around line ${line}.\n\nIssue: Permissive or disabled Row-Level Security (\`${snippet}\`).\n\nPlease tighten the SQL policy without breaking legitimate user flows:\n1. Ensure \`ALTER TABLE ... ENABLE ROW LEVEL SECURITY;\` is enabled on every exposed table.\n2. Replace open \`USING (true)\` / \`WITH CHECK (true)\` clauses with explicit ownership checks scoped to \`TO authenticated\` (for example: \`USING ((select auth.uid()) = user_id)\` and \`WITH CHECK ((select auth.uid()) = user_id)\`).\n3. Never use deprecated \`auth.role()\` or editable \`user_metadata\` claims for authorization.\n4. For public read tables (if genuinely public), keep \`SELECT\` restricted to non-sensitive columns/rows and block \`INSERT\`, \`UPDATE\`, and \`DELETE\` for anonymous users.\n5. Create a new migration file instead of rewriting already-applied migrations.\n\nAfter updating, show me a quick test proving User A cannot read User B's rows and anonymous callers are blocked.`,
  },
  {
    id: 'hardcoded-credential',
    severity: 'CRITICAL',
    category: 'Secrets',
    title: 'Hardcoded password, JWT secret, or service role key',
    fixEstimateUsd: 80,
    weight: 95,
    description: 'Finds literal passwords, database URLs with credentials, private keys, or service_role tokens.',
    pattern:
      /(?:(?:DB_PASSWORD|DATABASE_URL|JWT_SECRET|PRIVATE_KEY|CLIENT_SECRET|SUPABASE_SERVICE_ROLE_KEY|service_role)\s*[:=]\s*['"`][^'"`\s]{6,}['"`]|postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)/i,
    guard: (_content, line) =>
      !/your[_-]|example|localhost|process\.env|Deno\.env|import\.meta\.env/i.test(line),
    summary: (path) =>
      `A privileged credential or connection secret is stored directly in ${path}. Anyone who sees the repo can impersonate users or connect directly to your database with admin access.`,
    buildPrompt: (path, line, snippet) =>
      `Security fix required in \`${path}\` around line ${line}.\n\nIssue: Hardcoded privileged credential (\`${snippet}\`).\n\nPlease fix this cleanly:\n1. Remove the literal credential/secret from \`${path}\` and read it exclusively from server-side environment variables.\n2. Confirm this secret is never imported into client-side/browser code (never use \`VITE_\` or \`NEXT_PUBLIC_\` prefixes).\n3. Update \`.env.example\` with a blank placeholder entry only.\n4. List which secrets I need to rotate immediately because they appeared in source code.\n\nShow me the diff and confirm the build still passes.`,
  },
  {
    id: 'unverified-webhook',
    severity: 'HIGH',
    category: 'Payments',
    title: "Payment webhook doesn't verify sender signature",
    fixEstimateUsd: 90,
    weight: 86,
    fileFilter: /(webhook|stripe|payment|billing|checkout)/i,
    description: 'Catches payment/webhook handlers parsing request bodies without signature verification.',
    pattern: /(req\.json\s*\(|request\.json\s*\(|JSON\.parse\s*\(\s*(?:await\s+)?req|req\.body)/,
    guard: (content) =>
      /stripe/i.test(content) && !/constructEvent|constructEventAsync|stripe-signature/i.test(content),
    summary: () =>
      'Your Stripe webhook handler appears to trust incoming JSON without verifying the Stripe signature header. An attacker could send a fake request to mark unpaid orders as paid.',
    buildPrompt: (path, line, snippet) =>
      `Security fix required in \`${path}\` around line ${line}.\n\nIssue: Payment webhook parses incoming events (\`${snippet}\`) without verifying Stripe's webhook signature.\n\nPlease fix this without breaking real Stripe events:\n1. Read the raw request body as text (\`await req.text()\` in Edge Functions / Fetch handlers, or raw buffer in Node/Express) before parsing JSON.\n2. Read the \`stripe-signature\` header and reject the request with HTTP 400 if it is missing.\n3. Verify the event using \`stripe.webhooks.constructEvent\` (or \`constructEventAsync\` in Deno/Edge runtimes) with \`STRIPE_WEBHOOK_SECRET\` from server env vars.\n4. Return HTTP 400 on signature verification failure and do not update order/subscription state until verification passes.\n5. Add basic idempotency by checking the Stripe \`event.id\` before applying state changes.\n\nWalk me through testing this safely with Stripe CLI \`stripe listen --forward-to\`.`,
  },
  {
    id: 'sql-string-interpolation',
    severity: 'HIGH',
    category: 'Injection',
    title: 'Dynamic value interpolated directly into SQL query',
    fixEstimateUsd: 95,
    weight: 84,
    description: 'Detects template literals or string concatenation embedding variables into SQL statements.',
    pattern: /`(?:\bSELECT\b[^`]*\bFROM\b|\bINSERT\s+INTO\b|\bUPDATE\s+[A-Za-z_"`\[]\S*\s+SET\b|\bDELETE\s+FROM\b)[^`]*\$\{[^}]+\}/i,
    summary: () =>
      'A variable is inserted directly into a SQL command string. If that input comes from a user, an attacker could manipulate the query to read or wipe your database.',
    buildPrompt: (path, line, snippet) =>
      `Security fix required in \`${path}\` around line ${line}.\n\nIssue: Unparameterized SQL string interpolation (\`${snippet}\`).\n\nPlease fix this safely:\n1. Replace template-string SQL interpolation with parameterized queries (e.g., \`$1, $2\` placeholders or the ORM/query builder's safe methods such as Supabase \`.eq()\`, \`.insert()\`, Prisma typed queries, or Drizzle).\n2. Validate and narrow user inputs before passing them to the database.\n3. Preserve the exact return shape and error handling expected by callers.\n\nConfirm no other dynamic SQL template strings remain in \`${path}\`.`,
  },
  {
    id: 'xss-sink',
    severity: 'HIGH',
    category: 'Browser Safety',
    title: 'Unsafe HTML or dynamic code execution sink',
    fixEstimateUsd: 70,
    weight: 80,
    description: 'Flags dangerouslySetInnerHTML, innerHTML, eval, new Function, or document.write.',
    pattern: /(dangerouslySetInnerHTML|\.innerHTML\s*=|\beval\s*\(|new\s+Function\s*\(|document\.write\s*\()/,
    guard: (_content, line) => !/DOMPurify\.sanitize/i.test(line),
    summary: () =>
      'This code injects raw HTML or executes strings as code. If untrusted user data ever reaches it, attackers can run scripts inside your customers’ browsers.',
    buildPrompt: (path, line, snippet) =>
      `Security fix required in \`${path}\` around line ${line}.\n\nIssue: Unsafe HTML or dynamic code execution (\`${snippet}\`).\n\nPlease eliminate the XSS/code-injection risk while keeping the UI identical:\n1. Prefer normal React/JSX rendering (or \`textContent\`) instead of raw HTML injection.\n2. If rich HTML rendering is genuinely required, sanitize it with \`DOMPurify.sanitize(...)\` using a strict allowlist immediately before rendering.\n3. Replace \`eval()\` / \`new Function()\` with explicit safe parsing (e.g. \`JSON.parse\` or a lookup map).\n\nExplain how the rendered output stays identical after the fix.`,
  },
  {
    id: 'missing-auth-route',
    severity: 'HIGH',
    category: 'Auth',
    title: 'API route writes data without checking who is logged in',
    fixEstimateUsd: 85,
    weight: 78,
    fileFilter: /(api|routes?|functions?|server|handler|controller)/i,
    description: 'Checks server/API handlers performing mutations without visible auth verification.',
    pattern: /(\.insert\s*\(|\.update\s*\(|\.delete\s*\(|\.upsert\s*\()/,
    guard: (content, _line, path) =>
      !/webhook/i.test(path) &&
      !/^pasted-/i.test(path) &&
      !/getUser|getSession|auth\.uid|requireAuth|authorization|verifyToken|jwt\.verify|session\b/i.test(
        content,
      ),
    summary: () =>
      'This backend endpoint appears to write or delete database records without verifying the caller’s identity. Anyone who guesses the URL could trigger changes.',
    buildPrompt: (path, line, snippet) =>
      `Security fix required in \`${path}\` around line ${line}.\n\nIssue: Database mutation (\`${snippet}\`) inside a route/function without a visible authentication check.\n\nPlease secure this endpoint:\n1. Verify the caller's session or JWT server-side at the very top of the handler (e.g. \`supabase.auth.getUser()\`, not \`getSession()\` alone for sensitive mutations).\n2. Return HTTP \`401 Unauthorized\` immediately if unauthenticated.\n3. Verify ownership/role authorization before reading, updating, or deleting any record (prevent IDOR/BOLA — never trust a \`user_id\` sent in the request body).\n4. Return HTTP \`403 Forbidden\` if the user does not own the resource.\n\nAdd a short note showing the unauthenticated request is now rejected.`,
  },
  {
    id: 'wildcard-cors',
    severity: 'MEDIUM',
    category: 'Config',
    title: 'Wildcard CORS header allows requests from any website',
    fixEstimateUsd: 45,
    weight: 60,
    description: 'Detects Access-Control-Allow-Origin: * or cors({ origin: "*" }) in server code.',
    pattern: /(Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"]|origin\s*:\s*['"]\*['"])/i,
    summary: () =>
      'Your server tells browsers that any website on the internet can call this endpoint. Tighten this to your real app domain so third-party pages cannot abuse your API.',
    buildPrompt: (path, line, snippet) =>
      `Security fix required in \`${path}\` around line ${line}.\n\nIssue: Wildcard CORS configuration (\`${snippet}\`).\n\nPlease restrict CORS properly:\n1. Replace \`*\` with an explicit allowlist driven by an environment variable (e.g. \`ALLOWED_ORIGINS\`, defaulting only to your production domain and local dev URL during development).\n2. Never combine wildcard origins with \`Access-Control-Allow-Credentials: true\`.\n3. Reject disallowed origins cleanly without breaking requests from the real frontend.\n\nConfirm which origin env var I should set in production.`,
  },
  {
    id: 'login-no-rate-limit',
    severity: 'MEDIUM',
    category: 'Auth',
    title: 'No rate limiting on login or auth flow',
    fixEstimateUsd: 75,
    weight: 56,
    fileFilter: /(login|signin|sign-in|auth|signup|register|reset[-_]?password)/i,
    description: 'Flags auth/login files missing visible rate limiting, throttling, or CAPTCHA checks.',
    pattern: /(signInWithPassword|signIn|\/login|\/signin|type=['"]password['"])/i,
    guard: (content) =>
      !/rate[-_]?limit|throttle|turnstile|recaptcha|hcaptcha|captcha|maxAttempts|limiter/i.test(
        content,
      ),
    summary: () =>
      'This login flow has no visible limit on repeated attempts. Bots can try passwords continuously until they guess a weak account.',
    buildPrompt: (path, line, snippet) =>
      `Security fix required in \`${path}\` around line ${line}.\n\nIssue: Login/authentication flow (\`${snippet}\`) has no visible brute-force protection.\n\nPlease add sensible rate limiting without hurting real users:\n1. Apply IP + email rate limiting on the server/auth endpoint (e.g. 5–10 failed attempts per 15 minutes with a clear retry message and HTTP 429).\n2. Use generic error messages ("Invalid email or password") so attackers cannot enumerate registered accounts.\n3. If using Supabase Auth, confirm built-in rate limits and optional CAPTCHA (Turnstile/hCaptcha) are configured in project settings.\n4. Add a short client-side submit cooldown so accidental double-clicks don't spam requests.\n\nShow me what happens after repeated failed attempts.`,
  },
  {
    id: 'sensitive-browser-storage',
    severity: 'MEDIUM',
    category: 'Browser Safety',
    title: 'Sensitive auth or secret data stored in localStorage',
    fixEstimateUsd: 65,
    weight: 52,
    description: 'Flags localStorage.setItem calls storing tokens, passwords, secrets, or API keys.',
    pattern: /localStorage\.setItem\s*\(\s*['"`][^'"`]*(token|password|secret|api[_-]?key|jwt|session)[^'"`]*['"`]/i,
    summary: () =>
      'Sensitive credentials are saved in browser localStorage, which any script or extension running on the page can read directly.',
    buildPrompt: (path, line, snippet) =>
      `Security fix required in \`${path}\` around line ${line}.\n\nIssue: Sensitive value written to \`localStorage\` (\`${snippet}\`).\n\nPlease move session/secret storage to a safer model:\n1. Never store passwords, API keys, or admin secrets in the browser at all.\n2. For auth sessions, prefer \`HttpOnly\`, \`Secure\`, \`SameSite=Lax\` cookies issued by your backend (or your auth provider's recommended cookie/SSR flow).\n3. Make sure logout clears the session cleanly server-side and client-side.\n\nExplain how login persistence continues working after this change.`,
  },
  {
    id: 'insecure-http-endpoint',
    severity: 'LOW',
    category: 'Transport',
    title: 'Plain HTTP link used for an external API or resource',
    fixEstimateUsd: 25,
    weight: 34,
    description: 'Finds non-localhost http:// URLs in fetch/axios/config code.',
    pattern: /['"`]http:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])[a-zA-Z0-9.-]+/,
    guard: (_content, line) => !/xmlns|w3\.org|schemas\.|example\.com/i.test(line),
    summary: () =>
      'An external request uses unencrypted http:// instead of https://. Data sent over plain HTTP can be intercepted or altered in transit.',
    buildPrompt: (path, line, snippet) =>
      `Security fix in \`${path}\` around line ${line}: update the non-local \`http://\` endpoint (\`${snippet}\`) to \`https://\` and verify the target server responds cleanly over TLS without mixed-content errors.`,
  },
  {
    id: 'debug-secret-log',
    severity: 'LOW',
    category: 'Hygiene',
    title: 'Console log may print passwords, tokens, or keys',
    fixEstimateUsd: 25,
    weight: 28,
    description: 'Detects console.log statements referencing password, token, secret, apiKey, or authorization.',
    pattern: /console\.(?:log|debug|info)\s*\([^)]*(?:password|secret|api[_-]?key|access[_-]?token|auth(?:orization)?|service_role)/i,
    summary: () =>
      'A debug log prints sensitive auth or secret values. Production logs are often shared or retained, creating accidental credential leaks.',
    buildPrompt: (path, line, snippet) =>
      `Security cleanup in \`${path}\` around line ${line}: remove or redact the debug log (\`${snippet}\`) so passwords, tokens, headers, or API keys are never written to browser or server logs. Keep only non-sensitive identifiers (such as request IDs or status codes).`,
  },
];

export const SECURITY_RULES_CATALOG: SecurityRuleMeta[] = RULES.map(
  ({ id, severity, category, title, fixEstimateUsd, description }) => ({
    id,
    severity,
    category,
    title,
    fixEstimateUsd,
    description,
  }),
);

function buildVerdict(score: number, counts: Record<SeverityLevel, number>): string {
  if (counts.CRITICAL > 0) {
    return `Exposed. ${counts.CRITICAL} critical issue${counts.CRITICAL > 1 ? 's' : ''} should be fixed immediately before growing.`;
  }
  if (counts.HIGH > 0) {
    return `Working, but risky. ${counts.HIGH} high-priority issue${counts.HIGH > 1 ? 's' : ''} need fixing before launch.`;
  }
  if (score >= 85 && counts.MEDIUM === 0) {
    return 'Strong baseline. No critical or high-risk patterns were found in the scanned files.';
  }
  return 'Decent baseline with a few hardening improvements worth knocking out next.';
}

export function computeScore(counts: Record<SeverityLevel, number>): number {
  const penalty =
    counts.CRITICAL * 18 +
    counts.HIGH * 10 +
    counts.MEDIUM * 5 +
    counts.LOW * 2;
  return Math.max(8, Math.min(100, 100 - penalty));
}

export function buildAllPromptsText(scan: ScanSummary): string {
  if (scan.findings.length === 0) {
    return `CodeCherry scan for ${scan.sourceLabel} (${scan.score}/100): no common security issues detected across ${scan.filesScanned} scanned files.`;
  }

  const header = [
    `# CodeCherry Fix Plan — ${scan.sourceLabel}`,
    `Score: ${scan.score}/100 · ${scan.findings.length} ranked issues · Est. total fix: $${scan.totalFixUsd}`,
    `Fix issues in order from #1 to #${scan.findings.length}. Keep existing features working.`,
    '',
  ].join('\n');

  const blocks = scan.findings.map((f) =>
    [
      `## #${f.rank} [${f.severity}] ${f.title}`,
      `File: ${f.file}:${f.line} · Fair fix estimate: $${f.fixEstimateUsd}`,
      '',
      f.fixPrompt,
    ].join('\n'),
  );

  return `${header}\n${blocks.join('\n\n---\n\n')}`;
}

function extractContext(lines: string[], matchIdx: number): CodeContextLine[] {
  const start = Math.max(0, matchIdx - 1);
  const end = Math.min(lines.length - 1, matchIdx + 2);
  const out: CodeContextLine[] = [];
  for (let i = start; i <= end; i++) {
    out.push({
      line: i + 1,
      text: redactSecret(lines[i] ?? '').slice(0, 120),
      highlight: i === matchIdx,
    });
  }
  return out;
}

export function scanFiles(
  files: ScannableFile[],
  sourceKind: ScanSourceKind,
  sourceLabel: string,
  depth: ScanDepth = 'deep',
  extraNotes: string[] = [],
): ScanSummary {
  const filtered = files.filter((f) => shouldScanFile(f.path)).slice(0, MAX_SCAN_FILES);
  const rawMatches: Array<Omit<SecurityFinding, 'rank'> & { weight: number }> = [];
  const seenKeys = new Set<string>();
  let linesScanned = 0;

  const activeRules =
    depth === 'fast'
      ? RULES.filter((r) => r.severity === 'CRITICAL' || r.severity === 'HIGH')
      : depth === 'quick'
        ? RULES.filter((r) => r.severity !== 'LOW')
        : RULES;

  for (const file of filtered) {
    const normalizedPath = file.path.replace(/\\/g, '/');
    const lines = file.content.split(/\r?\n/);
    linesScanned += lines.length;

    for (const rule of activeRules) {
      const isPasted = /^pasted-/i.test(normalizedPath);
      if (!isPasted && rule.fileFilter && !rule.fileFilter.test(normalizedPath)) continue;

      let fileRuleHits = 0;
      for (let i = 0; i < lines.length; i++) {
        const lineText = lines[i];
        if (!lineText || lineText.trim().length < 4) continue;
        if (!isPasted && !/\.sql$/i.test(normalizedPath) && /^\s*(\/\/|\*|#)/.test(lineText)) continue;

        if (!rule.pattern.test(lineText)) continue;
        if (rule.guard && !rule.guard(file.content, lineText, normalizedPath)) continue;

        const dedupeKey = `${rule.id}::${normalizedPath}`;
        if (seenKeys.has(dedupeKey)) continue;
        seenKeys.add(dedupeKey);

        const snippet = redactSecret(lineText.trim()).slice(0, 140);
        rawMatches.push({
          id: `${rule.id}-${rawMatches.length + 1}`,
          ruleId: rule.id,
          severity: rule.severity,
          category: rule.category,
          title: rule.title,
          summary: rule.summary(normalizedPath),
          file: normalizedPath,
          line: i + 1,
          snippet,
          codeContext: extractContext(lines, i),
          fixEstimateUsd: rule.fixEstimateUsd,
          fixPrompt: rule.buildPrompt(normalizedPath, i + 1, snippet),
          weight: rule.weight,
        });

        fileRuleHits++;
        if (fileRuleHits >= 1) break;
      }
    }
  }

  rawMatches.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    return b.weight - a.weight;
  });

  const findings: SecurityFinding[] = rawMatches.map((item, idx) => {
    const { weight: _w, ...rest } = item;
    return {
      ...rest,
      rank: idx + 1,
    };
  });

  const counts: Record<SeverityLevel, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
  let totalFixUsd = 0;

  for (const f of findings) {
    counts[f.severity]++;
    totalFixUsd += f.fixEstimateUsd;
  }

  const score = computeScore(counts);
  const notes = [...extraNotes];
  if (files.length > filtered.length && filtered.length >= MAX_SCAN_FILES) {
    notes.push(`Capped at the first ${MAX_SCAN_FILES} source files for instant browser analysis.`);
  }
  if (filtered.length === 0) {
    notes.push('No scannable source files (.ts, .js, .sql, .py, .env, etc.) were found.');
  }
  notes.push('Ran locally in your browser using static security rules — your code never left this device.');

  return {
    id: `scan-${Date.now()}`,
    title: sourceLabel,
    sourceKind,
    sourceLabel,
    createdAt: new Date().toISOString(),
    filesScanned: filtered.length,
    linesScanned,
    score,
    verdict: buildVerdict(score, counts),
    totalFixUsd,
    counts,
    findings,
    notes,
  };
}

export function scanWebUrl(rawUrl: string): ScanSummary {
  const trimmed = rawUrl.trim();
  const normalized = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(normalized);
  } catch {
    throw new Error('Please enter a valid web link (for example: https://myapp.com).');
  }

  const findings: SecurityFinding[] = [];
  const notes: string[] = [
    'Browsers block reading another website’s private source code directly (CORS). For a deep file-by-file audit, upload your code folder or paste your public GitHub repo URL.',
  ];

  if (parsed.protocol === 'http:') {
    findings.push({
      id: 'url-http-1',
      rank: 1,
      ruleId: 'insecure-http-url',
      severity: 'HIGH',
      category: 'Transport',
      title: 'Site link uses unencrypted HTTP instead of HTTPS',
      summary: `${parsed.origin} uses plain HTTP. Passwords, cookies, and form submissions can be read or modified on public Wi-Fi.`,
      file: parsed.href,
      line: 1,
      snippet: parsed.href,
      codeContext: [{ line: 1, text: parsed.href, highlight: true }],
      fixEstimateUsd: 40,
      fixPrompt: `Enable HTTPS across \`${parsed.hostname}\`:\n1. Force HTTP → HTTPS 301 redirects in your host (Vercel, Netlify, Cloudflare, or Nginx).\n2. Add \`Strict-Transport-Security: max-age=31536000; includeSubDomains\` header.\n3. Update any hardcoded \`http://\` links or OAuth callback URLs to \`https://${parsed.hostname}\`.`,
    });
  }

  const nextRank = findings.length + 1;
  findings.push({
    id: 'url-source-audit',
    rank: nextRank,
    ruleId: 'source-code-audit-needed',
    severity: 'MEDIUM',
    category: 'Coverage',
    title: 'Connect source folder or repo to inspect database rules & API keys',
    summary: `A live link alone can't prove your Supabase RLS rules, Stripe webhook signature check, or backend auth routes are safe on ${parsed.hostname}.`,
    file: parsed.origin,
    line: 1,
    snippet: `Target URL: ${parsed.origin}`,
    codeContext: [{ line: 1, text: `Target URL: ${parsed.origin}`, highlight: true }],
    fixEstimateUsd: 0,
    fixPrompt: `Run a quick security self-check on the codebase powering \`${parsed.origin}\`:\n1. Verify every exposed database table has Row-Level Security enabled with user-scoped policies.\n2. Confirm zero secret API keys (\`sk_live_\`, \`service_role\`, etc.) exist in the frontend bundle or \`VITE_\`/\`NEXT_PUBLIC_\` env vars.\n3. Confirm Stripe/payment webhooks verify the \`stripe-signature\` header against the raw request body.\n4. Confirm auth/login endpoints have rate limiting enabled.`,
  });

  const counts: Record<SeverityLevel, number> = {
    CRITICAL: 0,
    HIGH: findings.filter((f) => f.severity === 'HIGH').length,
    MEDIUM: findings.filter((f) => f.severity === 'MEDIUM').length,
    LOW: 0,
  };
  const score = computeScore(counts);

  return {
    id: `scan-${Date.now()}`,
    title: parsed.hostname,
    sourceKind: 'url',
    sourceLabel: parsed.origin,
    createdAt: new Date().toISOString(),
    filesScanned: 0,
    linesScanned: 0,
    score,
    verdict: 'Surface link checked. Upload your folder or connect your public GitHub repo for a full ranked code scan.',
    totalFixUsd: findings.reduce((sum, f) => sum + f.fixEstimateUsd, 0),
    counts,
    findings,
    notes,
  };
}
