import { redactLineSecrets } from '../security/logScrubber.ts';
import { computeFindingFingerprint } from '../storage/diffEngine.ts';
import type { CodeContextLine, NormalizedFinding, SeverityLevel } from '../types.ts';

interface SastRule {
  id: string;
  severity: SeverityLevel;
  confidence: number;
  category: string;
  title: string;
  fixEstimateUsd: number;
  fileFilter?: RegExp;
  pattern: RegExp;
  requiresTaint?: boolean;
  guard?: (content: string, lineText: string, filePath: string, taintVars: Set<string>) => boolean;
  summary: string;
}

const TAINT_SOURCE_RE =
  /(?:req\.(?:body|query|params|headers|cookies)|request\.(?:args|form|json|values|headers|query_params)|(?:url\.)?searchParams\.get|ctx\.request\.body|ctx\.params|ctx\.query|event\.queryStringParameters)/i;

function extractTaintedVars(lines: string[]): Set<string> {
  const tainted = new Set<string>();
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith('//') || line.startsWith('#')) continue;

    // Destructuring: const { id, query } = req.body
    const destruct = line.match(/(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(.+)/);
    if (destruct && (TAINT_SOURCE_RE.test(destruct[2]) || [...tainted].some((v) => new RegExp(`\\b${v}\\b`).test(destruct[2])))) {
      for (const part of destruct[1].split(',')) {
        const name = part.split(':')[0].split('=')[0].trim();
        if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) tainted.add(name);
      }
      continue;
    }

    // Simple assignment: const userUrl = req.query.url / user_id = request.args.get("id")
    const assign = line.match(/^(?:(?:const|let|var)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)/);
    if (assign) {
      const [, lhs, rhs] = assign;
      if (TAINT_SOURCE_RE.test(rhs)) {
        tainted.add(lhs);
      } else if (rhs.length < 120) {
        for (const v of tainted) {
          if (new RegExp(`\\b${v}\\b`).test(rhs) && !/(?:escape|sanitize|validator|zod|\.parse\(|basename|allowlist)/i.test(rhs)) {
            tainted.add(lhs);
            break;
          }
        }
      }
    }
  }
  return tainted;
}

function lineHasTaint(line: string, tainted: Set<string>): boolean {
  if (TAINT_SOURCE_RE.test(line)) return true;
  for (const v of tainted) {
    if (new RegExp(`\\b${v}\\b`).test(line)) return true;
  }
  return false;
}

function buildContext(lines: string[], idx: number, radius = 2): CodeContextLine[] {
  const start = Math.max(0, idx - radius);
  const end = Math.min(lines.length - 1, idx + radius);
  const out: CodeContextLine[] = [];
  for (let i = start; i <= end; i++) {
    out.push({
      line: i + 1,
      text: redactLineSecrets(lines[i]),
      highlight: i === idx,
    });
  }
  return out;
}

const SAST_RULES: SastRule[] = [
  {
    id: 'permissive-rls',
    severity: 'CRITICAL',
    confidence: 0.94,
    category: 'Database',
    title: 'Database Row-Level Security allows unrestricted access',
    fixEstimateUsd: 120,
    fileFilter: /\.sql$/i,
    pattern: /(USING\s*\(\s*true\s*\)|WITH\s+CHECK\s*\(\s*true\s*\)|DISABLE\s+ROW\s+LEVEL\s+SECURITY)/i,
    summary: 'Your database policy lets any caller read or modify rows without matching auth.uid() or a role check. This is the single most common cause of full data leaks in Supabase/Postgres apps.',
  },
  {
    id: 'sql-injection',
    severity: 'CRITICAL',
    confidence: 0.9,
    category: 'Injection',
    title: 'SQL query built via string interpolation or concatenation',
    fixEstimateUsd: 110,
    pattern: /(?:\bSELECT\b[^;\n]*?\bFROM\b|\bINSERT\s+INTO\b|\bUPDATE\s+[A-Za-z_"`\[]\S*\s+SET\b|\bDELETE\s+FROM\b)[^;]*(?:\$\{|"\s*\+|'\s*\+|\+\s*req\.|f['"](?:SELECT|INSERT|UPDATE|DELETE)\b|\.format\s*\()/i,
    guard: (_c, line, _p, tainted) => {
      if (/(?:description|summary|evidence|title|fixPrompt)\s*:/i.test(line)) return false;
      if (/kind\s*:\s*['"](?:del|add|ctx)['"]/i.test(line)) return false;
      return !/\$[1-9]/.test(line) && (lineHasTaint(line, tainted) || /\$\{/.test(line) || /f['"]/.test(line));
    },
    summary: 'User input or dynamic variables are spliced directly into raw SQL text. An attacker can manipulate the query to dump, modify, or delete entire tables.',
  },
  {
    id: 'nosql-injection',
    severity: 'HIGH',
    confidence: 0.85,
    category: 'Injection',
    title: 'Possible NoSQL operator injection from unvalidated request input',
    fixEstimateUsd: 90,
    pattern: /\.(?:find|findOne|deleteOne|deleteMany|updateOne|updateMany)\s*\(\s*(?:req\.body|req\.query|JSON\.parse)/i,
    summary: 'Raw request objects are passed directly into a MongoDB/NoSQL filter. Attackers can send operators like {"$ne": null} to bypass authentication or dump records.',
  },
  {
    id: 'command-injection',
    severity: 'CRITICAL',
    confidence: 0.92,
    category: 'Injection',
    title: 'OS command execution interpolates dynamic or untrusted input',
    fixEstimateUsd: 130,
    pattern: /(?:child_process\.)?(?:exec|execSync|os\.system|subprocess\.(?:run|Popen|call))\s*\([^)]*(?:\$\{|\+\s*[A-Za-z_]|shell\s*=\s*True)/i,
    guard: (_c, line, _p, tainted) => {
      if (/execFile|spawn\s*\([^,]+,\s*\[/.test(line) && !/shell\s*[:=]\s*true/i.test(line)) return false;
      return /shell\s*[:=]\s*true/i.test(line) || lineHasTaint(line, tainted) || /\$\{/.test(line);
    },
    summary: 'Shell commands constructed with string interpolation or shell=True let attackers execute arbitrary commands on your server.',
  },
  {
    id: 'ssrf-unvalidated-fetch',
    severity: 'HIGH',
    confidence: 0.86,
    category: 'SSRF',
    title: 'Server-side HTTP fetch accepts user-controlled URL without allowlist',
    fixEstimateUsd: 95,
    pattern: /\b(?:fetch|axios(?:\.get|\.post)?|requests\.(?:get|post)|http\.get|https\.get)\s*\(\s*(?:req\.|request\.|url|targetUrl|target|webhookUrl|endpoint)/i,
    guard: (content, line, _p, tainted) =>
      lineHasTaint(line, tainted) &&
      !/assertSafePublicUrl|ssrfGuard|allowedHosts|isBlockedIp|ALLOWLIST/i.test(content),
    summary: 'A backend HTTP request appears to use a caller-supplied URL without blocking private or cloud-metadata IPs (169.254.169.254). Attackers can pivot into internal services.',
  },
  {
    id: 'path-traversal',
    severity: 'HIGH',
    confidence: 0.86,
    category: 'File Safety',
    title: 'File system operation uses dynamic path without traversal guard',
    fixEstimateUsd: 85,
    pattern: /(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|createReadStream)|open)\s*\([^)]*(?:req\.|request\.|path\.join\s*\(|filePath|filename)/i,
    guard: (content, line, _p, tainted) =>
      lineHasTaint(line, tainted) &&
      !/\.startsWith\s*\([^)]*path\.sep|path\.basename\s*\(|sanitizeZipEntryPath|resolve\s*\([^)]*startsWith/i.test(content),
    summary: 'Dynamic file paths derived from request parameters may allow "../../" traversal to read or overwrite arbitrary files on the server.',
  },
  {
    id: 'unverified-webhook',
    severity: 'CRITICAL',
    confidence: 0.91,
    category: 'Payments',
    title: 'Payment or webhook handler does not verify cryptographic signature',
    fixEstimateUsd: 90,
    fileFilter: /(webhook|stripe|lemon|paddle|billing|payment)/i,
    pattern: /(?:req\.json\(\)|req\.body|JSON\.parse|express\.json|checkout\.session\.completed|invoice\.paid)/i,
    guard: (content, _line, filePath) =>
      /(webhook|payment\.captured|checkout\.session\.completed|subscription\.charged|invoice\.paid)/i.test(
        `${filePath}\n${content}`,
      ) &&
      !/(constructEvent|verifySignature|stripe-signature|x-razorpay-signature|x-hub-signature|hmac|timingSafeEqual|verifyWebhook)/i.test(
        content,
      ),
    summary: 'Your webhook endpoint processes payment events without verifying the provider’s signature header. Any attacker can POST a forged "paid" event to unlock paid access for free.',
  },
  {
    id: 'missing-auth-mutation',
    severity: 'HIGH',
    confidence: 0.78,
    category: 'Auth',
    title: 'Mutating API endpoint lacks visible server-side authentication check',
    fixEstimateUsd: 100,
    fileFilter: /(api|routes?|functions?|handlers?|controllers?|server)/i,
    pattern: /(?:app|router)\.(?:post|put|patch|delete)\s*\(\s*['"`](?!\/(?:login|signin|sign-in|signup|register|webhook|health|auth|public|reset))/i,
    guard: (content, _line, filePath) => {
      if (/(?:test|spec)\./i.test(filePath)) return false;
      return !/(getUser|requireAuth|withAuth|verifyJwt|verifyToken|authenticate|isAuthenticated|authMiddleware|req\.user|session\.user|clerkAuth)/i.test(content);
    },
    summary: 'This state-changing route does not show an authentication middleware or session verification check in the file. Verify the caller is logged in and owns the target record.',
  },
  {
    id: 'xss-dom-sink',
    severity: 'HIGH',
    confidence: 0.87,
    category: 'XSS',
    title: 'Dangerous HTML or eval sink risks Cross-Site Scripting (XSS)',
    fixEstimateUsd: 70,
    pattern: /(?:dangerouslySetInnerHTML\s*=\s*\{\{?\s*__html|\.innerHTML\s*=|document\.write\s*\(|\beval\s*\(|new\s+Function\s*\()/i,
    guard: (content) => !/DOMPurify\.sanitize|sanitizeHtml/i.test(content),
    summary: 'Raw HTML injection or dynamic code evaluation runs directly in the browser. If any user-supplied text reaches this sink, attackers can hijack accounts and steal sessions.',
  },
  {
    id: 'wildcard-cors-credentials',
    severity: 'HIGH',
    confidence: 0.9,
    category: 'CORS',
    title: 'Overly permissive CORS configuration exposes API cross-origin',
    fixEstimateUsd: 55,
    pattern: /(?:Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"]|origin\s*:\s*(?:['"]\*['"]|true))/i,
    guard: (content, line) => {
      if (/(?:description|summary|evidence|title|fixPrompt)\s*:/i.test(line)) return false;
      return /credentials\s*:\s*true|Access-Control-Allow-Credentials/i.test(content) || /\*/.test(line);
    },
    summary: 'Wildcard or reflected CORS origins allow any website to call your endpoints from a visitor’s browser. Restrict origins to an explicit allowlist.',
  },
  {
    id: 'tls-verification-disabled',
    severity: 'MEDIUM',
    confidence: 0.92,
    category: 'Transport',
    title: 'TLS certificate verification disabled for outbound connections',
    fixEstimateUsd: 45,
    pattern: /(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|verify\s*=\s*False)/i,
    summary: 'Disabling TLS certificate checks exposes API calls and credentials to man-in-the-middle interception.',
  },
  {
    id: 'login-no-rate-limit',
    severity: 'MEDIUM',
    confidence: 0.78,
    category: 'Auth',
    title: 'No visible rate limiting on login or password-reset flow',
    fixEstimateUsd: 75,
    fileFilter: /(login|signin|sign-in|auth|signup|register|reset[-_]?password)/i,
    pattern: /(?:signInWithPassword|\/login\b|\/signin\b|type=['"]password['"])/i,
    guard: (content, line, filePath) => {
      if (/^\s*(?:import|export)\b/.test(line)) return false;
      if (/https?:\/\/(?:github\.com|accounts\.google\.com|appleid\.apple\.com)\//i.test(line)) return false;
      if (/type=['"]password['"]/i.test(line) && /\.(?:tsx|jsx|html)$/i.test(filePath)) return false;
      return !/rate[-_]?limit|throttle|turnstile|recaptcha|hcaptcha|captcha|maxAttempts|limiter/i.test(content);
    },
    summary: 'Authentication flows without rate limiting let bots brute-force passwords or spam password reset emails unchecked.',
  },
  {
    id: 'sensitive-local-storage',
    severity: 'MEDIUM',
    confidence: 0.84,
    category: 'Browser Safety',
    title: 'Sensitive token or credential saved in localStorage',
    fixEstimateUsd: 65,
    pattern: /localStorage\.setItem\s*\(\s*['"`][^'"`]*(?:token|password|secret|api[_-]?key|jwt|session)[^'"`]*['"`]/i,
    summary: 'Browser localStorage is readable by any injected script or malicious extension. Use HttpOnly, Secure, SameSite cookies for auth tokens instead.',
  },
  {
    id: 'hardcoded-credential',
    severity: 'HIGH',
    confidence: 0.83,
    category: 'Secrets',
    title: 'Hardcoded password or credential literal in code',
    fixEstimateUsd: 60,
    pattern: /(?:password|passwd|db_pass|admin_pass|jwt_secret)\s*[:=]\s*['"`][^'"`]{8,}['"`]/i,
    guard: (_c, line, filePath) =>
      !/(?:__tests__|\.(?:test|spec)\.[a-z]+$)/i.test(filePath) &&
      !/(?:process\.env|import\.meta\.env|example|placeholder|changeme|your[-_]|type\s*=|label|input)/i.test(line),
    summary: 'A literal password or signing secret is hardcoded in source code instead of being injected via a secret manager or environment variable.',
  },
  {
    id: 'debug-secret-log',
    severity: 'LOW',
    confidence: 0.76,
    category: 'Hygiene',
    title: 'Log statement may print sensitive tokens, keys, or passwords',
    fixEstimateUsd: 25,
    pattern: /console\.(?:log|debug|info)\s*\([^)]*(?:password|secret|api[_-]?key|access[_-]?token|authorization|service_role)/i,
    guard: (_c, line) => !/scrubSecrets|redact/i.test(line),
    summary: 'Logging sensitive values risks leaking credentials into cloud log aggregators, error trackers, or support exports.',
  },
  {
    id: 'jwt-none-or-decode-only',
    severity: 'CRITICAL',
    confidence: 0.93,
    category: 'Auth',
    title: 'JWT decoded without cryptographic signature verification (or alg:none allowed)',
    fixEstimateUsd: 115,
    pattern: /(?:jwt\.decode\s*\(|algorithms\s*:\s*\[[^\]]*['"`]none['"`])/i,
    guard: (content, line, filePath) => {
      if (/(?:test|spec)\./i.test(filePath)) return false;
      if (/algorithms\s*:\s*\[[^\]]*['"`]none['"`]/i.test(line)) return true;
      return !/jwt\.verify\s*\(|jwtVerify\s*\(|verifyJwt\s*\(/i.test(content);
    },
    summary: 'Decoding a JWT payload without verifying its signature (or permitting alg: "none") lets any attacker forge an admin or arbitrary user token.',
  },
  {
    id: 'idor-unscoped-lookup',
    severity: 'HIGH',
    confidence: 0.84,
    category: 'Auth',
    title: 'Record lookup by caller-supplied ID lacks visible ownership check',
    fixEstimateUsd: 95,
    fileFilter: /(api|routes?|handlers?|controllers?|server|functions?)/i,
    pattern: /(?:\.eq\s*\(\s*['"`]id['"`]\s*,\s*(?:req\.(?:params|body|query)|id\b)|findById(?:AndUpdate|AndDelete)?\s*\(\s*req\.(?:params|body|query)|findUnique\s*\(\s*\{\s*where\s*:\s*\{\s*id\s*:)/i,
    guard: (content, line, filePath, tainted) => {
      if (/(?:test|spec)\./i.test(filePath)) return false;
      if (!lineHasTaint(line, tainted) && !/req\.(?:params|body|query)/i.test(content)) return false;
      return !/(?:user_id|userId|owner_id|ownerId|tenant_id|tenantId|auth\.uid|requireAuditOwner|checkOwnership|assertOwner|organizationId)/i.test(
        content,
      );
    },
    summary: 'This endpoint loads or modifies a record using a caller-supplied ID without scoping the query to the authenticated user (IDOR). User A could read or overwrite User B’s data.',
  },
  {
    id: 'client-trusted-price',
    severity: 'CRITICAL',
    confidence: 0.9,
    category: 'Payments',
    title: 'Checkout or credit grant trusts price or amount sent from the client',
    fixEstimateUsd: 130,
    fileFilter: /(checkout|billing|payment|stripe|razorpay|order|credit|subscri)/i,
    pattern: /(?:amount|unit_amount|totalPrice|pricePaise|amountPaise|credits)\s*[:=]\s*(?:req\.body|body)\.(?:amount|price|total|totalPrice|unitAmount|credits|pricePaise)/i,
    guard: (content, _line, filePath) => {
      if (/(?:test|spec)\./i.test(filePath)) return false;
      return !/(?:BILLING_PLANS|PLAN_CATALOG|getBillingPlan|PRICE_MAP|catalog\.get|products\.retrieve)/i.test(
        content,
      );
    },
    summary: 'Your payment flow accepts a price, amount, or credit quantity directly from the browser request body. An attacker can modify the request to buy paid plans for ₹1 or grant unlimited credits.',
  },
  {
    id: 'mass-assignment-spread',
    severity: 'HIGH',
    confidence: 0.86,
    category: 'Injection',
    title: 'Unvalidated request body passed directly into database write (Mass Assignment)',
    fixEstimateUsd: 85,
    pattern: /(?:\.(?:insert|update|upsert|create)\s*\(\s*(?:req\.body|\{\s*\.\.\.req\.body)|data\s*:\s*req\.body)/i,
    guard: (content, _line, filePath) => {
      if (/(?:test|spec)\./i.test(filePath)) return false;
      return !/(?:\.safeParse\s*\(|\.parse\s*\(|zod|joi\.|yup\.|pickAllowedFields|ALLOWED_FIELDS)/i.test(
        content,
      );
    },
    summary: 'Spreading raw req.body directly into a database insert/update lets attackers inject privileged fields like role: "admin", isPaid: true, or credits: 99999.',
  },
  {
    id: 'open-redirect',
    severity: 'MEDIUM',
    confidence: 0.84,
    category: 'Injection',
    title: 'Redirect destination taken directly from unvalidated user input',
    fixEstimateUsd: 60,
    pattern: /(?:res\.redirect|NextResponse\.redirect|Response\.redirect)\s*\([^)]*(?:req\.query|req\.body|searchParams\.get)/i,
    guard: (content, _line, filePath) => {
      if (/(?:test|spec)\./i.test(filePath)) return false;
      return !/(?:startsWith\s*\(\s*['"]\/['"]\)|ALLOWED_REDIRECT|ALLOWED_ORIGINS|safeRedirect|isSafeRelativePath)/i.test(
        content,
      );
    },
    summary: 'Redirects built from unvalidated query or body parameters enable phishing attacks that bounce users from your trusted domain to a malicious site.',
  },
  {
    id: 'prototype-pollution',
    severity: 'HIGH',
    confidence: 0.86,
    category: 'Injection',
    title: 'Dynamic object property assignment risks Prototype Pollution',
    fixEstimateUsd: 90,
    pattern: /(?:target|dest|out|merged|result)\s*\[\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\]\s*=\s*(?:source|src|input|req\.body|patch|data)\s*\[/i,
    guard: (content, _line, filePath) => {
      if (/(?:test|spec)\./i.test(filePath)) return false;
      return !/(?:__proto__|constructor|prototype|Object\.create\s*\(\s*null\s*\)|new\s+Map)/i.test(
        content,
      );
    },
    summary: 'Copying arbitrary keys from untrusted input into a plain object without filtering __proto__, constructor, and prototype can corrupt application-wide behavior or bypass checks.',
  },
  {
    id: 'missing-webhook-idempotency',
    severity: 'HIGH',
    confidence: 0.82,
    category: 'Payments',
    title: 'Webhook handler grants value without visible event/payment idempotency check',
    fixEstimateUsd: 95,
    fileFilter: /(webhook|stripe|razorpay|billing)/i,
    pattern: /(?:payment\.captured|checkout\.session\.completed|invoice\.paid|subscription\.charged)/i,
    guard: (content, _line, filePath) => {
      if (/(?:test|spec)\./i.test(filePath)) return false;
      return !/(?:ON\s+CONFLICT|idempoten|razorpay_event_id|external_payment_id|processedEvents|event\.id|already\s+processed|duplicate)/i.test(
        content,
      );
    },
    summary: 'Payment providers retry webhooks automatically on network timeouts. Without tracking processed event/payment IDs uniquely, a retried event can double-credit users.',
  },
  {
    id: 'insecure-http-external',
    severity: 'LOW',
    confidence: 0.74,
    category: 'Transport',
    title: 'Plain HTTP URL used for external API or resource',
    fixEstimateUsd: 25,
    pattern: /['"`]http:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])[a-zA-Z0-9.-]+/,
    guard: (_c, line, filePath) =>
      !/(?:__tests__|\.(?:test|spec)\.[a-z]+$)/i.test(filePath) &&
      !/xmlns|w3\.org|schemas\.|example\.com|json-schema\.org/i.test(line),
    summary: 'External requests over plain http:// can be intercepted or tampered with on untrusted networks. Switch to https://.',
  },
];

export function scanFileForSast(
  filePath: string,
  content: string,
  depth: 'fast' | 'quick' | 'deep' = 'deep',
): Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> {
  const findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> = [];
  const lines = content.split(/\r?\n/);
  const taintVars = extractTaintedVars(lines);

  const activeRules =
    depth === 'fast'
      ? SAST_RULES.filter((r) => r.severity === 'CRITICAL' || r.severity === 'HIGH')
      : depth === 'quick'
        ? SAST_RULES.filter((r) => r.severity !== 'LOW')
        : SAST_RULES;

  for (const rule of activeRules) {
    if (rule.fileFilter && !rule.fileFilter.test(filePath)) continue;

    let hitsInFile = 0;
    for (let i = 0; i < lines.length; i++) {
      const rawLine = lines[i];
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*') || trimmed.startsWith('--')) {
        continue;
      }
      if (!rule.pattern.test(rawLine)) continue;
      if (rule.guard && !rule.guard(content, rawLine, filePath, taintVars)) continue;

      const redacted = redactLineSecrets(trimmed);
      const fingerprint = computeFindingFingerprint({
        ruleId: rule.id,
        file: filePath,
        snippet: redacted,
      });

      const taintedHit = lineHasTaint(rawLine, taintVars);
      const confidence = Math.min(
        0.98,
        Number((rule.confidence + (taintedHit ? 0.05 : 0)).toFixed(2)),
      );

      findings.push({
        id: `s1-${fingerprint}`,
        fingerprint,
        ruleId: rule.id,
        severity: rule.severity,
        confidence,
        category: rule.category,
        title: rule.title,
        summary: rule.summary,
        file: filePath,
        line: i + 1,
        snippet: redacted,
        evidence: taintedHit
          ? `Intra-file taint trace links user input to sink (${rule.id}).`
          : `Matched deterministic SAST rule ${rule.id}.`,
        codeContext: buildContext(lines, i),
        sourceStage: 'stage1_sast',
        fixEstimateUsd: rule.fixEstimateUsd,
        fixPrompt: '',
        toolPrompts: {} as NormalizedFinding['toolPrompts'],
      });

      hitsInFile++;
      if (hitsInFile >= 2) break; // keep per-file signal crisp on large repos
    }
  }

  return findings;
}
