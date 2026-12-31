export interface BenchmarkFile {
  path: string;
  content: string;
}

export interface BenchmarkCase {
  id: string;
  title: string;
  category: string;
  expectedVulnerable: boolean;
  expectedRuleIds?: string[];
  expectAttackChain?: boolean;
  expectVaccineVerified?: boolean;
  files: BenchmarkFile[];
}

// Synthetic secret builders avoid triggering repository secret scanners on fixture files.
const fakeOpenAiKey = () => ['sk', 'proj', 'TESTFAKE0123456789abcdefghijklmnopqrstuvwxyz'].join('-');
const fakeStripeLiveKey = () => ['sk', 'live', '51FAKE000000000000000000000000000'].join('_');
const fakeAwsAccessKey = () => ['AKIA', 'FAKE0123456789AB'].join('');

export const CODECHERRY_BENCHMARK_CASES: BenchmarkCase[] = [
  // =========================================================================
  // 22 VULNERABLE SAAS CASES (True Positive Recall)
  // =========================================================================
  {
    id: 'BENCH-V01',
    title: 'Supabase permissive RLS USING (true)',
    category: 'Database RLS',
    expectedVulnerable: true,
    expectedRuleIds: ['permissive-rls'],
    expectAttackChain: true,
    expectVaccineVerified: true,
    files: [
      {
        path: 'supabase/migrations/0003_customers.sql',
        content: `ALTER TABLE customers ENABLE ROW LEVEL SECURITY;\nCREATE POLICY open_customers ON customers FOR SELECT USING (true);\n`,
      },
    ],
  },
  {
    id: 'BENCH-V02',
    title: 'SQL injection via template interpolation',
    category: 'SQL Injection',
    expectedVulnerable: true,
    expectedRuleIds: ['sql-injection'],
    expectVaccineVerified: true,
    files: [
      {
        path: 'server/routes/search.ts',
        content: `export async function searchUsers(req: any, db: any) {\n  const email = req.query.email;\n  return db.query(\`SELECT * FROM users WHERE email = '\${email}'\`);\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-V03',
    title: 'NoSQL operator injection from req.body',
    category: 'NoSQL Injection',
    expectedVulnerable: true,
    expectedRuleIds: ['nosql-injection'],
    files: [
      {
        path: 'server/routes/mongoLogin.ts',
        content: `export async function login(req: any, Users: any) {\n  return Users.findOne(req.body);\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-V04',
    title: 'OS command injection with exec interpolation',
    category: 'Command Injection',
    expectedVulnerable: true,
    expectedRuleIds: ['command-injection'],
    files: [
      {
        path: 'server/routes/convert.ts',
        content: `import { exec } from 'node:child_process';\nexport function convert(req: any) {\n  const file = req.query.file;\n  exec(\`ffmpeg -i \${file} out.mp4\`);\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-V05',
    title: 'SSRF via unvalidated user-controlled fetch URL',
    category: 'SSRF',
    expectedVulnerable: true,
    expectedRuleIds: ['ssrf-unvalidated-fetch'],
    files: [
      {
        path: 'server/routes/preview.ts',
        content: `export async function fetchPreview(req: any) {\n  const targetUrl = req.query.url;\n  return fetch(targetUrl);\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-V06',
    title: 'Stored DOM XSS via dangerouslySetInnerHTML',
    category: 'XSS',
    expectedVulnerable: true,
    expectedRuleIds: ['xss-dom-sink'],
    expectVaccineVerified: true,
    files: [
      {
        path: 'src/components/Bio.tsx',
        content: `export function Bio({ html }: { html: string }) {\n  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-V07',
    title: 'Stripe webhook missing signature verification',
    category: 'Payments',
    expectedVulnerable: true,
    expectedRuleIds: ['unverified-webhook'],
    expectVaccineVerified: true,
    files: [
      {
        path: 'api/stripe-webhook.ts',
        content: `export async function handler(req: any, db: any) {\n  const event = req.body;\n  if (event.type === 'checkout.session.completed') {\n    await db.grantPro(event.data.object.client_reference_id);\n  }\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-V08',
    title: 'Razorpay webhook missing HMAC verification & idempotency',
    category: 'Payments',
    expectedVulnerable: true,
    expectedRuleIds: ['unverified-webhook', 'missing-webhook-idempotency'],
    files: [
      {
        path: 'api/razorpay-webhook.ts',
        content: `export async function POST(req: any, db: any) {\n  const payload = await req.json();\n  if (payload.event === 'payment.captured') {\n    await db.addCredits(payload.user_id, 10);\n  }\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-V09',
    title: 'Client-trusted checkout price amount',
    category: 'Payments',
    expectedVulnerable: true,
    expectedRuleIds: ['client-trusted-price'],
    expectVaccineVerified: true,
    files: [
      {
        path: 'server/routes/checkout.ts',
        content: `export async function createCheckout(req: any, stripe: any) {\n  const amount = req.body.amount;\n  return stripe.paymentIntents.create({ amount, currency: 'inr' });\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-V10',
    title: 'IDOR unscoped record lookup by req.params.id',
    category: 'Auth / IDOR',
    expectedVulnerable: true,
    expectedRuleIds: ['idor-unscoped-lookup'],
    files: [
      {
        path: 'server/routes/invoices.ts',
        content: `export async function getInvoice(req: any, supabase: any) {\n  const id = req.params.id;\n  return supabase.from('invoices').select('*').eq('id', id).single();\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-V11',
    title: 'JWT decoded without signature verification',
    category: 'Auth / JWT',
    expectedVulnerable: true,
    expectedRuleIds: ['jwt-none-or-decode-only'],
    expectVaccineVerified: true,
    files: [
      {
        path: 'server/middleware/session.ts',
        content: `import jwt from 'jsonwebtoken';\nexport function readSession(token: string) {\n  return jwt.decode(token);\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-V12',
    title: 'JWT explicitly allows alg: none',
    category: 'Auth / JWT',
    expectedVulnerable: true,
    expectedRuleIds: ['jwt-none-or-decode-only'],
    expectVaccineVerified: true,
    files: [
      {
        path: 'server/auth/verify.ts',
        content: `import jwt from 'jsonwebtoken';\nexport function check(token: string) {\n  return jwt.verify(token, 'x', { algorithms: ['none', 'HS256'] });\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-V13',
    title: 'Open redirect from req.query parameter',
    category: 'Open Redirect',
    expectedVulnerable: true,
    expectedRuleIds: ['open-redirect'],
    expectVaccineVerified: true,
    files: [
      {
        path: 'server/routes/redirect.ts',
        content: `export function go(req: any, res: any) {\n  return res.redirect(req.query.next);\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-V14',
    title: 'Mass assignment via raw req.body spread into DB update',
    category: 'Mass Assignment',
    expectedVulnerable: true,
    expectedRuleIds: ['mass-assignment-spread'],
    expectVaccineVerified: true,
    files: [
      {
        path: 'server/routes/profile.ts',
        content: `export async function updateProfile(req: any, db: any) {\n  return db.from('profiles').update({ ...req.body });\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-V15',
    title: 'Hardcoded OpenAI secret key in frontend component',
    category: 'Secrets',
    expectedVulnerable: true,
    files: [
      {
        path: 'src/lib/ai.ts',
        content: `export const OPENAI_KEY = "${fakeOpenAiKey()}";\n`,
      },
    ],
  },
  {
    id: 'BENCH-V16',
    title: 'Hardcoded Stripe live secret key in backend route',
    category: 'Secrets',
    expectedVulnerable: true,
    files: [
      {
        path: 'server/billing/stripe.ts',
        content: `const stripeKey = "${fakeStripeLiveKey()}";\nexport default stripeKey;\n`,
      },
    ],
  },
  {
    id: 'BENCH-V17',
    title: 'Hardcoded AWS Access Key ID',
    category: 'Secrets',
    expectedVulnerable: true,
    files: [
      {
        path: 'server/storage/s3.ts',
        content: `export const awsKey = "${fakeAwsAccessKey()}";\n`,
      },
    ],
  },
  {
    id: 'BENCH-V18',
    title: 'Wildcard CORS with credentials enabled',
    category: 'CORS',
    expectedVulnerable: true,
    expectedRuleIds: ['wildcard-cors-credentials'],
    expectVaccineVerified: true,
    files: [
      {
        path: 'server/cors.ts',
        content: `export const corsConfig = { origin: '*', credentials: true };\n`,
      },
    ],
  },
  {
    id: 'BENCH-V19',
    title: 'Disabled TLS certificate verification',
    category: 'Transport',
    expectedVulnerable: true,
    expectedRuleIds: ['tls-verification-disabled'],
    expectVaccineVerified: true,
    files: [
      {
        path: 'server/httpClient.ts',
        content: `export const agentOptions = { rejectUnauthorized: false };\n`,
      },
    ],
  },
  {
    id: 'BENCH-V20',
    title: 'Prototype pollution in dynamic object merge',
    category: 'Prototype Pollution',
    expectedVulnerable: true,
    expectedRuleIds: ['prototype-pollution'],
    files: [
      {
        path: 'server/utils/merge.ts',
        content: `export function applyPatch(target: any, source: any) {\n  for (const k of Object.keys(source)) {\n    target[k] = source[k];\n  }\n  return target;\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-V21',
    title: 'Unauthenticated mutating Express POST endpoint',
    category: 'Missing Auth',
    expectedVulnerable: true,
    expectedRuleIds: ['missing-auth-mutation'],
    files: [
      {
        path: 'server/routes/admin.ts',
        content: `import express from 'express';\nconst router = express.Router();\nrouter.post('/delete-tenant', async (req, res) => {\n  res.json({ deleted: req.body.tenantId });\n});\n`,
      },
    ],
  },
  {
    id: 'BENCH-V22',
    title: 'Multi-hop Attack Chain: public API route -> service -> SQLi sink',
    category: 'Attack Chain',
    expectedVulnerable: true,
    expectedRuleIds: ['sql-injection'],
    expectAttackChain: true,
    expectVaccineVerified: true,
    files: [
      {
        path: 'server/routes/orders.ts',
        content: `import { findOrder } from '../services/orderService.ts';\nexport async function getOrder(req: any, res: any) {\n  const row = await findOrder(req.query.orderId);\n  res.json(row);\n}\n`,
      },
      {
        path: 'server/services/orderService.ts',
        content: `export async function findOrder(orderId: string) {\n  return db.query(\`SELECT * FROM orders WHERE id = '\${orderId}'\`);\n}\n`,
      },
    ],
  },

  // =========================================================================
  // 10 SAFE NEGATIVE-CONTROL CASES (Zero False-Positive Precision)
  // =========================================================================
  {
    id: 'BENCH-S01',
    title: 'Parameterized SQL query ($1)',
    category: 'Negative Control: SQL',
    expectedVulnerable: false,
    files: [
      {
        path: 'server/routes/safeUsers.ts',
        content: `export async function findUser(req: any, db: any) {\n  const email = req.query.email;\n  return db.query('SELECT id, email FROM users WHERE email = $1', [email]);\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-S02',
    title: 'Strict Supabase RLS policy scoped to auth.uid()',
    category: 'Negative Control: RLS',
    expectedVulnerable: false,
    files: [
      {
        path: 'supabase/migrations/0001_safe.sql',
        content: `ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;\nCREATE POLICY owner_only ON invoices FOR SELECT TO authenticated USING ((select auth.uid()) = user_id);\n`,
      },
    ],
  },
  {
    id: 'BENCH-S03',
    title: 'DOMPurify-sanitized HTML rendering',
    category: 'Negative Control: XSS',
    expectedVulnerable: false,
    files: [
      {
        path: 'src/components/SafeBio.tsx',
        content: `import DOMPurify from 'dompurify';\nexport function SafeBio({ html }: { html: string }) {\n  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-S04',
    title: 'SSRF-guarded outbound fetch with assertSafeExternalUrl',
    category: 'Negative Control: SSRF',
    expectedVulnerable: false,
    files: [
      {
        path: 'server/routes/safePreview.ts',
        content: `import { assertSafeExternalUrl, safeFetch } from '../security/ssrfGuard.ts';\nexport async function fetchPreview(req: any) {\n  const targetUrl = String(req.query.url);\n  await assertSafeExternalUrl(targetUrl);\n  return safeFetch(targetUrl);\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-S05',
    title: 'HMAC-verified idempotent webhook handler',
    category: 'Negative Control: Payments',
    expectedVulnerable: false,
    files: [
      {
        path: 'api/safe-webhook.ts',
        content: `import crypto from 'node:crypto';\nexport async function POST(req: any, db: any) {\n  const sig = req.headers['x-razorpay-signature'];\n  const expected = crypto.createHmac('sha256', process.env.RAZORPAY_WEBHOOK_SECRET!).update(req.rawBody).digest('hex');\n  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return { status: 400 };\n  const payload = JSON.parse(req.rawBody);\n  if (payload.event === 'payment.captured') {\n    await db.query('INSERT INTO razorpay_transactions (razorpay_event_id) VALUES ($1) ON CONFLICT DO NOTHING', [payload.id]);\n  }\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-S06',
    title: 'Server-side catalog price resolution',
    category: 'Negative Control: Pricing',
    expectedVulnerable: false,
    files: [
      {
        path: 'server/routes/safeCheckout.ts',
        content: `import { getBillingPlan } from '../../src/lib/billing/plans.ts';\nexport async function createCheckout(req: any, stripe: any) {\n  const plan = getBillingPlan(req.body.planKey);\n  if (!plan) throw new Error('Invalid plan');\n  return stripe.paymentIntents.create({ amount: plan.pricePaise, currency: 'inr' });\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-S07',
    title: 'IDOR-protected lookup with requireAuditOwner',
    category: 'Negative Control: IDOR',
    expectedVulnerable: false,
    files: [
      {
        path: 'server/routes/safeInvoices.ts',
        content: `export async function getInvoice(req: any, supabase: any) {\n  const id = req.params.id;\n  return supabase.from('invoices').select('*').eq('id', id).eq('user_id', req.user.id).single();\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-S08',
    title: 'JWT verified with explicit HS256 algorithm',
    category: 'Negative Control: JWT',
    expectedVulnerable: false,
    files: [
      {
        path: 'server/auth/safeVerify.ts',
        content: `import jwt from 'jsonwebtoken';\nexport function check(token: string) {\n  return jwt.verify(token, process.env.JWT_SECRET!, { algorithms: ['HS256'] });\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-S09',
    title: 'Allowlisted relative redirect check',
    category: 'Negative Control: Redirect',
    expectedVulnerable: false,
    files: [
      {
        path: 'server/routes/safeRedirect.ts',
        content: `export function go(req: any, res: any) {\n  const raw = String(req.query.next || '/');\n  const safe = raw.startsWith('/') && !raw.startsWith('//') ? raw : '/';\n  return res.redirect(safe);\n}\n`,
      },
    ],
  },
  {
    id: 'BENCH-S10',
    title: 'Zod-validated DB insert preventing mass assignment',
    category: 'Negative Control: Mass Assignment',
    expectedVulnerable: false,
    files: [
      {
        path: 'server/routes/safeProfile.ts',
        content: `import { z } from 'zod';\nconst schema = z.object({ displayName: z.string().max(80) });\nexport async function updateProfile(req: any, db: any) {\n  const parsed = schema.safeParse(req.body);\n  if (!parsed.success) return { status: 400 };\n  return db.from('profiles').update(parsed.data);\n}\n`,
      },
    ],
  },
];
