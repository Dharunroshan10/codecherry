/**
 * Single server-side source of truth for CodeCherry billing plans & credit bundles.
 * NEVER accept prices, credit counts, or AI budget ceilings from frontend payloads.
 * All monetary amounts are strictly integer INR paise (1 INR = 100 paise).
 */

export type WalletPlanTier = 'free' | 'launch_pass' | 'pro_monthly';
export type PurchasablePlanKey = 'launch_pass' | 'pro_monthly' | 'topup_pack';
export type PlanKey = 'free' | PurchasablePlanKey;

export interface BillingPlanSpec {
  key: PlanKey;
  name: string;
  tagline: string;
  billingKind: 'free' | 'razorpay_order' | 'razorpay_subscription';
  /** Price in integer INR paise (1 INR = 100 paise). */
  pricePaise: number;
  currency: 'INR';
  /** Display interval label for UI only. */
  intervalLabel: string;
  scansGranted: number;
  /** Unlimited fix unlocks on paid audits represented as high integer grant (checked alongside plan). */
  fixUnlocksGranted: number;
  unlimitedFixUnlocksOnPaidAudits: boolean;
  chatsGranted: number;
  /** Hard per-grant AI API cost ceiling in integer INR paise (protects >=85% gross margin). */
  aiBudgetPaiseGranted: number;
  /** Subscription renewal period in days (null for one-time / free). */
  periodDays: number | null;
  features: readonly string[];
  highlighted?: boolean;
}

export const BILLING_PLANS: Record<PlanKey, BillingPlanSpec> = {
  free: {
    key: 'free',
    name: 'Free Starter',
    tagline: 'Deterministic Layer 1 security scans at $0 AI cost.',
    billingKind: 'free',
    pricePaise: 0,
    currency: 'INR',
    intervalLabel: 'forever',
    scansGranted: 0,
    fixUnlocksGranted: 1,
    unlimitedFixUnlocksOnPaidAudits: false,
    chatsGranted: 3,
    aiBudgetPaiseGranted: 500, // ₹5 lifetime AI budget ceiling
    periodDays: null,
    features: [
      'Unlimited Layer 1 deterministic static & secret scans',
      '1 lifetime sample AI Fix Prompt unlock',
      '3 lifetime grounded AI chat replies',
      'AST dependency graph & blast radius score',
    ],
  },
  launch_pass: {
    key: 'launch_pass',
    name: 'Launch Pass',
    tagline: 'One-time audit pack for founders shipping to production.',
    billingKind: 'razorpay_order',
    pricePaise: 199_900, // ₹1,999
    currency: 'INR',
    intervalLabel: 'one-time',
    scansGranted: 10,
    fixUnlocksGranted: 500,
    unlimitedFixUnlocksOnPaidAudits: true,
    chatsGranted: 50,
    aiBudgetPaiseGranted: 30_000, // ₹300 hard AI cost cap (>=85% gross margin)
    periodDays: null,
    features: [
      '10 full Layer 2 AI multi-pass security scans',
      'Unlimited Fix Prompt unlocks on paid audits',
      '50 grounded AI security chat replies',
      'Pass A triage + Pass B review + Pass C hallucination judge',
    ],
  },
  pro_monthly: {
    key: 'pro_monthly',
    name: 'Pro Monthly',
    tagline: 'Continuous AI security reviews as you ship every week.',
    billingKind: 'razorpay_subscription',
    pricePaise: 110_000, // ₹1,100/mo
    currency: 'INR',
    intervalLabel: '/month',
    scansGranted: 30,
    fixUnlocksGranted: 1500,
    unlimitedFixUnlocksOnPaidAudits: true,
    chatsGranted: 150,
    aiBudgetPaiseGranted: 16_500, // ₹165 monthly cycle AI cost cap (locks 85% gross margin)
    periodDays: 30,
    highlighted: true,
    features: [
      '30 full Layer 2 AI security scans per month',
      'Unlimited Fix Prompt unlocks on paid audits',
      '150 grounded AI chat replies per billing cycle',
      'Priority model routing & continuous re-scan verification',
    ],
  },
  topup_pack: {
    key: 'topup_pack',
    name: 'Top-Up Pack',
    tagline: 'Instant extra AI scan and chat credits whenever you need them.',
    billingKind: 'razorpay_order',
    pricePaise: 49_900, // ₹499
    currency: 'INR',
    intervalLabel: 'one-time',
    scansGranted: 5,
    fixUnlocksGranted: 250,
    unlimitedFixUnlocksOnPaidAudits: true,
    chatsGranted: 25,
    aiBudgetPaiseGranted: 8_000, // ₹80 AI cost cap
    periodDays: null,
    features: [
      '5 full Layer 2 AI security scans',
      '25 grounded AI security chat replies',
      'Never expires — stacks with any existing wallet balance',
    ],
  },
};

export const ORDER_PLAN_KEYS: readonly PurchasablePlanKey[] = ['launch_pass', 'topup_pack'];
export const SUBSCRIPTION_PLAN_KEYS: readonly PurchasablePlanKey[] = ['pro_monthly'];

export function isPurchasableOrderPlan(key: string): key is 'launch_pass' | 'topup_pack' {
  return key === 'launch_pass' || key === 'topup_pack';
}

export function isSubscriptionPlan(key: string): key is 'pro_monthly' {
  return key === 'pro_monthly';
}

export function getBillingPlan(key: string): BillingPlanSpec | null {
  if (key in BILLING_PLANS) {
    return BILLING_PLANS[key as PlanKey];
  }
  return null;
}

/**
 * Formats integer INR paise into human-readable rupee string (e.g., 199900 -> "₹1,999.00" or "₹1,999").
 * Pure integer division & remainder — never uses floating-point division for accounting.
 */
export function formatInrFromPaise(paise: number, showZeroDecimals = false): string {
  const safe = Math.trunc(paise);
  const negative = safe < 0;
  const abs = Math.abs(safe);
  const rupees = Math.floor(abs / 100);
  const remPaise = abs % 100;
  const formattedRupees = rupees.toLocaleString('en-IN');
  const suffix = remPaise === 0 && !showZeroDecimals ? '' : `.${String(remPaise).padStart(2, '0')}`;
  return `${negative ? '-' : ''}₹${formattedRupees}${suffix}`;
}
