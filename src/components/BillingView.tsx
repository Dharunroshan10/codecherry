import { useEffect, useState } from 'react';
import {
  ArrowLeft,
  Check,
  CreditCard,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Zap,
} from 'lucide-react';
import {
  BILLING_PLANS,
  formatInrFromPaise,
  type PlanKey,
  type PurchasablePlanKey,
} from '../lib/billing/plans';
import {
  createRazorpayOrder,
  createRazorpaySubscription,
  fetchWalletSummary,
  type WalletApiSummary,
} from '../lib/apiClient';
import { BrandMark } from './BrandMark';

declare global {
  interface Window {
    Razorpay?: new (options: Record<string, unknown>) => {
      open: () => void;
    };
  }
}

interface BillingViewProps {
  wallet: WalletApiSummary | null;
  isAuthenticated?: boolean;
  userEmail?: string | null;
  userName?: string | null;
  onWalletUpdated: (next: WalletApiSummary) => void;
  onRequireAuth?: () => void;
  onBack: () => void;
  highlightNotice?: string | null;
}

function loadRazorpayCheckoutScript(): Promise<boolean> {
  if (typeof window === 'undefined') return Promise.resolve(false);
  if (window.Razorpay) return Promise.resolve(true);

  return new Promise((resolve) => {
    const existing = document.querySelector<HTMLScriptElement>(
      'script[src="https://checkout.razorpay.com/v1/checkout.js"]',
    );
    if (existing) {
      existing.addEventListener('load', () => resolve(Boolean(window.Razorpay)));
      existing.addEventListener('error', () => resolve(false));
      return;
    }
    const script = document.createElement('script');
    script.src = 'https://checkout.razorpay.com/v1/checkout.js';
    script.async = true;
    script.onload = () => resolve(Boolean(window.Razorpay));
    script.onerror = () => resolve(false);
    document.body.appendChild(script);
  });
}

export function BillingView({
  wallet,
  isAuthenticated = false,
  userEmail,
  userName,
  onWalletUpdated,
  onRequireAuth,
  onBack,
  highlightNotice,
}: BillingViewProps) {
  const [busyPlan, setBusyPlan] = useState<PurchasablePlanKey | null>(null);
  const [polling, setPolling] = useState(false);
  const [banner, setBanner] = useState<{ kind: 'info' | 'error' | 'success'; text: string } | null>(
    highlightNotice ? { kind: 'info', text: highlightNotice } : null,
  );

  useEffect(() => {
    if (!isAuthenticated) return;
    void fetchWalletSummary().then((w) => {
      if (w) onWalletUpdated(w);
    });
  }, [isAuthenticated, onWalletUpdated]);

  async function pollWalletForCreditLanding(prevScans: number, prevChats: number) {
    setPolling(true);
    setBanner({
      kind: 'info',
      text: 'Payment captured — confirming webhook credit grant in your CodeCherry wallet...',
    });
    for (let attempt = 0; attempt < 12; attempt++) {
      await new Promise((r) => setTimeout(r, 2000));
      const fresh = await fetchWalletSummary();
      if (fresh) {
        onWalletUpdated(fresh);
        if (fresh.scansAvailable > prevScans || fresh.chatsAvailable > prevChats) {
          setPolling(false);
          setBanner({
            kind: 'success',
            text: `Credits added! You now have ${fresh.scansAvailable} AI scans and ${fresh.chatsAvailable} AI chat replies available.`,
          });
          return;
        }
      }
    }
    setPolling(false);
    setBanner({
      kind: 'info',
      text: 'Payment submitted. Razorpay webhook settlement may take a few seconds — click Refresh Wallet if credits have not appeared yet.',
    });
  }

  async function handleCheckout(planKey: PurchasablePlanKey) {
    if (!isAuthenticated && onRequireAuth) {
      onRequireAuth();
      return;
    }

    setBusyPlan(planKey);
    setBanner(null);

    try {
      const prevScans = wallet?.scansAvailable ?? 0;
      const prevChats = wallet?.chatsAvailable ?? 0;

      const scriptLoaded = await loadRazorpayCheckoutScript();
      if (!scriptLoaded || !window.Razorpay) {
        throw new Error('Unable to load Razorpay Checkout script. Check your network or ad blocker.');
      }

      const publicKey = (import.meta.env.VITE_RAZORPAY_KEY_ID || '').trim();

      if (planKey === 'pro_monthly') {
        const sub = await createRazorpaySubscription();
        const keyId = sub.keyId || publicKey;
        if (!keyId) throw new Error('Razorpay public key is not configured.');

        const rzp = new window.Razorpay({
          key: keyId,
          subscription_id: sub.subscriptionId,
          name: 'CodeCherry',
          description: `${sub.planName} · ${formatInrFromPaise(sub.amountPaise)}/mo`,
          prefill: {
            email: userEmail || undefined,
            name: userName || undefined,
          },
          theme: { color: '#10b981' },
          handler: () => {
            void pollWalletForCreditLanding(prevScans, prevChats);
          },
        });
        rzp.open();
      } else {
        const order = await createRazorpayOrder(planKey);
        const keyId = order.keyId || publicKey;
        if (!keyId) throw new Error('Razorpay public key is not configured.');

        const rzp = new window.Razorpay({
          key: keyId,
          amount: order.amountPaise,
          currency: order.currency,
          order_id: order.orderId,
          name: 'CodeCherry',
          description: `${order.planName} · ${formatInrFromPaise(order.amountPaise)}`,
          prefill: {
            email: userEmail || undefined,
            name: userName || undefined,
          },
          theme: { color: '#10b981' },
          handler: () => {
            void pollWalletForCreditLanding(prevScans, prevChats);
          },
        });
        rzp.open();
      }
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Unable to start Razorpay checkout.',
      });
    } finally {
      setBusyPlan(null);
    }
  }

  const allPlans: PlanKey[] = ['free', 'pro_monthly', 'launch_pass', 'topup_pack'];

  return (
    <div style={{ flex: 1, overflowY: 'auto', padding: '28px 24px 64px', minHeight: '100%' }}>
      <div style={{ maxWidth: 1120, margin: '0 auto' }}>
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
            marginBottom: 26,
            flexWrap: 'wrap',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <button
              type="button"
              onClick={onBack}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 8,
                padding: '8px 13px',
                borderRadius: 10,
                border: '1px solid var(--border-default)',
                background: 'var(--bg-surface)',
                color: 'var(--text-primary)',
                cursor: 'pointer',
                fontSize: 13.5,
              }}
            >
              <ArrowLeft size={15} />
              <span>{isAuthenticated ? 'Back to Workspace' : 'Back to Sign In'}</span>
            </button>
            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
              <BrandMark />
              <span style={{ fontWeight: 600, fontSize: 15 }}>CodeCherry</span>
            </div>
          </div>

          {isAuthenticated && (
            <button
              type="button"
              onClick={() => {
                setPolling(true);
                void fetchWalletSummary().then((w) => {
                  if (w) onWalletUpdated(w);
                  setPolling(false);
                });
              }}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 6,
                padding: '8px 12px',
                borderRadius: 10,
                border: '1px solid var(--border-default)',
                background: 'var(--bg-surface)',
                color: 'var(--text-muted)',
                cursor: 'pointer',
                fontSize: 13,
              }}
            >
              <RefreshCw size={14} className={polling ? 'spin' : undefined} />
              <span>Refresh Wallet</span>
            </button>
          )}
        </div>

        <div style={{ marginBottom: 28, maxWidth: 680 }}>
          <div
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 6,
              padding: '4px 10px',
              borderRadius: 999,
              fontSize: 12,
              fontWeight: 500,
              color: 'var(--accent-green)',
              background: 'var(--accent-green-soft)',
              border: '1px solid var(--accent-green-border)',
              marginBottom: 12,
            }}
          >
            <Sparkles size={13} />
            <span>Simple, transparent INR pricing · Powered by Razorpay</span>
          </div>
          <h1 style={{ fontSize: 32, fontWeight: 650, letterSpacing: '-0.025em', marginBottom: 8 }}>
            CodeCherry Pricing & Credits
          </h1>
          <p style={{ color: 'var(--text-muted)', fontSize: 14.5, lineHeight: 1.6 }}>
            Layer 1 deterministic security scans are always free (₹0 AI spend). Upgrade to{' '}
            <strong style={{ color: 'var(--text-white)' }}>Pro Monthly (₹1,100/month)</strong> or grab a one-time pack for full Layer 2 multi-pass AI audits, grounded fix prompts, and security chat.
          </p>
        </div>

        {banner && (
          <div
            role="status"
            style={{
              marginBottom: 20,
              padding: '12px 16px',
              borderRadius: 12,
              fontSize: 13.5,
              border:
                banner.kind === 'error'
                  ? '1px solid var(--sev-critical-border)'
                  : banner.kind === 'success'
                    ? '1px solid var(--accent-green-border)'
                    : '1px solid var(--border-default)',
              background:
                banner.kind === 'error'
                  ? 'var(--sev-critical-bg)'
                  : banner.kind === 'success'
                    ? 'var(--accent-green-soft)'
                    : 'var(--bg-surface)',
              color:
                banner.kind === 'error'
                  ? 'var(--sev-critical-text)'
                  : banner.kind === 'success'
                    ? 'var(--accent-green)'
                    : 'var(--text-primary)',
            }}
          >
            {banner.text}
          </div>
        )}

        {/* Current Wallet Summary Strip (visible when signed in) */}
        {isAuthenticated && (
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))',
              gap: 12,
              marginBottom: 28,
            }}
          >
            {[
              { label: 'Active Plan', value: (wallet?.plan ?? 'free').replace('_', ' ').toUpperCase() },
              { label: 'AI Scans Available', value: String(wallet?.scansAvailable ?? 0) },
              { label: 'Fix Unlocks Available', value: String(wallet?.fixUnlocksAvailable ?? 1) },
              { label: 'AI Chat Replies', value: String(wallet?.chatsAvailable ?? 3) },
            ].map((stat) => (
              <div
                key={stat.label}
                style={{
                  padding: '14px 16px',
                  borderRadius: 14,
                  background: 'var(--bg-surface)',
                  border: '1px solid var(--border-subtle)',
                  boxShadow: 'var(--rim-top)',
                }}
              >
                <div style={{ fontSize: 11.5, color: 'var(--text-dim)', marginBottom: 4 }}>
                  {stat.label}
                </div>
                <div style={{ fontSize: 20, fontWeight: 600, fontVariantNumeric: 'tabular-nums' }}>
                  {stat.value}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* 4-Card Pricing Grid */}
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(245px, 1fr))',
            gap: 16,
          }}
        >
          {allPlans.map((key) => {
            const plan = BILLING_PLANS[key];
            const isFree = key === 'free';
            const isHighlighted = Boolean(plan.highlighted);
            const isLoading = busyPlan === key;
            const isCurrentFree = isFree && isAuthenticated && (wallet?.plan ?? 'free') === 'free';

            return (
              <section
                key={plan.key}
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  justifyContent: 'space-between',
                  padding: 22,
                  borderRadius: 18,
                  background: isHighlighted ? 'var(--bg-surface-elevated)' : 'var(--bg-surface)',
                  border: isHighlighted
                    ? '1.5px solid var(--accent-green-border)'
                    : '1px solid var(--border-default)',
                  boxShadow: 'var(--rim-top)',
                }}
              >
                <div>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 8,
                      marginBottom: 10,
                    }}
                  >
                    <span style={{ fontSize: 17, fontWeight: 600 }}>{plan.name}</span>
                    {isHighlighted && (
                      <span
                        style={{
                          fontSize: 11,
                          fontWeight: 600,
                          padding: '3px 9px',
                          borderRadius: 999,
                          background: 'var(--accent-green-soft)',
                          color: 'var(--accent-green)',
                          border: '1px solid var(--accent-green-border)',
                        }}
                      >
                        Most Popular
                      </span>
                    )}
                  </div>

                  <p style={{ fontSize: 13, color: 'var(--text-muted)', minHeight: 40, marginBottom: 16 }}>
                    {plan.tagline}
                  </p>

                  <div style={{ display: 'flex', alignItems: 'baseline', gap: 6, marginBottom: 18 }}>
                    <span style={{ fontSize: 30, fontWeight: 700, letterSpacing: '-0.02em' }}>
                      {formatInrFromPaise(plan.pricePaise)}
                    </span>
                    <span style={{ fontSize: 13, color: 'var(--text-dim)' }}>{plan.intervalLabel}</span>
                  </div>

                  <ul style={{ listStyle: 'none', padding: 0, margin: '0 0 22px', display: 'grid', gap: 9 }}>
                    {plan.features.map((feat) => (
                      <li
                        key={feat}
                        style={{
                          display: 'flex',
                          alignItems: 'flex-start',
                          gap: 8,
                          fontSize: 13,
                          color: 'var(--text-body)',
                        }}
                      >
                        <Check size={15} style={{ color: 'var(--accent-green)', flexShrink: 0, marginTop: 2 }} />
                        <span>{feat}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                {isFree ? (
                  <button
                    type="button"
                    onClick={onBack}
                    style={{
                      width: '100%',
                      display: 'inline-flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      gap: 8,
                      padding: '11px 16px',
                      borderRadius: 11,
                      border: '1px solid var(--border-default)',
                      background: 'transparent',
                      color: 'var(--text-primary)',
                      fontWeight: 600,
                      fontSize: 13.5,
                      cursor: 'pointer',
                    }}
                  >
                    <span>{isCurrentFree ? 'Current Plan' : 'Start Free'}</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={busyPlan !== null}
                    onClick={() => void handleCheckout(key)}
                    style={{
                      width: '100%',
                      display: 'inline-flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      gap: 8,
                      padding: '11px 16px',
                      borderRadius: 11,
                      border: isHighlighted ? 'none' : '1px solid var(--border-strong)',
                      background: isHighlighted ? 'var(--btn-primary-bg)' : 'var(--bg-surface-elevated)',
                      color: isHighlighted ? 'var(--btn-primary-text)' : 'var(--text-white)',
                      fontWeight: 600,
                      fontSize: 13.5,
                      cursor: busyPlan !== null ? 'wait' : 'pointer',
                    }}
                  >
                    {key === 'pro_monthly' ? (
                      <Sparkles size={15} />
                    ) : key === 'topup_pack' ? (
                      <Zap size={15} />
                    ) : (
                      <CreditCard size={15} />
                    )}
                    <span>
                      {isLoading
                        ? 'Opening Razorpay...'
                        : !isAuthenticated
                          ? key === 'pro_monthly'
                            ? 'Sign in to Subscribe (₹1,100/mo)'
                            : `Sign in to Buy ${plan.name}`
                          : key === 'pro_monthly'
                            ? 'Subscribe · ₹1,100/mo'
                            : `Buy ${plan.name}`}
                    </span>
                  </button>
                )}
              </section>
            );
          })}
        </div>

        <div
          style={{
            marginTop: 24,
            padding: '14px 18px',
            borderRadius: 14,
            border: '1px solid var(--border-subtle)',
            background: 'var(--bg-surface)',
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            fontSize: 12.5,
            color: 'var(--text-muted)',
          }}
        >
          <ShieldCheck size={17} style={{ color: 'var(--accent-green)', flexShrink: 0 }} />
          <span>
            Zero credit loss guarantee: credits are atomically held before AI runs and automatically released if an upstream AI provider error occurs. All Razorpay payments are verified server-side via HMAC-SHA256 webhooks.
          </span>
        </div>
      </div>
    </div>
  );
}
