import { useEffect, useState } from 'react';
import {
  ArrowLeft,
  Check,
  Crown,
  RefreshCw,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import {
  BILLING_PLANS,
  formatInrFromPaise,
  type PlanKey,
  type PurchasablePlanKey,
} from '../lib/billing/plans';
import {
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

  const isSubscribed = Boolean(
    isAuthenticated &&
      wallet &&
      (wallet.plan === 'pro_monthly' || wallet.subscriptionStatus === 'active'),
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
      text: 'Payment captured — activating your Pro subscription and adding credits to your CodeCherry wallet...',
    });
    for (let attempt = 0; attempt < 12; attempt++) {
      await new Promise((r) => setTimeout(r, 2000));
      const fresh = await fetchWalletSummary();
      if (fresh) {
        onWalletUpdated(fresh);
        if (
          fresh.plan === 'pro_monthly' ||
          fresh.subscriptionStatus === 'active' ||
          fresh.scansAvailable > prevScans ||
          fresh.chatsAvailable > prevChats
        ) {
          setPolling(false);
          setBanner({
            kind: 'success',
            text: `You're subscribed to CodeCherry Pro! ${fresh.scansAvailable} AI scans and ${fresh.chatsAvailable} AI chats are ready.`,
          });
          return;
        }
      }
    }
    setPolling(false);
    setBanner({
      kind: 'info',
      text: 'Payment submitted. Razorpay webhook confirmation may take a few seconds — click Refresh Wallet if your Pro badge has not appeared yet.',
    });
  }

  async function handleSubscribePro() {
    if (!isAuthenticated && onRequireAuth) {
      onRequireAuth();
      return;
    }

    setBusyPlan('pro_monthly');
    setBanner(null);

    try {
      const prevScans = wallet?.scansAvailable ?? 0;
      const prevChats = wallet?.chatsAvailable ?? 0;

      const scriptLoaded = await loadRazorpayCheckoutScript();
      if (!scriptLoaded || !window.Razorpay) {
        throw new Error('Unable to load Razorpay Checkout script. Check your network or ad blocker.');
      }

      const publicKey = (import.meta.env.VITE_RAZORPAY_KEY_ID || '').trim();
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
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Unable to start Razorpay checkout.',
      });
    } finally {
      setBusyPlan(null);
    }
  }

  const twoPlans: PlanKey[] = ['free', 'pro_monthly'];

  return (
    <div style={{ flex: 1, overflowY: 'auto', padding: '32px 24px 72px', minHeight: '100%' }}>
      <div style={{ maxWidth: 940, margin: '0 auto' }}>
        {/* Header Bar */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
            marginBottom: 32,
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
              {isSubscribed && (
                <span
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 5,
                    padding: '3px 10px',
                    borderRadius: 999,
                    fontSize: 11.5,
                    fontWeight: 600,
                    color: 'var(--accent-green)',
                    background: 'var(--accent-green-soft)',
                    border: '1px solid var(--accent-green-border)',
                  }}
                >
                  <Crown size={12} />
                  <span>Subscribed · Pro</span>
                </span>
              )}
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

        {/* Hero Heading */}
        <div style={{ textAlign: 'center', maxWidth: 620, margin: '0 auto 36px' }}>
          <div
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 6,
              padding: '5px 12px',
              borderRadius: 999,
              fontSize: 12,
              fontWeight: 500,
              color: 'var(--accent-green)',
              background: 'var(--accent-green-soft)',
              border: '1px solid var(--accent-green-border)',
              marginBottom: 14,
            }}
          >
            <Sparkles size={13} />
            <span>Simple, transparent INR pricing · Powered by Razorpay</span>
          </div>
          <h1 style={{ fontSize: 36, fontWeight: 650, letterSpacing: '-0.03em', marginBottom: 10 }}>
            Start free. Go Pro when you ship.
          </h1>
          <p style={{ color: 'var(--text-muted)', fontSize: 15, lineHeight: 1.6 }}>
            Layer 1 deterministic security scans are always free. Upgrade to{' '}
            <strong style={{ color: 'var(--text-white)' }}>CodeCherry Pro (₹1,100/month)</strong> for full Layer 2 multi-pass AI audits, unlimited fix prompts, and grounded security chat.
          </p>
        </div>

        {banner && (
          <div
            role="status"
            style={{
              marginBottom: 24,
              padding: '13px 18px',
              borderRadius: 14,
              fontSize: 14,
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

        {/* Two Big Pricing Cards */}
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))',
            gap: 24,
            alignItems: 'stretch',
          }}
        >
          {twoPlans.map((key) => {
            const plan = BILLING_PLANS[key];
            const isFree = key === 'free';
            const isPro = key === 'pro_monthly';
            const isLoading = busyPlan === 'pro_monthly' && isPro;

            return (
              <section
                key={plan.key}
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  justifyContent: 'space-between',
                  padding: '34px 32px',
                  borderRadius: 22,
                  minHeight: 460,
                  background: isPro
                    ? 'linear-gradient(180deg, rgba(16, 185, 129, 0.08) 0%, rgba(20, 20, 25, 0.96) 36%)'
                    : 'var(--bg-surface)',
                  border: isPro
                    ? '1.5px solid var(--accent-green-border)'
                    : '1px solid var(--border-default)',
                  boxShadow: isPro
                    ? '0 24px 64px rgba(0, 0, 0, 0.45), var(--rim-top-strong)'
                    : '0 16px 40px rgba(0, 0, 0, 0.3), var(--rim-top)',
                }}
              >
                <div>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 10,
                      marginBottom: 12,
                    }}
                  >
                    <span style={{ fontSize: 22, fontWeight: 650, letterSpacing: '-0.015em' }}>
                      {isFree ? 'Free' : 'CodeCherry Pro'}
                    </span>

                    {isPro && isSubscribed ? (
                      <span
                        style={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: 5,
                          fontSize: 12,
                          fontWeight: 650,
                          padding: '5px 12px',
                          borderRadius: 999,
                          background: 'var(--accent-green-soft)',
                          color: 'var(--accent-green)',
                          border: '1px solid var(--accent-green-border)',
                        }}
                      >
                        <Crown size={13} />
                        <span>Subscribed</span>
                      </span>
                    ) : isPro ? (
                      <span
                        style={{
                          fontSize: 12,
                          fontWeight: 600,
                          padding: '5px 12px',
                          borderRadius: 999,
                          background: 'var(--accent-green-soft)',
                          color: 'var(--accent-green)',
                          border: '1px solid var(--accent-green-border)',
                        }}
                      >
                        Most Popular
                      </span>
                    ) : isAuthenticated && !isSubscribed ? (
                      <span
                        style={{
                          fontSize: 12,
                          fontWeight: 500,
                          padding: '4px 10px',
                          borderRadius: 999,
                          background: 'rgba(255, 255, 255, 0.06)',
                          color: 'var(--text-muted)',
                          border: '1px solid var(--border-subtle)',
                        }}
                      >
                        Current Plan
                      </span>
                    ) : null}
                  </div>

                  <p style={{ fontSize: 14.5, color: 'var(--text-muted)', lineHeight: 1.55, marginBottom: 24 }}>
                    {plan.tagline}
                  </p>

                  <div style={{ display: 'flex', alignItems: 'baseline', gap: 8, marginBottom: 26 }}>
                    <span style={{ fontSize: 44, fontWeight: 700, letterSpacing: '-0.03em', lineHeight: 1 }}>
                      {formatInrFromPaise(plan.pricePaise)}
                    </span>
                    <span style={{ fontSize: 15, color: 'var(--text-dim)' }}>
                      {plan.intervalLabel}
                    </span>
                  </div>

                  <div
                    style={{
                      height: 1,
                      background: 'var(--border-subtle)',
                      marginBottom: 22,
                    }}
                  />

                  <ul style={{ listStyle: 'none', padding: 0, margin: '0 0 28px', display: 'grid', gap: 13 }}>
                    {plan.features.map((feat) => (
                      <li
                        key={feat}
                        style={{
                          display: 'flex',
                          alignItems: 'flex-start',
                          gap: 10,
                          fontSize: 14.5,
                          color: 'var(--text-body)',
                          lineHeight: 1.45,
                        }}
                      >
                        <Check
                          size={17}
                          style={{ color: 'var(--accent-green)', flexShrink: 0, marginTop: 2 }}
                        />
                        <span>{feat}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div>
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
                        padding: '14px 18px',
                        borderRadius: 12,
                        border: '1px solid var(--border-default)',
                        background: 'transparent',
                        color: 'var(--text-primary)',
                        fontWeight: 600,
                        fontSize: 14.5,
                        cursor: 'pointer',
                      }}
                    >
                      <span>{isAuthenticated ? 'Continue on Free' : 'Get Started Free'}</span>
                    </button>
                  ) : isSubscribed ? (
                    <div
                      style={{
                        width: '100%',
                        display: 'flex',
                        flexDirection: 'column',
                        alignItems: 'center',
                        gap: 6,
                      }}
                    >
                      <div
                        style={{
                          width: '100%',
                          display: 'inline-flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                          gap: 8,
                          padding: '14px 18px',
                          borderRadius: 12,
                          border: '1px solid var(--accent-green-border)',
                          background: 'var(--accent-green-soft)',
                          color: 'var(--accent-green)',
                          fontWeight: 650,
                          fontSize: 14.5,
                        }}
                      >
                        <Crown size={16} />
                        <span>Subscribed · Active Pro Plan</span>
                      </div>
                      {wallet?.currentPeriodEnd && (
                        <span style={{ fontSize: 12, color: 'var(--text-dim)' }}>
                          Renews {new Date(wallet.currentPeriodEnd).toLocaleDateString('en-IN')} · {wallet.scansAvailable} scans &amp; {wallet.chatsAvailable} chats left
                        </span>
                      )}
                    </div>
                  ) : (
                    <button
                      type="button"
                      disabled={busyPlan !== null}
                      onClick={() => void handleSubscribePro()}
                      style={{
                        width: '100%',
                        display: 'inline-flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        gap: 8,
                        padding: '14px 18px',
                        borderRadius: 12,
                        border: 'none',
                        background: 'var(--btn-primary-bg)',
                        color: 'var(--btn-primary-text)',
                        fontWeight: 650,
                        fontSize: 15,
                        cursor: busyPlan !== null ? 'wait' : 'pointer',
                      }}
                    >
                      <Sparkles size={16} />
                      <span>
                        {isLoading
                          ? 'Opening Razorpay...'
                          : !isAuthenticated
                            ? 'Sign in to Subscribe · ₹1,100/mo'
                            : 'Subscribe to Pro · ₹1,100/mo'}
                      </span>
                    </button>
                  )}
                </div>
              </section>
            );
          })}
        </div>

        <div
          style={{
            marginTop: 28,
            padding: '15px 20px',
            borderRadius: 14,
            border: '1px solid var(--border-subtle)',
            background: 'var(--bg-surface)',
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            fontSize: 13,
            color: 'var(--text-muted)',
          }}
        >
          <ShieldCheck size={18} style={{ color: 'var(--accent-green)', flexShrink: 0 }} />
          <span>
            Zero credit loss guarantee: credits are atomically held before AI runs and automatically released if an upstream AI provider error occurs. All Razorpay subscriptions are verified server-side via HMAC-SHA256 webhooks.
          </span>
        </div>
      </div>
    </div>
  );
}
