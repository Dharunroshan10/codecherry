import { useEffect, useState } from 'react';
import {
  ArrowLeft,
  Check,
  Crown,
  Moon,
  RefreshCw,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import {
  BILLING_PLANS,
  formatInrFromPaise,
  type PlanKey,
  type PurchasablePlanKey,
} from '../lib/billing/plans';
import {
  createDodoCheckout,
  createRazorpaySubscription,
  fetchWalletSummary,
  type WalletApiSummary,
} from '../lib/apiClient';
import { trackEvent } from '../lib/analytics';
import type { ThemeMode } from '../lib/theme';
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
  theme?: ThemeMode;
  onToggleTheme?: () => void;
  showHeaderBrand?: boolean;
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
  theme = 'dark',
  onToggleTheme,
  showHeaderBrand = false,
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

  useEffect(() => {
    if (!isAuthenticated || typeof window === 'undefined') return;
    const sp = new URLSearchParams(window.location.search);
    if (sp.get('checkout') === 'dodo') {
      const prevScans = wallet?.scansAvailable ?? 0;
      const prevChats = wallet?.chatsAvailable ?? 0;
      window.history.replaceState({}, '', window.location.pathname);
      void pollWalletForCreditLanding(prevScans, prevChats);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAuthenticated]);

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
      text: 'Payment submitted. Webhook confirmation may take a few seconds — click Refresh Wallet if your Pro badge and 50 credits have not appeared yet.',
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

      // Prefer Dodo Payments (Merchant of Record · $0 monthly fee · UPI + Global Cards)
      if (wallet?.billingProvider !== 'razorpay') {
        trackEvent('checkout_started', { provider: 'dodo', planKey: 'pro_monthly' });
        const returnUrl =
          typeof window !== 'undefined'
            ? `${window.location.origin}/pricing?checkout=dodo&status=return`
            : undefined;
        const session = await createDodoCheckout({
          planKey: 'pro_monthly',
          returnUrl,
        });
        window.location.assign(session.checkoutUrl);
        return;
      }

      trackEvent('checkout_started', { provider: 'razorpay', planKey: 'pro_monthly' });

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
        theme: { color: '#09090b' },
        handler: () => {
          void pollWalletForCreditLanding(prevScans, prevChats);
        },
      });
      rzp.open();
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Unable to start checkout. Please try again.',
      });
    } finally {
      setBusyPlan(null);
    }
  }

  const twoPlans: PlanKey[] = ['free', 'pro_monthly'];

  return (
    <div className="pricing-page">
      <div className="pricing-page__inner">
        <header className="pricing-header">
          <div className="pricing-header__left">
            <button type="button" className="btn-secondary" onClick={onBack}>
              <ArrowLeft size={14} aria-hidden="true" />
              <span>{isAuthenticated ? 'Back to Workspace' : 'Back to Sign In'}</span>
            </button>
            {showHeaderBrand && (
              <div className="pricing-brand">
                <BrandMark className="sidebar__brand-mark" />
                <span>CodeCherry</span>
              </div>
            )}
            {isSubscribed && (
              <span className="pro-tag">
                <Crown size={11} aria-hidden="true" />
                <span>Subscribed · Pro</span>
              </span>
            )}
          </div>

          <div className="pricing-header__right">
            {isAuthenticated && (
              <button
                type="button"
                className="btn-secondary"
                onClick={() => {
                  setPolling(true);
                  void fetchWalletSummary().then((w) => {
                    if (w) onWalletUpdated(w);
                    setPolling(false);
                  });
                }}
              >
                <RefreshCw size={14} className={polling ? 'spin' : undefined} aria-hidden="true" />
                <span>Refresh Wallet</span>
              </button>
            )}
            {onToggleTheme && (
              <button
                type="button"
                className="icon-btn icon-btn--bordered"
                onClick={onToggleTheme}
                aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
                title={theme === 'dark' ? 'Light theme' : 'Dark theme'}
              >
                {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
              </button>
            )}
          </div>
        </header>

        <div className="pricing-hero">
          <span className="pricing-hero__kicker">
            {wallet?.billingProvider === 'razorpay'
              ? 'INR Billing · Razorpay'
              : 'Dodo Payments · UPI & Global Cards'}
          </span>
          <h1 className="pricing-hero__title">Start free. Go Pro when you ship.</h1>
          <p className="pricing-hero__sub">
            Layer 1 deterministic security scans are always free. Upgrade to{' '}
            <strong style={{ color: 'var(--text-white)' }}>CodeCherry Pro (₹1,100/month)</strong>{' '}
            for <strong>50 full Layer 2 AI scans</strong>, verified vaccine diffs, and grounded security chat.
          </p>
        </div>

        {banner && (
          <div
            role="status"
            className={`pricing-banner ${
              banner.kind === 'error'
                ? 'pricing-banner--error'
                : banner.kind === 'success'
                  ? 'pricing-banner--success'
                  : ''
            }`}
          >
            {banner.text}
          </div>
        )}

        <div className="pricing-grid">
          {twoPlans.map((key) => {
            const plan = BILLING_PLANS[key];
            const isFree = key === 'free';
            const isPro = key === 'pro_monthly';
            const isLoading = busyPlan === 'pro_monthly' && isPro;

            return (
              <section
                key={plan.key}
                className={`pricing-card ${isPro ? 'pricing-card--pro' : ''}`}
              >
                <div>
                  <div className="pricing-card__head">
                    <span className="pricing-card__name">
                      {isFree ? 'Free' : 'CodeCherry Pro'}
                    </span>

                    {isPro && isSubscribed ? (
                      <span className="pro-tag">
                        <Crown size={11} aria-hidden="true" />
                        <span>Subscribed</span>
                      </span>
                    ) : isPro ? (
                      <span className="pro-tag">Recommended</span>
                    ) : isAuthenticated && !isSubscribed ? (
                      <span className="telemetry-badge">Current Plan</span>
                    ) : null}
                  </div>

                  <p className="pricing-card__tagline">{plan.tagline}</p>

                  <div className="pricing-card__price-row">
                    <span className="pricing-card__amount">
                      {formatInrFromPaise(plan.pricePaise)}
                    </span>
                    <span className="pricing-card__interval">{plan.intervalLabel}</span>
                  </div>

                  <div className="pricing-card__divider" />

                  <ul className="pricing-card__features">
                    {plan.features.map((feat) => (
                      <li key={feat} className="pricing-card__feature">
                        <Check size={16} strokeWidth={2} aria-hidden="true" />
                        <span>{feat}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div>
                  {isFree ? (
                    <button
                      type="button"
                      className="pricing-cta pricing-cta--secondary"
                      onClick={onBack}
                    >
                      <span>{isAuthenticated ? 'Continue on Free' : 'Get Started Free'}</span>
                    </button>
                  ) : isSubscribed ? (
                    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 6 }}>
                      <div className="pricing-cta pricing-cta--subscribed">
                        <Crown size={15} aria-hidden="true" />
                        <span>Subscribed · Active Pro Plan</span>
                      </div>
                      {wallet?.currentPeriodEnd && (
                        <span style={{ fontSize: 12, color: 'var(--text-dim)', fontFamily: 'var(--font-mono)' }}>
                          Renews {new Date(wallet.currentPeriodEnd).toLocaleDateString('en-IN')} · {wallet.scansAvailable} scans &amp; {wallet.chatsAvailable} chats left
                        </span>
                      )}
                    </div>
                  ) : (
                    <button
                      type="button"
                      disabled={busyPlan !== null}
                      className="pricing-cta pricing-cta--primary"
                      onClick={() => void handleSubscribePro()}
                    >
                      <span>
                        {isLoading
                          ? 'Opening checkout...'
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

        <div className="pricing-guarantee">
          <ShieldCheck size={18} style={{ color: 'var(--accent-green)', flexShrink: 0 }} aria-hidden="true" />
          <span>
            Zero credit loss guarantee: credits are atomically held before AI runs and automatically released if an upstream AI provider error occurs. All Dodo Payments &amp; Razorpay webhooks are verified server-side via HMAC-SHA256 signatures.
          </span>
        </div>
      </div>
    </div>
  );
}
