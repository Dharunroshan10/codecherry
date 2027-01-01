import { useEffect, useState, type FormEvent } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { AlertCircle, Check, Copy, KeyRound, Mail, Moon, Sun, User } from 'lucide-react';
import { trackUserActivity } from '../lib/apiClient';
import {
  checkBetterAuthStatus,
  signInWithEmailBetterAuth,
  signInWithGoogleBetterAuth,
  signUpWithEmailBetterAuth,
} from '../lib/authClient';
import type { ThemeMode } from '../lib/theme';
import { BrandMark } from './BrandMark';
import { LOGIN_SCENE_COUNT, LoginDotMorphCanvas } from './LoginDotMorphCanvas';

interface LoginPageProps {
  onBack?: () => void;
  onOpenPricing?: () => void;
  initialError?: string | null;
  authInitializing?: boolean;
  theme?: ThemeMode;
  onToggleTheme?: () => void;
}

interface ShowcaseCodeLine {
  kind: 'ctx' | 'del' | 'add' | 'meta';
  ln: string;
  text: string;
}

interface ShowcaseScene {
  id: string;
  chapter: string;
  tag: string;
  title: string;
  subtitle: string;
  file: string;
  badge: string;
  lines: ShowcaseCodeLine[];
}

const SCENE_DURATION_MS = 5600;

const SHOWCASE_SCENES: ShowcaseScene[] = [
  {
    id: 'network',
    chapter: 'Graph',
    tag: '01 · AST Dependency Graph',
    title: 'Map blast radius before you merge',
    subtitle: 'Traces imports, routes, and database callers across every file automatically.',
    file: 'server/orders.ts · 4 downstream routes',
    badge: 'Merge Risk 84',
    lines: [
      { kind: 'meta', ln: 'AST', text: 'orders.ts → checkout.ts → stripe-webhook.ts → App.tsx' },
      { kind: 'ctx', ln: '18', text: 'export async function getOrder(req, res) {' },
      { kind: 'del', ln: '19', text: '- const row = await db.orders.find(req.params.id);' },
      { kind: 'add', ln: '19', text: '+ const row = await db.orders.findOwned(id, req.user.id);' },
    ],
  },
  {
    id: 'whale',
    chapter: 'Scorecard',
    tag: '02 · CodeCherry Security Scorecard',
    title: '0–100 score & ranked fix prompts',
    subtitle: 'Catches leaked keys, SQLi, and open RLS rules — explained in plain English.',
    file: 'api/users.ts · Critical · Est. fix $60',
    badge: 'Score 58 → 98',
    lines: [
      { kind: 'del', ln: '42', text: '- return db.query(`SELECT * FROM users WHERE id = ${id}`);' },
      { kind: 'add', ln: '42', text: '+ return db.query("SELECT * FROM users WHERE id = $1", [id]);' },
      { kind: 'meta', ln: 'FIX', text: 'Copy prompt → Cursor · Lovable · Bolt · Replit' },
    ],
  },
  {
    id: 'thinker',
    chapter: 'AI Logic',
    tag: '03 · Deep AI Logic & IDOR Review',
    title: 'Finds business flaws regex scanners miss',
    subtitle: 'Gemini + NVIDIA failover verify auth ownership, billing idempotency, and race conditions.',
    file: 'server/billing/checkout.ts · High',
    badge: 'AI Verified',
    lines: [
      { kind: 'del', ln: '27', text: '- const amount = req.body.totalPriceCents;' },
      { kind: 'add', ln: '27', text: '+ const item = await db.catalog.getPrice(req.body.itemId);' },
      { kind: 'add', ln: '28', text: '+ const amount = item.unitAmountCents * qty;' },
    ],
  },
  {
    id: 'tree',
    chapter: 'File Tree',
    tag: '04 · Whole-Repo Structure & RLS',
    title: 'Reads your entire folder tree & migrations',
    subtitle: 'Understands your stack, entrypoints, and Supabase policies before suggesting a single edit.',
    file: 'supabase/migrations/0003_rls.sql · Critical',
    badge: 'RLS Locked',
    lines: [
      { kind: 'del', ln: '12', text: '- CREATE POLICY open_read ON customers USING (true);' },
      { kind: 'add', ln: '12', text: '+ CREATE POLICY owner_read ON customers TO authenticated' },
      { kind: 'add', ln: '13', text: '+   USING ((select auth.uid()) = user_id);' },
    ],
  },
  {
    id: 'ocean',
    chapter: 'Live & PR',
    tag: '05 · Live URL DAST & GitHub PR Checks',
    title: 'Keep every deploy & pull request safe',
    subtitle: 'Probes live security headers, CSP, cookies, and JS bundles — plus automated PR reviews.',
    file: 'github/pr #48 · Check Run',
    badge: '0 Critical',
    lines: [
      { kind: 'add', ln: 'CSP', text: '+ X-Frame-Options: DENY · X-Content-Type-Options: nosniff' },
      { kind: 'add', ln: 'KEY', text: '+ 0 client secrets exposed across 14 JS chunks' },
      { kind: 'meta', ln: 'PR', text: 'CodeCherry Bot posted 1 updated summary · Ready to merge' },
    ],
  },
];

function GoogleGlyph() {
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      aria-hidden="true"
      className="login-social-btn__glyph"
    >
      <path
        fill="#EA4335"
        d="M12 10.2v3.9h5.45c-.24 1.26-.97 2.33-2.06 3.05l3.33 2.58c1.94-1.79 3.06-4.43 3.06-7.56 0-.73-.07-1.43-.19-2.1H12z"
      />
      <path
        fill="#34A853"
        d="M12 22c2.76 0 5.08-.91 6.77-2.47l-3.33-2.58c-.92.62-2.1.99-3.44.99-2.64 0-4.88-1.78-5.68-4.18l-3.43 2.65C4.56 19.75 8.01 22 12 22z"
      />
      <path
        fill="#4A90E2"
        d="M6.32 13.76A5.99 5.99 0 0 1 6 12c0-.61.11-1.21.32-1.76L2.89 7.59A9.98 9.98 0 0 0 2 12c0 1.61.39 3.14 1.07 4.49l3.25-2.73z"
      />
      <path
        fill="#FBBC05"
        d="M12 6.06c1.5 0 2.84.52 3.9 1.53l2.92-2.92C17.07 3.02 14.76 2 12 2 8.01 2 4.56 4.25 2.89 7.59l3.43 2.65C7.12 7.84 9.36 6.06 12 6.06z"
      />
    </svg>
  );
}

function SpinnerArc({ inverse = false }: { inverse?: boolean }) {
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className="login-google-btn__spinner"
    >
      <circle
        cx="12"
        cy="12"
        r="8.5"
        stroke="currentColor"
        strokeOpacity="0.25"
        strokeWidth="2.2"
      />
      <path
        d="M12 3.5a8.5 8.5 0 1 1-6.2 2.7"
        stroke={inverse ? 'var(--btn-primary-text)' : 'currentColor'}
        strokeWidth="2.2"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function LoginPage({
  onBack,
  onOpenPricing,
  initialError = null,
  authInitializing = false,
  theme = 'dark',
  onToggleTheme,
}: LoginPageProps) {
  const [authMode, setAuthMode] = useState<'login' | 'signup'>('login');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [submittingEmail, setSubmittingEmail] = useState(false);
  const [signingInGoogle, setSigningInGoogle] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(initialError);
  const [copiedCallback, setCopiedCallback] = useState(false);
  const [callbackUrl, setCallbackUrl] = useState<string>(() =>
    typeof window !== 'undefined' ? `${window.location.origin}/api/auth/callback/google` : '',
  );
  const [activeScene, setActiveScene] = useState(0);
  const [cycleSeed, setCycleSeed] = useState(0);

  useEffect(() => {
    if (initialError) setErrorMsg(initialError);
  }, [initialError]);

  useEffect(() => {
    void checkBetterAuthStatus().then((status) => {
      if (status.callbackUrl) setCallbackUrl(status.callbackUrl);
    });
  }, []);

  // Auto-advance through all 5 formations seamlessly like a generative product film
  useEffect(() => {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const timer = window.setInterval(() => {
      setActiveScene((prev) => (prev + 1) % LOGIN_SCENE_COUNT);
    }, SCENE_DURATION_MS);
    return () => window.clearInterval(timer);
  }, [cycleSeed]);

  function handleSelectScene(idx: number) {
    setActiveScene(idx);
    setCycleSeed((s) => s + 1);
  }

  async function handleEmailSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (submittingEmail || signingInGoogle || authInitializing) return;
    if (!email.trim() || !password) {
      setErrorMsg('Please enter your email and password.');
      return;
    }
    if (authMode === 'signup' && password.length < 8) {
      setErrorMsg('Password must be at least 8 characters.');
      return;
    }

    setErrorMsg(null);
    setSubmittingEmail(true);
    try {
      if (authMode === 'signup') {
        await signUpWithEmailBetterAuth(name, email, password);
        void trackUserActivity({ eventType: 'signup_email', targetLabel: email.trim() });
      } else {
        await signInWithEmailBetterAuth(email, password);
        void trackUserActivity({ eventType: 'login_email', targetLabel: email.trim() });
      }
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Authentication failed. Please check your credentials.',
      );
    } finally {
      setSubmittingEmail(false);
    }
  }

  async function handleGoogleLogin() {
    if (signingInGoogle || submittingEmail) return;
    setErrorMsg(null);
    setSigningInGoogle(true);

    try {
      void trackUserActivity({ eventType: 'login_google', targetLabel: 'Google OAuth' });
      await signInWithGoogleBetterAuth();
    } catch (err) {
      setSigningInGoogle(false);
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Unable to start Google authentication. Please try again.',
      );
    }
  }

  async function handleCopyCallback() {
    if (!callbackUrl) return;
    try {
      await navigator.clipboard.writeText(callbackUrl);
      setCopiedCallback(true);
      window.setTimeout(() => setCopiedCallback(false), 2000);
    } catch {
      // Clipboard unavailable
    }
  }

  const busy = submittingEmail || signingInGoogle;
  const currentScene = SHOWCASE_SCENES[activeScene] ?? SHOWCASE_SCENES[0];

  return (
    <div className="login-shell" role="main" aria-label="Sign in to CodeCherry">
      <div className="login-frame">
        {/* Left column: Full-height minimalist monochrome auth form */}
        <section className="login-left" aria-label="Account credentials">
          {onToggleTheme && (
            <button
              type="button"
              className="icon-btn icon-btn--bordered login-theme-btn"
              onClick={onToggleTheme}
              aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
              title={theme === 'dark' ? 'Light theme' : 'Dark theme'}
            >
              {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
            </button>
          )}

          <motion.div
            className="login-form-wrap"
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ type: 'spring', bounce: 0, duration: 0.36 }}
          >
            <div className="login-split__brand">
              <BrandMark className="login-split__logo" />
              <span className="login-split__wordmark">CodeCherry</span>
            </div>

            <form className="login-form" onSubmit={(e) => void handleEmailSubmit(e)} noValidate>
              <AnimatePresence initial={false}>
                {authMode === 'signup' && (
                  <motion.div
                    className="login-field"
                    initial={{ opacity: 0, y: -6 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -6 }}
                    transition={{ type: 'spring', bounce: 0, duration: 0.28 }}
                  >
                    <label className="login-field__label" htmlFor="cw-auth-name">
                      Name
                    </label>
                    <div className="login-input-wrap">
                      <User size={14} strokeWidth={1.6} className="login-input-wrap__icon" aria-hidden="true" />
                      <input
                        id="cw-auth-name"
                        type="text"
                        autoComplete="name"
                        placeholder="Your name"
                        className="login-input"
                        value={name}
                        onChange={(e) => setName(e.target.value)}
                        disabled={busy}
                      />
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>

              <div className="login-field">
                <label className="login-field__label" htmlFor="cw-auth-email">
                  Email
                </label>
                <div className="login-input-wrap">
                  <Mail size={14} strokeWidth={1.6} className="login-input-wrap__icon" aria-hidden="true" />
                  <input
                    id="cw-auth-email"
                    type="email"
                    autoComplete="email"
                    placeholder="hello@codecherry.app"
                    className="login-input"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    disabled={busy}
                    required
                  />
                </div>
              </div>

              <div className="login-field">
                <label className="login-field__label" htmlFor="cw-auth-password">
                  Password
                </label>
                <div className="login-input-wrap">
                  <KeyRound size={14} strokeWidth={1.6} className="login-input-wrap__icon" aria-hidden="true" />
                  <input
                    id="cw-auth-password"
                    type="password"
                    autoComplete={authMode === 'signup' ? 'new-password' : 'current-password'}
                    placeholder="Your password"
                    className="login-input"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    disabled={busy}
                    required
                  />
                </div>
              </div>

              <button
                type="submit"
                className="login-submit-btn"
                disabled={busy}
                aria-busy={submittingEmail}
              >
                {submittingEmail ? (
                  <>
                    <SpinnerArc inverse />
                    <span>{authMode === 'signup' ? 'Creating account...' : 'Logging in...'}</span>
                  </>
                ) : (
                  <span>{authMode === 'signup' ? 'Sign up' : 'Login'}</span>
                )}
              </button>
            </form>

            <p className="login-switch">
              {authMode === 'login' ? (
                <>
                  Don&apos;t have an account?{' '}
                  <button
                    type="button"
                    className="login-switch__link"
                    onClick={() => {
                      setAuthMode('signup');
                      setErrorMsg(null);
                    }}
                  >
                    Sign up
                  </button>
                </>
              ) : (
                <>
                  Already have an account?{' '}
                  <button
                    type="button"
                    className="login-switch__link"
                    onClick={() => {
                      setAuthMode('login');
                      setErrorMsg(null);
                    }}
                  >
                    Login
                  </button>
                </>
              )}
            </p>

            <div className="login-divider" aria-hidden="true">
              <span className="login-divider__line" />
              <span className="login-divider__text">or</span>
              <span className="login-divider__line" />
            </div>

            <button
              type="button"
              className="login-social-btn"
              onClick={() => void handleGoogleLogin()}
              disabled={busy}
              aria-busy={signingInGoogle}
            >
              {signingInGoogle ? <SpinnerArc /> : <GoogleGlyph />}
              <span>Continue with Google</span>
            </button>

            <AnimatePresence>
              {errorMsg && (
                <motion.div
                  className="login-alert"
                  role="alert"
                  initial={{ opacity: 0, y: -4 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -4 }}
                  transition={{ type: 'spring', bounce: 0, duration: 0.24 }}
                >
                  <div className="login-alert__row">
                    <AlertCircle size={14} className="login-alert__icon" aria-hidden="true" />
                    <p className="login-alert__text">{errorMsg}</p>
                  </div>
                  {callbackUrl && errorMsg.includes('/api/auth/callback/google') && (
                    <button
                      type="button"
                      className="login-alert__copy"
                      onClick={() => void handleCopyCallback()}
                    >
                      {copiedCallback ? (
                        <>
                          <Check size={12} aria-hidden="true" />
                          <span>Copied callback URI</span>
                        </>
                      ) : (
                        <>
                          <Copy size={12} aria-hidden="true" />
                          <span>Copy Google callback URI</span>
                        </>
                      )}
                    </button>
                  )}
                </motion.div>
              )}
            </AnimatePresence>

            {onBack && (
              <button
                type="button"
                className="login-back-btn"
                onClick={onBack}
              >
                Continue to workspace
              </button>
            )}
            {onOpenPricing && (
              <button
                type="button"
                className="login-back-btn"
                onClick={onOpenPricing}
                style={{ marginTop: 4 }}
              >
                View pricing · Pro ₹1,100/mo
              </button>
            )}
          </motion.div>
        </section>

        {/* Right column: Full-height 5-formation spring morph canvas + live synchronized code-diff showcase */}
        <section className="login-right" aria-label="CodeCherry live capabilities">
          <LoginDotMorphCanvas activeScene={activeScene} />

          <div className="login-showcase">
            <AnimatePresence mode="wait">
              <motion.div
                key={currentScene.id}
                className="login-showcase__card"
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -6 }}
                transition={{ type: 'spring', bounce: 0, duration: 0.36 }}
              >
                <div className="login-showcase__head">
                  <div className="login-showcase__titles">
                    <span className="login-showcase__tag">{currentScene.tag}</span>
                    <h2 className="login-showcase__title">{currentScene.title}</h2>
                    <p className="login-showcase__sub">{currentScene.subtitle}</p>
                  </div>
                </div>

                <div className="login-codebox" role="region" aria-label="Live code audit preview">
                  <div className="login-codebox__bar">
                    <span className="login-codebox__file">{currentScene.file}</span>
                    <span className="login-codebox__badge">{currentScene.badge}</span>
                  </div>
                  <div className="login-codebox__body">
                    {currentScene.lines.map((line, idx) => (
                      <motion.div
                        key={`${currentScene.id}-${idx}`}
                        className={`login-codebox__line login-codebox__line--${line.kind}`}
                        initial={{ opacity: 0, x: -4 }}
                        animate={{ opacity: 1, x: 0 }}
                        transition={{
                          type: 'spring',
                          bounce: 0,
                          duration: 0.28,
                          delay: 0.05 + idx * 0.06,
                        }}
                      >
                        <span className="login-codebox__ln">{line.ln}</span>
                        <code className="login-codebox__code">{line.text}</code>
                      </motion.div>
                    ))}
                  </div>
                </div>
              </motion.div>
            </AnimatePresence>

            {/* Interruptible 5-chapter progress scrubber (click any chapter to spring-morph immediately) */}
            <div className="login-chapters" role="tablist" aria-label="Feature formations">
              {SHOWCASE_SCENES.map((scene, idx) => {
                const isActive = idx === activeScene;
                return (
                  <button
                    key={scene.id}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    className={`login-chapter ${isActive ? 'login-chapter--active' : ''}`}
                    onClick={() => handleSelectScene(idx)}
                  >
                    <span className="login-chapter__track" aria-hidden="true">
                      {isActive && (
                        <motion.span
                          key={`${activeScene}-${cycleSeed}`}
                          className="login-chapter__fill"
                          initial={{ scaleX: 0 }}
                          animate={{ scaleX: 1 }}
                          transition={{ duration: SCENE_DURATION_MS / 1000, ease: 'linear' }}
                        />
                      )}
                    </span>
                    <span className="login-chapter__label">{scene.chapter}</span>
                  </button>
                );
              })}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
