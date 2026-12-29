import { useEffect, useState, type FormEvent } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { AlertCircle, Check, Copy, KeyRound, Mail, User } from 'lucide-react';
import {
  checkBetterAuthStatus,
  signInWithEmailBetterAuth,
  signInWithGoogleBetterAuth,
  signUpWithEmailBetterAuth,
} from '../lib/authClient';
import { BrandMark } from './BrandMark';
import { LoginDotMorphCanvas } from './LoginDotMorphCanvas';

interface LoginPageProps {
  onBack?: () => void;
  initialError?: string | null;
  authInitializing?: boolean;
}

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

function SpinnerArc({ dark = false }: { dark?: boolean }) {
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
        stroke={dark ? 'rgba(10, 10, 12, 0.22)' : 'rgba(255, 255, 255, 0.22)'}
        strokeWidth="2.2"
      />
      <path
        d="M12 3.5a8.5 8.5 0 1 1-6.2 2.7"
        stroke={dark ? '#0a0a0c' : '#f5f6fa'}
        strokeWidth="2.2"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function LoginPage({
  onBack,
  initialError = null,
  authInitializing = false,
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

  useEffect(() => {
    if (initialError) setErrorMsg(initialError);
  }, [initialError]);

  useEffect(() => {
    void checkBetterAuthStatus().then((status) => {
      if (status.callbackUrl) setCallbackUrl(status.callbackUrl);
    });
  }, []);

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
      } else {
        await signInWithEmailBetterAuth(email, password);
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
    if (signingInGoogle || submittingEmail || authInitializing) return;
    setErrorMsg(null);
    setSigningInGoogle(true);

    try {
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

  return (
    <div className="login-shell" role="main" aria-label="Sign in to CodeWhale">
      <motion.div
        className="login-frame"
        initial={{ opacity: 0, scale: 0.985 }}
        animate={{ opacity: 1, scale: 1 }}
        transition={{ duration: 0.42, ease: [0.2, 0.9, 0.24, 1] }}
      >
        {/* Left column: Minimalist monochrome auth form */}
        <section className="login-left" aria-label="Account credentials">
          <div className="login-form-wrap">
            <div className="login-split__brand">
              <BrandMark className="login-split__logo" />
            </div>

            <form className="login-form" onSubmit={(e) => void handleEmailSubmit(e)} noValidate>
              {authMode === 'signup' && (
                <div className="login-field">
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
                </div>
              )}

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
                    placeholder="hello@codewhale.app"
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
                    <SpinnerArc dark />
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
                  transition={{ duration: 0.2 }}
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
          </div>
        </section>

        {/* Right column: Animated 3-state dot-matrix morph (Dot-Line Network -> Whale -> Ocean) */}
        <section className="login-right" aria-hidden="true">
          <LoginDotMorphCanvas />
        </section>
      </motion.div>
    </div>
  );
}
